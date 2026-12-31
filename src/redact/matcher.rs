use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::LazyLock;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use regex::Regex;
use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::Value;
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};

use super::detect::{
    Finding, Findings, Location, PathStep, Strength, field_strength, is_json_number_token,
    partial_json_contextual_with, skip_comments_and_space,
};
use super::formats::{
    Field, Format, decode_entities as decode_xml_entities, detect_format,
    find_tag_end as find_xml_tag_end, parse_fields, parse_line_fields,
};
use super::issuers::token_matches;
use super::rules::{RedactionRules, json_path_allowed};

const SPARSE_POPCOUNT: usize = 64;
const ANCHOR_MIN_RAW_LEN: usize = 64;
/// Longest accepted spelling of one ASCII character, such as `&amp;#x0000027;`.
const MAX_ESCAPED_LEN: usize = 16;
/// Leading characters that do not count as repeated work when a comparison fails.
const FREE_COMPARISONS: usize = 8;
/// Values of at least this many bytes are also found as hex.
const MIN_HEX_LEN: usize = 4;
/// Values of at least this many bytes are also found inside larger Base64 payloads.
const MIN_EMBEDDED_BASE64_LEN: usize = 5;
/// Lines of a multi-line value of at least this many bytes are also redacted on their own.
const MIN_LINE_LEN: usize = 8;
/// A value cut off by the end of a broken body is redacted from this many characters on.
const MIN_PARTIAL_CHARS: usize = 4;
/// A truncated piece of a random secret is hidden from this many bytes on.
const MIN_SECRET_PIECE_LEN: usize = 12;
/// Partial-secret indexing is bounded to avoid large memory use on huge captures.
const MAX_PARTIAL_SECRET_LEN: usize = 512;
/// Hold back any non-empty proper prefix of a known value in a stream event tail.
const MIN_STREAM_HOLD_LEN: usize = 1;
/// Case-fold raw known values only when they are long enough not to be common short words.
const MIN_CASE_FOLD_LEN: usize = 4;
/// Longest spelling kept for stream-split tail checks.
const MAX_SPLIT_VALUE_LEN: usize = 4096;
/// Steps to spend on overlapping long values, plus some for each byte of input. Only values with
/// hundreds of backslashes in a row need more; the text from there on is then hidden unread.
const BACKWARD_STEPS: usize = 5_000_000;
const BACKWARD_STEPS_PER_BYTE: usize = 256;

fn truncate_utf8(input: &str, max: usize) -> (String, bool) {
    if input.len() <= max {
        return (input.to_string(), false);
    }
    (input[..input.floor_char_boundary(max)].to_string(), true)
}

fn truncate_owned_utf8(output: &mut String, max: usize) {
    output.truncate(output.floor_char_boundary(max));
}

/// Known-value redactor: replaces known secrets and captured values with `***`, in every
/// spelling listed on [`add_encodings`], as hex, and as (or inside) Base64. Overlapping
/// matches become one marker; empty values are skipped.
#[derive(Debug, Clone, Default)]
pub struct Redactor {
    matchers: Vec<ValueMatcher>,
    /// Matchers that can start at an unescaped byte, with the unescaped spellings of their
    /// second byte.
    by_byte: Vec<Vec<(usize, [u8; 2])>>,
    /// Matchers by first character, for escaped starts.
    by_char: BTreeMap<char, Vec<usize>>,
    /// Long secret substrings that can be recognized when a known value is truncated.
    partials: PartialIndex,
    /// Known-value spellings used to hold back a stream event tail that could start one.
    split_values: Vec<SplitValue>,
    /// Rule names parallel to the sources passed to the constructor, for redaction reports.
    source_rules: Vec<String>,
}

impl Redactor {
    pub fn new(values: impl IntoIterator<Item = String>) -> Self {
        Self::from_pairs(values.into_iter().map(|value| (value, "known".to_string())))
    }

    pub(crate) fn from_findings(findings: &Findings) -> Self {
        Self::from_pairs(
            findings
                .findings()
                .map(|finding| (finding.value, finding.rule)),
        )
    }

    /// Redactor for explanation locations and rules: also hides contextual field values and
    /// lowercase header-name spellings so a hidden value never leaks through metadata.
    pub(crate) fn for_report(findings: &Findings) -> Self {
        let mut pairs = Vec::new();
        for finding in findings.findings() {
            pairs.push((finding.value.clone(), finding.rule.clone()));
            let lower = finding.value.to_ascii_lowercase();
            if lower != finding.value {
                pairs.push((lower, finding.rule));
            }
        }
        for finding in findings.contextual() {
            pairs.push((finding.value.clone(), finding.rule.clone()));
            let lower = finding.value.to_ascii_lowercase();
            if lower != finding.value {
                pairs.push((lower, finding.rule.clone()));
            }
        }
        Self::from_pairs(pairs)
    }

    /// Redactor for HTTP header names: known global values plus their lowercase spellings.
    pub(crate) fn for_header_names(findings: &Findings) -> Self {
        let mut pairs = Vec::new();
        for finding in findings.findings() {
            pairs.push((finding.value.clone(), finding.rule.clone()));
            let lower = finding.value.to_ascii_lowercase();
            if lower != finding.value {
                pairs.push((lower, finding.rule));
            }
        }
        Self::from_pairs(pairs)
    }

    fn from_pairs(pairs: impl IntoIterator<Item = (String, String)>) -> Self {
        let (values, source_rules): (Vec<String>, Vec<String>) = pairs.into_iter().unzip();
        let mut forms: BTreeMap<(String, Form), usize> = BTreeMap::new();
        let mut partials = PartialIndex::default();
        let case_fold: Vec<bool> = values
            .iter()
            .map(|value| value.trim().chars().count() >= MIN_CASE_FOLD_LEN)
            .collect();
        for (source, value) in values.iter().enumerate() {
            let mut add = |value: &str| add_value_forms(value, source, &mut forms);
            add(value);
            add_partial_secret(&mut partials, source, value);
            let trimmed = value.trim();
            if trimmed.len() != value.len() {
                add(trimmed);
                add_partial_secret(&mut partials, source, trimmed);
            }
            if trimmed.contains('\n') {
                // Indented, re-wrapped, or line-prefixed copies only keep the single lines.
                for line in trimmed.lines().map(str::trim) {
                    if line.len() >= MIN_LINE_LEN
                        && !line.starts_with("-----")
                        && line.bytes().any(|byte| byte.is_ascii_alphanumeric())
                    {
                        add(line);
                        add_partial_secret(&mut partials, source, line);
                    }
                }
            }
        }
        let mut split_set: BTreeSet<(String, String, bool, bool)> = BTreeSet::new();
        let mut insert_split = |text: &str, ignore_case: bool| {
            if text.is_empty() {
                return;
            }
            let end = text.floor_char_boundary(text.len().min(MAX_SPLIT_VALUE_LEN));
            let value = &text[..end];
            if value.is_empty() {
                return;
            }
            let capped = text.len() > end;
            let continuation = if capped {
                let next_end = text
                    .floor_char_boundary(text.len().min(end.saturating_add(MAX_SPLIT_VALUE_LEN)));
                text[end..next_end].to_string()
            } else {
                String::new()
            };
            split_set.insert((value.to_string(), continuation, ignore_case, capped));
        };
        for ((value, form), source) in &forms {
            let ignore_case = match form {
                Form::Hex | Form::Digest => true,
                Form::Base64 | Form::Base64Inner { .. } => false,
                Form::Text => case_fold.get(*source).copied().unwrap_or(true),
            };
            if matches!(form, Form::Hex | Form::Digest | Form::Base64) {
                insert_split(value, ignore_case);
            }
            if matches!(form, Form::Text | Form::Base64) {
                insert_split(value, ignore_case);
                for variant in split_encodings(value) {
                    insert_split(&variant, ignore_case);
                }
            }
        }
        let split_values: Vec<SplitValue> = split_set
            .into_iter()
            .map(|(value, continuation, ignore_case, capped)| SplitValue {
                value,
                continuation,
                ignore_case,
                capped,
            })
            .collect();
        let matchers: Vec<ValueMatcher> = forms
            .into_iter()
            .map(|((value, form), source)| {
                let either_case = match form {
                    Form::Hex | Form::Digest => true,
                    Form::Base64 | Form::Base64Inner { .. } => false,
                    Form::Text => case_fold.get(source).copied().unwrap_or(true),
                };
                ValueMatcher::new(&value, form, source, either_case)
            })
            .collect();
        let mut by_byte: Vec<Vec<(usize, [u8; 2])>> = vec![Vec::new(); 256];
        let mut by_char: BTreeMap<char, Vec<usize>> = BTreeMap::new();
        for (index, matcher) in matchers.iter().enumerate() {
            let first = matcher.chars[0];
            by_char.entry(first).or_default().push(index);
            let byte = first.encode_utf8(&mut [0u8; 4]).as_bytes()[0];
            let second = matcher.second_bytes();
            let mut add_start = |start: u8| {
                if !by_byte[start as usize]
                    .iter()
                    .any(|&(existing, _)| existing == index)
                {
                    by_byte[start as usize].push((index, second));
                }
            };
            add_start(byte);
            if first == '\\' {
                add_start(b'/');
            }
            if first.is_ascii_alphabetic() && matcher.either_case {
                add_start(byte.to_ascii_lowercase());
                add_start(byte.to_ascii_uppercase());
            }
        }
        Self {
            matchers,
            by_byte,
            by_char,
            partials,
            split_values,
            source_rules,
        }
    }

    /// Longest suffix of `text` that is a proper prefix of a known value, so a stream event can
    /// hold it back when the next event might finish the secret.
    pub(crate) fn split_tail_len(&self, text: &str) -> usize {
        if self.split_values.is_empty() || text.is_empty() {
            return 0;
        }
        let bytes = text.as_bytes();
        if self.ends_with_full_spelling(bytes) {
            return 0;
        }
        let mut best = 0usize;
        for split in &self.split_values {
            let prefix = split.value.as_bytes();
            if prefix.len() <= MIN_STREAM_HOLD_LEN {
                continue;
            }
            let max = bytes.len().min(if split.capped {
                prefix.len()
            } else {
                prefix.len() - 1
            });
            if max <= best || max < MIN_STREAM_HOLD_LEN {
                continue;
            }
            for len in (MIN_STREAM_HOLD_LEN..=max).rev() {
                if len <= best {
                    break;
                }
                let start = bytes.len() - len;
                if !text.is_char_boundary(start) || !split.value.is_char_boundary(len) {
                    continue;
                }
                if bytes_match_mode(&bytes[start..], &prefix[..len], split.ignore_case) {
                    best = len;
                    break;
                }
            }
        }
        best
    }

    fn ends_with_full_spelling(&self, bytes: &[u8]) -> bool {
        self.split_values.iter().any(|split| {
            let value = split.value.as_bytes();
            !split.capped
                && !value.is_empty()
                && bytes.len() >= value.len()
                && bytes_match_mode(
                    &bytes[bytes.len() - value.len()..],
                    value,
                    split.ignore_case,
                )
        })
    }

    /// Longest suffix of `text` that starts a known spelling which `next` continues, so a
    /// stream event tail is only carried into the next event when it actually belongs there.
    pub(crate) fn extending_tail_len(&self, text: &str, next: &str) -> usize {
        if self.split_values.is_empty() || text.is_empty() || next.is_empty() {
            return 0;
        }
        let bytes = text.as_bytes();
        if self.ends_with_full_spelling(bytes) {
            return 0;
        }
        let next = next.as_bytes();
        let mut best = 0usize;
        for split in &self.split_values {
            let spelling = split.value.as_bytes();
            if spelling.len() <= MIN_STREAM_HOLD_LEN {
                continue;
            }
            let max = bytes.len().min(if split.capped {
                spelling.len()
            } else {
                spelling.len() - 1
            });
            if max <= best {
                continue;
            }
            for len in (MIN_STREAM_HOLD_LEN..=max).rev() {
                if len <= best {
                    break;
                }
                let start = bytes.len() - len;
                if !text.is_char_boundary(start) || !split.value.is_char_boundary(len) {
                    continue;
                }
                if !bytes_match_mode(&bytes[start..], &spelling[..len], split.ignore_case) {
                    continue;
                }
                let remaining = if len < spelling.len() {
                    &spelling[len..]
                } else if split.capped {
                    split.continuation.as_bytes()
                } else {
                    continue;
                };
                let compare = remaining.len().min(next.len());
                if compare > 0
                    && bytes_match_mode(&next[..compare], &remaining[..compare], split.ignore_case)
                {
                    best = len;
                    break;
                }
            }
        }
        best
    }

    pub fn redact(&self, input: &str) -> String {
        self.redact_impl(input, None, |_| "***".into()).0
    }

    /// Replace every known value with the text that `replacement` returns for it.
    pub(crate) fn replace(
        &self,
        input: &str,
        mut replacement: impl FnMut(Found) -> String,
    ) -> String {
        self.redact_impl(input, None, |found| replacement(found).into())
            .0
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.matchers.is_empty()
    }

    /// Count the replacements each configured rule would make in `input`, without returning values.
    pub(crate) fn rule_matches(&self, input: &str) -> BTreeMap<String, usize> {
        if self.is_empty() {
            return BTreeMap::new();
        }
        let mut counts = BTreeMap::new();
        let rules = &self.source_rules;
        let _ = self.redact_impl(input, None, |found| {
            let rule = rules
                .get(found.source)
                .cloned()
                .unwrap_or_else(|| "known".to_string());
            *counts.entry(rule).or_default() += 1;
            "***".into()
        });
        counts
    }

    /// Redact up to `max_bytes` bytes of output, stopping once the limit is exceeded.
    pub fn redact_truncated(&self, input: &str, max_bytes: usize) -> (String, bool) {
        self.redact_impl(input, Some(max_bytes), |_| "***".into())
    }

    /// Replace the start of a known value that ends `input` early, for bodies cut off midway.
    pub fn redact_cut_tail(&self, input: &str) -> String {
        let longest = self
            .matchers
            .iter()
            .map(|matcher| matcher.suffix_max[0])
            .max()
            .unwrap_or(0);
        let first = input.ceil_char_boundary(input.len().saturating_sub(longest));
        for (offset, _) in input[first..].char_indices() {
            let start = first + offset;
            let tail = &input.as_bytes()[start..];
            if self.matchers.iter().any(|matcher| matcher.is_cut_by(tail)) {
                return format!("{}***", &input[..start]);
            }
        }
        input.to_string()
    }

    fn redact_impl(
        &self,
        input: &str,
        max_bytes: Option<usize>,
        mut replacement: impl FnMut(Found) -> Cow<'static, str>,
    ) -> (String, bool) {
        if self.matchers.is_empty() {
            return match max_bytes {
                Some(max) => truncate_utf8(input, max),
                None => (input.to_string(), false),
            };
        }
        let bytes = input.as_bytes();
        let starts = self.start_bytes(|_| true, true);
        let inner_starts = self.start_bytes(|_| true, false);
        let capacity = max_bytes.map_or(input.len(), |max| max.min(input.len()).saturating_add(3));
        let mut out = String::with_capacity(capacity);
        let mut scan = Scan {
            bytes,
            anchors: None,
            inner_starts,
            work: 0,
            steps_left: BACKWARD_STEPS + BACKWARD_STEPS_PER_BYTE * bytes.len(),
        };
        let mut pos = 0;
        let mut replaced_to = 0;
        while pos < bytes.len() {
            let found = if starts[bytes[pos] as usize] {
                self.best_match(&mut scan, pos, true)
            } else {
                Match::default()
            };
            if found.len == 0 {
                // Copy up to the next possible start, but not far past the limit.
                let stop = max_bytes.map_or(bytes.len(), |max| {
                    bytes.len().min(pos + (max - out.len()).saturating_add(1))
                });
                let mut end = pos + 1;
                while end < bytes.len()
                    && (!input.is_char_boundary(end)
                        || (end < stop && !starts[bytes[end] as usize]))
                {
                    end += 1;
                }
                out.push_str(&input[pos..end]);
                pos = end;
            } else {
                let start = pos;
                pos = self.extend_span(&mut scan, input, start, start + found.len);
                if scan.steps_left == 0 {
                    pos = bytes.len();
                }
                let mut len = pos - start;
                if found.lead && pop_mixed_base64(&mut out, replaced_to) {
                    // This character mixes bits of the value with bits of its neighbor.
                    len += 1;
                }
                let (source, form, padded) = if let Some(source) = found.partial_source {
                    (source, Form::Text, false)
                } else {
                    let matcher = &self.matchers[found.matcher];
                    (
                        matcher.source,
                        matcher.form,
                        matcher.chars.last() == Some(&'='),
                    )
                };
                out.push_str(&replacement(Found {
                    source,
                    form,
                    padded,
                    len,
                }));
                replaced_to = out.len();
            }
            if let Some(max) = max_bytes
                && out.len() > max
            {
                truncate_owned_utf8(&mut out, max);
                return (out, true);
            }
        }
        (out, false)
    }

    /// Which bytes can start one of the `included` matchers, raw or escaped.
    fn start_bytes(&self, included: impl Fn(usize) -> bool, include_partials: bool) -> [bool; 256] {
        let mut starts = [false; 256];
        for (byte, entries) in self.by_byte.iter().enumerate() {
            if entries.iter().any(|&(index, _)| included(index)) {
                starts[byte] = true;
                for &escape in b"%\\&" {
                    starts[escape as usize] = true;
                }
            }
        }
        starts[b'+' as usize] |= self.by_char.contains_key(&' ');
        if include_partials {
            for (byte, &piece_start) in self.partials.starts.iter().enumerate() {
                if piece_start {
                    starts[byte] = true;
                }
            }
        }
        starts
    }

    /// Longest known value starting at `pos`. Without `anchored`, values that have an anchor
    /// are left to `extend_anchored`.
    fn best_match(&self, scan: &mut Scan<'_>, pos: usize, anchored: bool) -> Match {
        let byte = scan.bytes[pos];
        let next = scan.bytes.get(pos + 1).copied().unwrap_or(0);
        let mut best = Match::default();
        let mut attempt = |scan: &mut Scan<'_>, index: usize| {
            if let Some(anchor) = scan.anchors.as_ref().and_then(|all| all[index].as_ref())
                && !(anchored && anchor.may_match(pos))
            {
                return;
            }
            let matcher = &self.matchers[index];
            let len = matcher.match_at(&scan.bytes[pos..], &mut scan.work);
            if len > best.len || (len == best.len && !matcher.lead) {
                best = Match {
                    len,
                    lead: matcher.lead && len > 0,
                    matcher: index,
                    partial_source: None,
                };
            }
        };
        if is_escape_byte(byte) || (byte == b'+' && self.by_char.contains_key(&' ')) {
            for (&first, indexes) in &self.by_char {
                if may_spell(&scan.bytes[pos..], first)
                    && !matching_lengths(scan.bytes, pos, first, true)
                        .as_slice()
                        .is_empty()
                {
                    for &index in indexes {
                        attempt(scan, index);
                    }
                }
            }
        } else {
            // Letters and digits only ever spell themselves, so most candidates end here.
            let literal = next.is_ascii_alphanumeric();
            for &(index, second) in &self.by_byte[byte as usize] {
                if !literal || second.contains(&next) || second[0] == 0 {
                    attempt(scan, index);
                }
            }
        }
        // Repetitive input makes long values expensive to compare at every position; index
        // where their rarest character occurs once that costs more than the index.
        if scan.anchors.is_none() && scan.work > scan.bytes.len() * 2 + 16_384 {
            let anchors: Vec<Option<Anchor>> = self
                .matchers
                .iter()
                .map(|matcher| matcher.anchor_for(scan.bytes))
                .collect();
            scan.inner_starts = self.start_bytes(|index| anchors[index].is_none(), false);
            scan.anchors = Some(anchors);
        }
        if anchored
            && let Some(piece) = self.match_partial_secret(scan.bytes, pos)
            && piece.len > best.len
        {
            best = piece;
        }
        best
    }

    fn match_partial_secret(&self, bytes: &[u8], pos: usize) -> Option<Match> {
        if self.partials.windows.is_empty()
            || pos + MIN_SECRET_PIECE_LEN > bytes.len()
            || !self.partials.starts[bytes[pos] as usize]
        {
            return None;
        }
        let mut key = [0u8; MIN_SECRET_PIECE_LEN];
        for (index, byte) in bytes[pos..pos + MIN_SECRET_PIECE_LEN].iter().enumerate() {
            key[index] = byte.to_ascii_lowercase();
        }
        if pos > 0 && bytes[pos - 1].is_ascii_alphanumeric() {
            return None;
        }
        let candidates = self.partials.windows.get(&key)?;
        let mut best_len = 0usize;
        let mut best_source = 0usize;
        for &(secret_index, offset) in candidates {
            let secret = &self.partials.secrets[secret_index];
            let mut len = MIN_SECRET_PIECE_LEN;
            while pos + len < bytes.len()
                && offset + len < secret.bytes.len()
                && bytes[pos + len].eq_ignore_ascii_case(&secret.bytes[offset + len])
            {
                len += 1;
            }
            if len > best_len {
                best_len = len;
                best_source = secret.source;
            }
        }
        (best_len > 0).then_some(Match {
            len: best_len,
            lead: false,
            matcher: usize::MAX,
            partial_source: Some(best_source),
        })
    }

    /// Grow a match over every known value that overlaps it.
    fn extend_span(&self, scan: &mut Scan<'_>, input: &str, start: usize, mut end: usize) -> usize {
        let mut cursor = start + 1;
        loop {
            while cursor < end {
                if scan.inner_starts[scan.bytes[cursor] as usize] {
                    end = end.max(cursor + self.best_match(scan, cursor, false).len);
                }
                cursor += 1;
            }
            let mut best = end;
            if let Some(anchors) = &scan.anchors {
                self.extend_anchored(anchors, input, start, end, &mut best, &mut scan.steps_left);
            }
            if best == end {
                return end;
            }
            end = best;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn extend_anchored(
        &self,
        anchors: &[Option<Anchor>],
        input: &str,
        span_start: usize,
        span_end: usize,
        best: &mut usize,
        steps_left: &mut usize,
    ) {
        let bytes = input.as_bytes();
        for (index, matcher) in self.matchers.iter().enumerate() {
            let Some(anchor) = &anchors[index] else {
                continue;
            };
            let anchor_char = matcher.chars[anchor.char_index];
            let candidate_start = anchor
                .ends
                .partition_point(|&end| end.saturating_add(anchor.suffix_max_after) <= span_end);
            let upper = anchor.ends.partition_point(|&end| {
                end < span_end
                    .saturating_add(anchor.prefix_before_max)
                    .saturating_add(matcher.max_char_len(anchor_char))
            });
            if candidate_start >= upper {
                continue;
            }
            let mut known_lengths = HashMap::new();
            for &anchor_end in anchor.ends[candidate_start..upper].iter().rev() {
                if anchor_end.saturating_add(anchor.suffix_max_after) <= *best {
                    break;
                }
                for &anchor_len in matcher
                    .lengths_ending(bytes, anchor_end, anchor_char, anchor.escapes)
                    .as_slice()
                {
                    let Some(anchor_start) = anchor_end.checked_sub(anchor_len) else {
                        continue;
                    };
                    if anchor_start <= span_start.saturating_add(anchor.prefix_before_min)
                        || anchor_start.saturating_sub(anchor.prefix_before_max) >= span_end
                    {
                        continue;
                    }
                    let starts = matcher.backward_prefix_starts(
                        bytes,
                        anchor,
                        anchor_start,
                        span_start,
                        span_end,
                        &mut known_lengths,
                        steps_left,
                    );
                    if *steps_left == 0 {
                        return;
                    }
                    for start in starts {
                        if input.is_char_boundary(start) {
                            *best = (*best).max(start + matcher.match_at(&bytes[start..], &mut 0));
                        }
                    }
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
struct Anchor {
    char_index: usize,
    end_min_offset: usize,
    end_max_offset: usize,
    prefix_before_min: usize,
    prefix_before_max: usize,
    suffix_max_after: usize,
    ends: Vec<usize>,
    /// Whether the input has any byte that could begin an escape or a line break.
    escapes: bool,
}

impl Anchor {
    fn candidate_range(&self, pos: usize) -> Option<(usize, usize)> {
        let low = pos.saturating_add(self.end_min_offset);
        let high = pos.saturating_add(self.end_max_offset);
        let start = self.ends.partition_point(|&end| end < low);
        let end = self.ends.partition_point(|&end| end <= high);
        (start < end).then_some((start, end))
    }

    fn may_match(&self, pos: usize) -> bool {
        self.candidate_range(pos).is_some()
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct Match {
    len: usize,
    /// The preceding character carries a few bits of the value.
    lead: bool,
    /// Index of the matcher that found it.
    matcher: usize,
    /// Source of a truncated piece of a random secret, when no full matcher matched.
    partial_source: Option<usize>,
}

/// One occurrence of a known value and how it was spelled.
pub(crate) struct Found {
    /// Position of the value in the list given to [`Redactor::new`].
    pub(crate) source: usize,
    form: Form,
    padded: bool,
    len: usize,
}

impl Found {
    /// Spell an alphanumeric `placeholder` the way the value was spelled.
    pub(crate) fn encode(&self, placeholder: &str) -> String {
        match self.form {
            Form::Text | Form::Digest => placeholder.to_string(),
            Form::Hex => hex_encode(placeholder.as_bytes()),
            Form::Base64 if self.padded => STANDARD.encode(placeholder),
            Form::Base64 => STANDARD_NO_PAD.encode(placeholder),
            // The rest of the payload is kept, so keep its length valid. A final `A` has no bits
            // that strict decoders would reject before padding.
            Form::Base64Inner { .. } => {
                let filler = "REDACTED".chars().cycle();
                filler
                    .take(self.len.saturating_sub(1))
                    .chain(['A'])
                    .collect()
            }
        }
    }
}

struct Scan<'a> {
    bytes: &'a [u8],
    anchors: Option<Vec<Option<Anchor>>>,
    /// Bytes where a value without an anchor can start.
    inner_starts: [bool; 256],
    /// Characters compared so far.
    work: usize,
    /// What remains of the budget for `backward_prefix_starts`.
    steps_left: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Form {
    Text,
    /// Lowercase hex, matched in either case.
    Hex,
    /// SHA-256 or MD5 hex digest, matched in either case.
    Digest,
    /// A complete Base64 encoding, possibly wrapped over lines.
    Base64,
    /// The characters of a larger Base64 text that the value decides completely.
    Base64Inner {
        lead: bool,
        trail: bool,
    },
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[derive(Debug, Clone)]
struct SplitValue {
    value: String,
    /// Bytes after a capped prefix, used only to check continuation beyond the cap.
    continuation: String,
    ignore_case: bool,
    capped: bool,
}

fn bytes_match_mode(left: &[u8], right: &[u8], ignore_case: bool) -> bool {
    if ignore_case {
        left.eq_ignore_ascii_case(right)
    } else {
        left == right
    }
}

#[derive(Debug, Clone)]
struct PartialSecret {
    source: usize,
    bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
struct PartialIndex {
    secrets: Vec<PartialSecret>,
    starts: [bool; 256],
    windows: HashMap<[u8; MIN_SECRET_PIECE_LEN], Vec<(usize, usize)>>,
}

impl Default for PartialIndex {
    fn default() -> Self {
        Self {
            secrets: Vec::new(),
            starts: [false; 256],
            windows: HashMap::new(),
        }
    }
}

fn percent_encode_split(value: &str, all: bool, space_plus: bool, upper: bool) -> String {
    let mut encoded = String::new();
    for &byte in value.as_bytes() {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~');
        if !all && unreserved {
            encoded.push(byte as char);
        } else if space_plus && byte == b' ' {
            encoded.push('+');
        } else if upper {
            encoded.push_str(&format!("%{byte:02X}"));
        } else {
            encoded.push_str(&format!("%{byte:02x}"));
        }
    }
    encoded
}

fn json_unicode_escape(value: &str, only_non_ascii: bool, upper: bool) -> String {
    let mut out = String::new();
    for ch in value.chars() {
        if only_non_ascii && ch.is_ascii() {
            out.push(ch);
            continue;
        }
        let mut buffer = [0u16; 2];
        for unit in ch.encode_utf16(&mut buffer) {
            if upper {
                out.push_str(&format!("\\u{unit:04X}"));
            } else {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    out
}

fn single_char_unicode_escapes(value: &str, upper: bool) -> Vec<String> {
    let mut variants = Vec::new();
    if value.chars().count() > 128 {
        return variants;
    }
    for (index, ch) in value.char_indices() {
        let mut buffer = [0u16; 2];
        let mut escaped = String::new();
        for unit in ch.encode_utf16(&mut buffer) {
            if upper {
                escaped.push_str(&format!("\\u{unit:04X}"));
            } else {
                escaped.push_str(&format!("\\u{unit:04x}"));
            }
        }
        let after = index + ch.len_utf8();
        let variant = format!("{}{}{}", &value[..index], escaped, &value[after..]);
        if variant != value {
            variants.push(variant);
        }
    }
    variants
}

fn push_split_variant(variants: &mut Vec<String>, value: &str, variant: String) {
    if variant != value && !variants.contains(&variant) {
        variants.push(variant);
    }
}

fn split_encodings(value: &str) -> Vec<String> {
    let mut variants = Vec::new();
    if let Ok(quoted) = serde_json::to_string(value)
        && quoted.len() >= 2
    {
        let escaped = quoted[1..quoted.len() - 1].to_string();
        let slash_escaped = escaped.replace('/', r"\/");
        for variant in [escaped, slash_escaped] {
            push_split_variant(&mut variants, value, variant);
        }
        let current: Vec<String> = variants.clone();
        for base in current {
            if let Ok(quoted_twice) = serde_json::to_string(&base)
                && quoted_twice.len() >= 2
            {
                let twice = quoted_twice[1..quoted_twice.len() - 1].to_string();
                let twice_slash = twice.replace('/', r"\/");
                for variant in [twice, twice_slash] {
                    push_split_variant(&mut variants, value, variant);
                }
            }
        }
    }
    if value.len() <= 512 {
        for upper in [false, true] {
            for only_non_ascii in [false, true] {
                push_split_variant(
                    &mut variants,
                    value,
                    json_unicode_escape(value, only_non_ascii, upper),
                );
            }
            for variant in single_char_unicode_escapes(value, upper) {
                push_split_variant(&mut variants, value, variant);
            }
        }
    }
    let mut once = Vec::new();
    for all in [false, true] {
        for space_plus in [false, true] {
            if space_plus && !value.contains(' ') {
                continue;
            }
            for upper in [true, false] {
                let encoded = percent_encode_split(value, all, space_plus, upper);
                if encoded != value && !once.contains(&encoded) {
                    once.push(encoded);
                }
            }
        }
    }
    for encoded in once.clone() {
        push_split_variant(&mut variants, value, encoded);
    }
    for encoded in once {
        for all in [false, true] {
            for space_plus in [false, true] {
                if space_plus && !encoded.contains(' ') {
                    continue;
                }
                for upper in [true, false] {
                    push_split_variant(
                        &mut variants,
                        value,
                        percent_encode_split(&encoded, all, space_plus, upper),
                    );
                }
            }
        }
    }
    variants
}

fn add_partial_secret(index: &mut PartialIndex, source: usize, value: &str) {
    let bytes = value.as_bytes();
    if bytes.len() <= MIN_SECRET_PIECE_LEN
        || bytes.len() > MAX_PARTIAL_SECRET_LEN
        || is_word_like_id(value)
        || !bytes.iter().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'_' | b'-' | b'.' | b'/' | b'+' | b'=' | b'~')
        })
        || !bytes.iter().any(|byte| byte.is_ascii_alphabetic())
        || shannon_entropy(value) < MIN_SECRET_PIECE_ENTROPY
    {
        return;
    }
    let secret_index = index.secrets.len();
    index.secrets.push(PartialSecret {
        source,
        bytes: bytes.to_vec(),
    });
    for offset in 0..=bytes.len() - MIN_SECRET_PIECE_LEN {
        let mut key = [0u8; MIN_SECRET_PIECE_LEN];
        for (position, byte) in bytes[offset..offset + MIN_SECRET_PIECE_LEN]
            .iter()
            .enumerate()
        {
            key[position] = byte.to_ascii_lowercase();
        }
        let first = bytes[offset];
        index.starts[first.to_ascii_lowercase() as usize] = true;
        index.starts[first.to_ascii_uppercase() as usize] = true;
        index
            .windows
            .entry(key)
            .or_default()
            .push((secret_index, offset));
    }
}

const MIN_SECRET_PIECE_ENTROPY: f64 = 3.0;

const MD5_K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];
const MD5_SHIFT: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

fn md5_hex(bytes: &[u8]) -> String {
    let mut data = bytes.to_vec();
    let bit_len = (bytes.len() as u64).wrapping_mul(8);
    data.push(0x80);
    while data.len() % 64 != 56 {
        data.push(0);
    }
    data.extend_from_slice(&bit_len.to_le_bytes());
    let mut a0 = 0x6745_2301u32;
    let mut b0 = 0xefcd_ab89u32;
    let mut c0 = 0x98ba_dcfeu32;
    let mut d0 = 0x1032_5476u32;
    for chunk in data.as_chunks::<64>().0 {
        let words: Vec<u32> = chunk
            .as_chunks::<4>()
            .0
            .iter()
            .map(|word| u32::from_le_bytes(*word))
            .collect();
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for index in 0..64 {
            let (f, g) = match index {
                0..=15 => ((b & c) | (!b & d), index),
                16..=31 => ((d & b) | (!d & c), (5 * index + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * index + 5) % 16),
                _ => (c ^ (b | !d), (7 * index) % 16),
            };
            let f = f
                .wrapping_add(a)
                .wrapping_add(MD5_K[index])
                .wrapping_add(words[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(MD5_SHIFT[index]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut digest = [0u8; 16];
    digest[0..4].copy_from_slice(&a0.to_le_bytes());
    digest[4..8].copy_from_slice(&b0.to_le_bytes());
    digest[8..12].copy_from_slice(&c0.to_le_bytes());
    digest[12..16].copy_from_slice(&d0.to_le_bytes());
    hex_encode(&digest)
}

/// Add a value and its whole-value encodings. Per-character escapes are left to the matcher.
fn add_value_forms(value: &str, source: usize, forms: &mut BTreeMap<(String, Form), usize>) {
    let bytes = value.as_bytes();
    if bytes.is_empty() {
        return;
    }
    let mut insert = |text: String, form| {
        forms.entry((text, form)).or_insert(source);
    };
    insert(value.to_string(), Form::Text);
    if bytes.len() >= MIN_HEX_LEN {
        insert(hex_encode(bytes), Form::Hex);
    }
    insert(hex_encode(&Sha256::digest(bytes)), Form::Digest);
    insert(md5_hex(bytes), Form::Digest);
    let first_base64 = [
        STANDARD.encode(bytes),
        STANDARD_NO_PAD.encode(bytes),
        URL_SAFE.encode(bytes),
        URL_SAFE_NO_PAD.encode(bytes),
    ];
    for encoded in &first_base64 {
        insert(encoded.clone(), Form::Base64);
    }
    for encoded in &first_base64 {
        let encoded_bytes = encoded.as_bytes();
        for second in [
            STANDARD.encode(encoded_bytes),
            STANDARD_NO_PAD.encode(encoded_bytes),
            URL_SAFE.encode(encoded_bytes),
            URL_SAFE_NO_PAD.encode(encoded_bytes),
        ] {
            insert(second, Form::Base64);
        }
    }
    if bytes.len() < MIN_EMBEDDED_BASE64_LEN {
        return;
    }
    for offset in 0..3 {
        let mut padded = vec![0u8; offset];
        padded.extend_from_slice(bytes);
        let start = (offset * 8).div_ceil(6);
        let end = padded.len() * 8 / 6;
        let form = Form::Base64Inner {
            lead: offset > 0,
            trail: !padded.len().is_multiple_of(3),
        };
        for encoded in [STANDARD.encode(&padded), URL_SAFE.encode(&padded)] {
            insert(encoded[start..end].to_string(), form);
        }
    }
}

#[derive(Debug, Clone)]
struct ValueMatcher {
    chars: Vec<char>,
    form: Form,
    /// Position of the known value this spelling belongs to.
    source: usize,
    lead: bool,
    either_case: bool,
    suffix_min: Vec<usize>,
    suffix_max: Vec<usize>,
}

impl ValueMatcher {
    /// Precomputes where an encoding of the rarest (and latest) value character
    /// can end in the whole input; any real match must hit one of those ends.
    fn anchor_for(&self, bytes: &[u8]) -> Option<Anchor> {
        if self.suffix_min[0] < ANCHOR_MIN_RAW_LEN || bytes.len() < self.suffix_min[0] {
            return None;
        }
        let mut frequencies: HashMap<char, usize> = HashMap::new();
        for &ch in &self.chars {
            *frequencies.entry(ch).or_default() += 1;
        }
        let mut index = 0usize;
        let mut best_frequency = usize::MAX;
        for (candidate, &ch) in self.chars.iter().enumerate() {
            let frequency = frequencies[&ch];
            if frequency < best_frequency || (frequency == best_frequency && candidate > index) {
                index = candidate;
                best_frequency = frequency;
            }
        }
        let anchor_char = self.chars[index];
        let mut can_start = [false; 256];
        for &byte in b"%\\&" {
            can_start[byte as usize] = true;
        }
        for &byte in b"\r\n" {
            can_start[byte as usize] = self.is_base64();
        }
        let raw = anchor_char.encode_utf8(&mut [0u8; 4]).as_bytes()[0];
        can_start[raw as usize] = true;
        if self.either_case && anchor_char.is_ascii_alphabetic() {
            can_start[raw.to_ascii_lowercase() as usize] = true;
            can_start[raw.to_ascii_uppercase() as usize] = true;
        }
        can_start[b'+' as usize] |= anchor_char == ' ';
        can_start[b'/' as usize] |= anchor_char == '\\';
        let mut ends = Vec::new();
        for (start, &byte) in bytes.iter().enumerate() {
            if !can_start[byte as usize] {
                continue;
            }
            for &len in self
                .lengths(bytes, start, anchor_char, index > 0)
                .as_slice()
            {
                ends.push(start + len);
            }
        }
        ends.sort_unstable();
        ends.dedup();
        let prefix_before_min = self.suffix_min[0] - self.suffix_min[index];
        let prefix_before_max = self.suffix_max[0] - self.suffix_max[index];
        Some(Anchor {
            char_index: index,
            end_min_offset: prefix_before_min + anchor_char.len_utf8(),
            end_max_offset: prefix_before_max + self.max_char_len(anchor_char),
            prefix_before_min,
            prefix_before_max,
            suffix_max_after: self.suffix_max[index + 1],
            ends,
            escapes: bytes.iter().any(|&byte| is_break_byte(byte)),
        })
    }

    fn new(value: &str, form: Form, source: usize, either_case: bool) -> Self {
        let chars: Vec<char> = value.chars().collect();
        let mut matcher = Self {
            form,
            source,
            lead: matches!(form, Form::Base64Inner { lead: true, .. }),
            either_case,
            suffix_min: vec![0usize; chars.len() + 1],
            suffix_max: vec![0usize; chars.len() + 1],
            chars,
        };
        for index in (0..matcher.chars.len()).rev() {
            let ch = matcher.chars[index];
            matcher.suffix_min[index] = matcher.suffix_min[index + 1] + ch.len_utf8();
            matcher.suffix_max[index] = matcher.suffix_max[index + 1] + matcher.max_char_len(ch);
        }
        matcher
    }

    /// The unescaped spellings of the second character, or zeros when there is none in ASCII.
    fn second_bytes(&self) -> [u8; 2] {
        match self.chars.get(1) {
            Some(ch) if ch.is_ascii_alphabetic() && self.either_case => {
                [ch.to_ascii_lowercase() as u8, ch.to_ascii_uppercase() as u8]
            }
            Some(ch) if ch.is_ascii() => [*ch as u8, *ch as u8],
            _ => [0; 2],
        }
    }

    fn is_base64(&self) -> bool {
        matches!(self.form, Form::Base64 | Form::Base64Inner { .. })
    }

    fn max_char_len(&self, ch: char) -> usize {
        max_encoded_len(ch)
            + if self.is_base64() {
                MAX_LINE_BREAK_LEN
            } else {
                0
            }
    }

    /// Lengths of every spelling of `ch` at `pos`; `inner` characters may follow a line break.
    fn lengths(&self, bytes: &[u8], pos: usize, ch: char, inner: bool) -> Lengths {
        let mut lengths = matching_lengths(bytes, pos, ch, self.either_case);
        if inner && self.is_base64() {
            let skip = line_break_len(&bytes[pos..]);
            if skip > 0 && bytes.get(pos + skip) == Some(&(ch as u8)) {
                lengths.push(skip + 1);
            }
        }
        lengths
    }

    /// Lengths of every spelling of `ch` that ends at `end`.
    fn lengths_ending(&self, bytes: &[u8], end: usize, ch: char, escapes: bool) -> Lengths {
        let mut lengths = Lengths::default();
        if end == 0 {
            return lengths;
        }
        let try_from = |lengths: &mut Lengths, start: usize| {
            let len = end - start;
            if self
                .lengths(bytes, start, ch, true)
                .as_slice()
                .contains(&len)
            {
                lengths.push(len);
            }
        };
        let raw_len = ch.len_utf8();
        if ch.is_ascii() && bytes[end - 1] == ch as u8 && !is_escape_byte(ch as u8) {
            lengths.push(1);
        } else {
            try_from(&mut lengths, end - 1);
            if raw_len > 1 && end >= raw_len {
                try_from(&mut lengths, end - raw_len);
            }
        }
        if !escapes {
            return lengths;
        }
        let first = end.saturating_sub(self.max_char_len(ch));
        for (offset, &byte) in bytes[first..end - 1].iter().enumerate() {
            if is_break_byte(byte) {
                try_from(&mut lengths, first + offset);
            }
        }
        lengths
    }

    /// Longest byte length of an encoded form of the known value matching at the
    /// start of `bytes`; 0 when none matches.
    fn match_at(&self, bytes: &[u8], work: &mut usize) -> usize {
        let len = self.match_chars(bytes, work);
        let trail = matches!(self.form, Form::Base64Inner { trail: true, .. });
        if len > 0 && trail {
            let skip = line_break_len(&bytes[len..]);
            if bytes.get(len + skip).copied().is_some_and(is_base64_byte) {
                return len + skip + 1;
            }
        }
        len
    }

    fn match_chars(&self, bytes: &[u8], work: &mut usize) -> usize {
        // Follow the characters while there is one way to read them, which is nearly always.
        let mut pos = 0;
        for (index, &ch) in self.chars.iter().enumerate() {
            *work += usize::from(index >= FREE_COMPARISONS);
            if pos + self.suffix_min[index] > bytes.len() {
                return 0;
            }
            if ch.is_ascii() && bytes[pos] == ch as u8 && !is_escape_byte(bytes[pos]) {
                pos += 1;
                continue;
            }
            match self.lengths(bytes, pos, ch, index > 0).as_slice() {
                [] => return 0,
                [len] => pos += len,
                _ => {
                    let len = self.match_ambiguous(&bytes[pos..], index, work);
                    return if len > 0 { pos + len } else { 0 };
                }
            }
        }
        pos
    }

    /// Whether `bytes` runs out partway through the value.
    fn is_cut_by(&self, bytes: &[u8]) -> bool {
        let mut positions = BTreeSet::from([0usize]);
        for (index, &ch) in self.chars.iter().enumerate() {
            if positions.contains(&bytes.len()) {
                return index >= MIN_PARTIAL_CHARS;
            }
            positions = positions
                .into_iter()
                .flat_map(|pos| {
                    let lengths = self.lengths(bytes, pos, ch, index > 0);
                    lengths
                        .as_slice()
                        .iter()
                        .map(|len| pos + len)
                        .collect::<Vec<_>>()
                })
                .collect();
            if positions.is_empty() {
                return false;
            }
        }
        false
    }

    /// Follow every reading of the characters from `first` on at once.
    fn match_ambiguous(&self, bytes: &[u8], first: usize, work: &mut usize) -> usize {
        let max_len = self.suffix_max[first].min(bytes.len());
        let words = max_len / 64 + 1;
        let mut cur = vec![0u64; words];
        let mut next = vec![0u64; words];
        cur[0] = 1;
        let mut cur_start = 0usize;
        let mut cur_end = 0usize;
        let mut masks: HashMap<char, Vec<(usize, Vec<u64>)>> = HashMap::new();

        for (index, &ch) in self.chars.iter().enumerate().skip(first) {
            let mut popcount = 0;
            for word in &cur[cur_start..=cur_end] {
                popcount += word.count_ones() as usize;
                if popcount > SPARSE_POPCOUNT {
                    break;
                }
            }
            *work += popcount * 8 + cur_end - cur_start;
            let next_limit = bytes
                .len()
                .saturating_sub(self.suffix_min[index + 1])
                .min(max_len);
            let mut any_next = false;
            let mut next_start = words;
            let mut next_end = 0usize;

            if popcount <= SPARSE_POPCOUNT {
                for (word_index, slot) in cur.iter().enumerate().take(cur_end + 1).skip(cur_start) {
                    let mut word = *slot;
                    while word != 0 {
                        let bit = word.trailing_zeros() as usize;
                        word &= word - 1;
                        let pos = word_index * 64 + bit;
                        if pos >= bytes.len() {
                            continue;
                        }
                        for &len in self.lengths(bytes, pos, ch, index > 0).as_slice() {
                            let next_pos = pos + len;
                            if next_pos > next_limit {
                                continue;
                            }
                            let target = next_pos / 64;
                            next[target] |= 1u64 << (next_pos % 64);
                            if !any_next {
                                any_next = true;
                                next_start = target;
                                next_end = target;
                            } else {
                                next_start = next_start.min(target);
                                next_end = next_end.max(target);
                            }
                        }
                    }
                }
            } else {
                let char_masks = masks.entry(ch).or_insert_with(|| {
                    *work += max_len;
                    self.build_masks(bytes, ch, max_len, words)
                });
                // Every spelling is shorter than one word, so a shift reaches at most the next.
                for (len, mask) in char_masks.iter() {
                    let mut carried = 0;
                    let words = cur[cur_start..=cur_end].iter().zip(&mask[cur_start..]);
                    for ((word, allowed), out) in words.zip(&mut next[cur_start..]) {
                        let value = word & allowed;
                        *out |= (value << len) | carried;
                        carried = value >> (64 - len);
                    }
                    if let Some(out) = next.get_mut(cur_end + 1) {
                        *out |= carried;
                    }
                }
                any_next = true;
                next_start = cur_start;
                next_end = (cur_end + 1).min(words - 1);
                let limit_word = next_limit / 64;
                if next_start > limit_word {
                    any_next = false;
                } else {
                    next[limit_word] &= tail_mask(next_limit);
                    if next_end > limit_word {
                        next[(limit_word + 1)..=next_end].fill(0);
                        next_end = limit_word;
                    }
                    while next_start < next_end && next[next_start] == 0 {
                        next_start += 1;
                    }
                    while next_end > next_start && next[next_end] == 0 {
                        next_end -= 1;
                    }
                    if next[next_start] == 0 {
                        any_next = false;
                    }
                }
            }

            cur[cur_start..=cur_end].fill(0);
            std::mem::swap(&mut cur, &mut next);
            if !any_next {
                return 0;
            }
            cur_start = next_start;
            cur_end = next_end;
        }

        for word_index in (cur_start..=cur_end).rev() {
            let word = cur[word_index];
            if word != 0 {
                return word_index * 64 + (63 - word.leading_zeros() as usize);
            }
        }
        0
    }

    /// `known_lengths` keeps results between calls for the same matcher: a run of one character
    /// that has many spellings, such as a backslash, asks for the same ones again and again.
    #[allow(clippy::too_many_arguments)]
    fn backward_prefix_starts(
        &self,
        bytes: &[u8],
        anchor: &Anchor,
        anchor_start: usize,
        span_start: usize,
        span_end: usize,
        known_lengths: &mut HashMap<(usize, char), Lengths>,
        steps_left: &mut usize,
    ) -> Vec<usize> {
        let mut positions = vec![anchor_start];
        let mut next = Vec::new();
        for index in (0..anchor.char_index).rev() {
            let ch = self.chars[index];
            let remaining_min = self.suffix_min[0] - self.suffix_min[index];
            let remaining_max = self.suffix_max[0] - self.suffix_max[index];
            next.clear();
            *steps_left = steps_left.saturating_sub(positions.len());
            if *steps_left == 0 {
                return Vec::new();
            }
            for &end in &positions {
                let lengths = if anchor.escapes {
                    *known_lengths
                        .entry((end, ch))
                        .or_insert_with(|| self.lengths_ending(bytes, end, ch, true))
                } else {
                    self.lengths_ending(bytes, end, ch, false)
                };
                for &len in lengths.as_slice() {
                    let Some(start) = end.checked_sub(len) else {
                        continue;
                    };
                    if start <= span_start.saturating_add(remaining_min)
                        || start.saturating_sub(remaining_max) >= span_end
                    {
                        continue;
                    }
                    next.push(start);
                }
            }
            if next.is_empty() {
                return Vec::new();
            }
            if next.len() > 1 {
                next.sort_unstable();
                next.dedup();
            }
            std::mem::swap(&mut positions, &mut next);
        }
        positions.retain(|&start| start > span_start && start < span_end);
        positions
    }

    fn build_masks(
        &self,
        bytes: &[u8],
        ch: char,
        max_len: usize,
        words: usize,
    ) -> Vec<(usize, Vec<u64>)> {
        let mut by_len: Vec<(usize, Vec<u64>)> = Vec::new();
        for pos in 0..max_len {
            for &len in self.lengths(bytes, pos, ch, true).as_slice() {
                if pos + len > max_len {
                    continue;
                }
                let entry = match by_len.iter().position(|(known, _)| *known == len) {
                    Some(index) => index,
                    None => {
                        by_len.push((len, vec![0u64; words]));
                        by_len.len() - 1
                    }
                };
                by_len[entry].1[pos / 64] |= 1u64 << (pos % 64);
            }
        }
        by_len
    }
}

/// Remove the Base64 character whose bits mix the value with its neighbor, even when a line
/// break separates it from the matched characters. Keep the trailing line break.
fn pop_mixed_base64(out: &mut String, replaced_to: usize) -> bool {
    let tail_len = ["\\r\\n", "\\n", "\r\n", "\n"]
        .into_iter()
        .find(|line_break| out.ends_with(*line_break))
        .map_or(0, str::len);
    let body_len = out.len() - tail_len;
    if body_len <= replaced_to
        || !out
            .as_bytes()
            .get(body_len - 1)
            .copied()
            .is_some_and(is_base64_byte)
    {
        return false;
    }
    let tail = out.split_off(body_len);
    out.pop();
    out.push_str(&tail);
    true
}

/// Longest accepted line break inside Base64: an escaped `\r\n`.
const MAX_LINE_BREAK_LEN: usize = 4;

fn line_break_len(bytes: &[u8]) -> usize {
    ["\r\n", "\n", "\\r\\n", "\\n"]
        .iter()
        .find(|text| bytes.starts_with(text.as_bytes()))
        .map_or(0, |text| text.len())
}

fn is_escape_byte(byte: u8) -> bool {
    matches!(byte, b'%' | b'\\' | b'&')
}

/// Cheap check whether the escape at the start of `bytes` can stand for `ch`.
fn may_spell(bytes: &[u8], ch: char) -> bool {
    let next = bytes.get(1).copied().unwrap_or(0);
    match bytes[0] {
        b'%' => {
            let high = hex_value(next);
            let low = bytes.get(2).copied().and_then(hex_value);
            let first = ch.encode_utf8(&mut [0u8; 4]).as_bytes()[0];
            ch == '%'
                || (ch == ' '
                    && bytes.starts_with(b"%2")
                    && matches!(bytes.get(2), Some(b'B' | b'b')))
                || high.zip(low).is_some_and(|(high, low)| {
                    let byte = high * 16 + low;
                    matches!(byte, b'%' | b'\\' | b'/') || byte.eq_ignore_ascii_case(&first)
                })
        }
        b'\\' => {
            ch == '\\' || matches!(next, b'u' | b'x' | b'\\') || short_escape_byte(ch) == Some(next)
        }
        b'&' => ch == '&' || matches!(next, b'#' | b'a' | b'g' | b'l' | b'q'),
        _ => true,
    }
}

/// Bytes that can begin an escape, or a line break inside Base64.
fn is_break_byte(byte: u8) -> bool {
    is_escape_byte(byte) || matches!(byte, b'\r' | b'\n')
}

fn is_base64_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'-' | b'_')
}

/// A small set of match lengths.
#[derive(Debug, Clone, Copy, Default)]
struct Lengths {
    items: [usize; 8],
    count: usize,
}

impl Lengths {
    fn push(&mut self, len: usize) {
        if self.count < self.items.len() && !self.as_slice().contains(&len) {
            self.items[self.count] = len;
            self.count += 1;
        }
    }

    fn as_slice(&self) -> &[usize] {
        &self.items[..self.count]
    }
}

fn max_encoded_len(ch: char) -> usize {
    // Twice percent-encoded bytes, or JSON escapes escaped once more.
    let units = ch.len_utf16();
    (5 * ch.len_utf8()).max(8 * units).max(MAX_ESCAPED_LEN)
}

fn tail_mask(limit: usize) -> u64 {
    let bits = limit % 64 + 1;
    if bits == 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

fn hex_matches(actual: u8, nibble: u8) -> bool {
    hex_value(actual) == Some(nibble)
}

/// Match `raw` with every byte written as two hex digits after `prefix`.
fn matches_hex_bytes(bytes: &[u8], prefix: &[u8], raw: &[u8]) -> bool {
    let width = prefix.len() + 2;
    bytes.len() >= width * raw.len()
        && raw
            .iter()
            .zip(bytes.chunks_exact(width))
            .all(|(&byte, chunk)| {
                chunk.starts_with(prefix)
                    && hex_matches(chunk[width - 2], byte >> 4)
                    && hex_matches(chunk[width - 1], byte & 0x0f)
            })
}

/// Match the four hex digits of each UTF-16 unit after `prefix`, such as `\u`.
fn matches_unicode_escape(bytes: &[u8], prefix: &[u8], units: &[u16]) -> bool {
    let width = prefix.len() + 4;
    bytes.len() >= width * units.len()
        && units
            .iter()
            .zip(bytes.chunks_exact(width))
            .all(|(&unit, chunk)| {
                chunk.starts_with(prefix)
                    && (0..4).all(|digit| {
                        let nibble = (unit >> (12 - 4 * digit)) & 0x0f;
                        hex_matches(chunk[prefix.len() + digit as usize], nibble as u8)
                    })
            })
}

fn short_escape_byte(ch: char) -> Option<u8> {
    match ch {
        '"' => Some(b'"'),
        '\'' => Some(b'\''),
        '\\' => Some(b'\\'),
        '/' => Some(b'/'),
        '\u{08}' => Some(b'b'),
        '\u{0c}' => Some(b'f'),
        '\n' => Some(b'n'),
        '\r' => Some(b'r'),
        '\t' => Some(b't'),
        _ => None,
    }
}

/// Collect the length of every HTML character reference for `ch` at the start of `bytes`. The
/// `&` of a reference may itself be escaped, so `&amp;amp;` is both `&` and `&` plus `amp;`.
fn add_html_entities(lengths: &mut Lengths, bytes: &[u8], ch: char) {
    let named: &[u8] = match ch {
        '&' => b"amp;",
        '<' => b"lt;",
        '>' => b"gt;",
        '"' => b"quot;",
        '\'' => b"apos;",
        _ => b"",
    };
    for lead in [b"&".as_slice(), b"&amp;", b"\\u0026"] {
        let Some(rest) = bytes.strip_prefix(lead) else {
            continue;
        };
        if !named.is_empty() && rest.starts_with(named) {
            lengths.push(lead.len() + named.len());
            continue;
        }
        let (radix, skip) = match rest {
            [b'#', b'x' | b'X', ..] => (16, 2),
            [b'#', ..] => (10, 1),
            _ => continue,
        };
        let digits = rest[skip..]
            .iter()
            .take(MAX_ESCAPED_LEN - lead.len().max(6) - 3)
            .take_while(|byte| (**byte as char).is_digit(radix))
            .count();
        let end = skip + digits;
        let code = std::str::from_utf8(&rest[skip..end])
            .ok()
            .and_then(|text| u32::from_str_radix(text, radix).ok());
        if code == Some(ch as u32) && rest.get(end) == Some(&b';') {
            lengths.push(lead.len() + end + 1);
        }
    }
}

/// Collect the length of every spelling of `ch` at `pos`: raw, percent-encoded once or twice,
/// JSON-escaped once or twice, `\xNN`, or an HTML character reference.
fn add_encodings(lengths: &mut Lengths, bytes: &[u8], pos: usize, ch: char) {
    let rest = &bytes[pos..];
    let mut raw_buf = [0u8; 4];
    let raw = ch.encode_utf8(&mut raw_buf).as_bytes();
    if rest.starts_with(raw) {
        lengths.push(raw.len());
    }
    match rest.first() {
        Some(b'%') => {
            for prefix in [b"%".as_slice(), b"%25"] {
                if matches_hex_bytes(rest, prefix, raw) {
                    lengths.push((prefix.len() + 2) * raw.len());
                }
            }
            // A JSON escape that was then percent-encoded.
            if let Some(code) = short_escape_byte(ch)
                && matches_hex_bytes(rest, b"%", &[b'\\', code])
            {
                lengths.push(6);
            }
        }
        Some(b'\\') => {
            let slashes = rest
                .iter()
                .take(4)
                .take_while(|&&byte| byte == b'\\')
                .count();
            if let Some(code) = short_escape_byte(ch) {
                for count in 1..=slashes.min(3) {
                    // A backslash is escaped by one backslash, then by three.
                    if rest.get(count) == Some(&code) && (ch != '\\' || count != 2) {
                        lengths.push(count + 1);
                    }
                }
            }
            let mut unit_buf = [0u16; 2];
            let units = ch.encode_utf16(&mut unit_buf);
            for (unicode, byte) in [(r"\u", r"\x"), (r"\\u", r"\\x")] {
                if matches_unicode_escape(rest, unicode.as_bytes(), units) {
                    lengths.push((unicode.len() + 4) * units.len());
                }
                if matches_hex_bytes(rest, byte.as_bytes(), raw) {
                    lengths.push((byte.len() + 2) * raw.len());
                }
            }
            add_html_entities(lengths, rest, ch);
        }
        Some(b'&') => add_html_entities(lengths, rest, ch),
        _ => {}
    }
}

fn matching_lengths(bytes: &[u8], pos: usize, ch: char, either_case: bool) -> Lengths {
    let mut lengths = Lengths::default();
    add_encodings(&mut lengths, bytes, pos, ch);
    match ch {
        // URL parsing turns a backslash in a path into a slash.
        '\\' => add_encodings(&mut lengths, bytes, pos, '/'),
        ' ' if bytes.get(pos) == Some(&b'+') => lengths.push(1),
        // A form value that was percent-encoded again.
        ' ' if matches_hex_bytes(&bytes[pos..], b"%", b"+") => lengths.push(3),
        ch if either_case && ch.is_ascii_alphabetic() => {
            let other = if ch.is_ascii_lowercase() {
                ch.to_ascii_uppercase()
            } else {
                ch.to_ascii_lowercase()
            };
            add_encodings(&mut lengths, bytes, pos, other);
        }
        _ => {}
    }
    lengths
}

const MIN_GENERIC_SECRET_LEN: usize = 6;
const MIN_LOWERCASED_LEN: usize = 6;
const MAX_NESTED_JSON: usize = 3;

static BEARER_TOKEN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bBearer\s+([A-Za-z0-9._~+/=-]{8,})").unwrap());
static BASIC_TOKEN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bBasic\s+([A-Za-z0-9+/_-]{6,}={0,2})").unwrap());
static FORM_PAIR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(?:^|[?&#;\s"']|\\u0026)((?:[A-Za-z0-9_.-]|%[0-9A-Fa-f]{2})+)=([^&\s;"'<>]+)"#,
    )
    .unwrap()
});
/// Signatures that make a URL usable by whoever holds it.
static URL_SIGNATURE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(?:[?&;]|\\u0026)(?:x-amz-signature|x-amz-security-token|x-goog-signature|signature|sig)=([^&\s;"'<>\\]{16,})"#,
    )
    .unwrap()
});
static URL_PASSWORD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#":(?:\\?/){2}[^\s/:@"'<>\\]*:([^\s/@"'<>\\]+)@"#).unwrap());
static PRIVATE_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----([^"'<>{}]*?)(?:-----|["'<>{}]|$)"#,
    )
    .unwrap()
});
/// `"key": "value"` in text that is not one JSON document: NDJSON, cut-off JSON, or scripts.
static QUOTED_PAIR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"["']([A-Za-z0-9_. -]{1,128})["']\s*:\s*(?:("(?:[^"\\]|\\.)*)|'((?:[^'\\]|\\.)*))"#,
    )
    .unwrap()
});
static SET_COOKIE_VALUE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:^|,\s*)[^=;,\s]+=([^;,\r\n]*)").unwrap());

/// Scan a response body and sensitive response headers for credential-like values
/// not already known to the run, adding raw detected values to `known`.
pub fn collect_response_credentials(
    body: &str,
    headers: &BTreeMap<String, String>,
    known: &mut Findings,
) -> bool {
    let content_type = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .map(|(_, value)| value.as_str());
    let rules = known.rules().clone();
    let mut matched = scan_body_credentials(body, content_type, known);
    for (name, value) in headers {
        let name = name.to_ascii_lowercase();
        match name.as_str() {
            "authorization" | "proxy-authorization" => {
                let trimmed = value.trim();
                let credential = trimmed
                    .split_once(char::is_whitespace)
                    .map(|(_, rest)| rest.trim())
                    .unwrap_or(trimmed);
                matched |= insert_header_field(&name, trimmed, credential, known);
            }
            "set-cookie" => {
                for captures in SET_COOKIE_VALUE.captures_iter(value) {
                    let cookie = &captures[1];
                    let trimmed = cookie.trim();
                    if !trimmed.is_empty()
                        && trimmed.len() >= MIN_GENERIC_SECRET_LEN
                        && trimmed != "***"
                        && trimmed.chars().any(|ch| ch.is_ascii_alphanumeric())
                    {
                        insert_cookie_value(cookie, known);
                        matched = true;
                    }
                }
            }
            // Challenges name schemes and parameters, not credentials.
            "www-authenticate" | "proxy-authenticate" | "cookie" => continue,
            _ if rules.is_sensitive_header(&name) => {
                matched |= insert_header_field(&name, value, value, known);
            }
            _ => {}
        }
        matched |= scan_existing_body_patterns(value, known);
    }
    matched
}

fn insert_header_field(
    name: &str,
    display_value: &str,
    credential: &str,
    known: &mut Findings,
) -> bool {
    let display = display_value.trim();
    let credential = credential.trim();
    if credential.is_empty()
        || credential == "***"
        || !credential.chars().any(|ch| ch.is_ascii_alphanumeric())
    {
        return false;
    }
    let rule = format!("header:{name}");
    match field_strength(credential) {
        Strength::Contextual => {
            known.add_contextual(
                display.to_string(),
                rule,
                Location::Header(name.to_ascii_lowercase()),
            );
            true
        }
        strength => known.add_global(credential.to_string(), strength, rule),
    }
}

/// Learn credentials written literally in a request, so that dry runs and echoes hide them.
/// Unlike responses, opaque values under ordinary keys and named URL parameters are left
/// readable, so that a dry run still shows which plain variables were used.
pub fn collect_request_credentials(
    url: &str,
    headers: &[(String, String)],
    body: Option<&str>,
    known: &mut Findings,
) -> bool {
    let mut ignored_literals = BTreeSet::new();
    collect_request_credentials_into(url, headers, body, known, &mut ignored_literals)
}

fn collect_request_credentials_into(
    url: &str,
    headers: &[(String, String)],
    body: Option<&str>,
    known: &mut Findings,
    literals: &mut BTreeSet<String>,
) -> bool {
    let rules = known.rules().clone();
    let mut matched = scan_token_patterns(url, known);
    matched |= rules.scan_named_text(url, known);
    for (name, value) in headers {
        let header = BTreeMap::from([(name.clone(), value.clone())]);
        matched |= collect_response_credentials("", &header, known);
        if rules.is_sensitive_header(name) {
            matched |= insert_header_credential(name, value, known);
            record_header_literals(name, value, literals);
        }
    }
    let Some(body) = body else {
        return matched;
    };
    let content_type = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .map(|(_, value)| value.as_str());
    matched |= text_has_credential_shape_with_hint(body, content_type, known, literals);
    let boundary = multipart_boundary(headers);
    if let Some(boundary) = boundary.as_deref() {
        matched |= collect_multipart_field_values(body, boundary, known, literals);
    }
    matched |= collect_content_disposition_fields(body, boundary.as_deref(), known, literals);
    matched
}

pub fn register_sensitive_form_field(
    name: &str,
    value: &str,
    known: &mut Findings,
    literals: &mut BTreeSet<String>,
) -> bool {
    if known.rules().is_sensitive_key(name, false) {
        if value.is_empty() {
            return false;
        }
        insert_credential(value, known);
        record_literal(value, literals);
        let xml = decode_xml_entities(value);
        if xml != value {
            insert_credential(&xml, known);
            record_literal(&xml, literals);
        }
        for segment in value.split(['&', ';', ',', '\n', '\r']) {
            let segment = segment.trim();
            if !segment.is_empty() {
                insert_credential(segment, known);
                record_literal(segment, literals);
            }
        }
        return true;
    }
    let field = format!("{name}={value}");
    request_has_credentials("", &[], Some(&field), known, literals)
}

fn multipart_boundary(headers: &[(String, String)]) -> Option<String> {
    for (name, value) in headers {
        if !name.eq_ignore_ascii_case("content-type") {
            continue;
        }
        let lower = value.to_ascii_lowercase();
        let Some(position) = lower.find("boundary=") else {
            continue;
        };
        let rest = &value[position + "boundary=".len()..];
        let boundary = if let Some(quoted) = rest.strip_prefix('"') {
            quoted.split('"').next().unwrap_or("")
        } else {
            rest.split([';', ' ', '\t']).next().unwrap_or("")
        };
        if !boundary.is_empty() {
            return Some(boundary.to_string());
        }
    }
    None
}

/// True when the resolved request materials contain a recognizable credential, including literal
/// headers, URL parameters, and sensitive body keys, so redirects cannot leak them.
pub fn request_has_credentials(
    url: &str,
    headers: &[(String, String)],
    body: Option<&str>,
    known: &mut Findings,
    literals: &mut BTreeSet<String>,
) -> bool {
    let rules = known.rules().clone();
    let matched = collect_request_credentials_into(url, headers, body, known, literals);
    let sensitive_header = headers
        .iter()
        .any(|(name, _)| rules.is_sensitive_header(name));
    let sensitive_url = url_has_sensitive_parts(url, known, literals);
    matched || sensitive_header || sensitive_url
}

/// Register live file-body text so credentials or plain secrets echoed in output are redacted.
pub fn register_file_body_bytes(
    bytes: &[u8],
    headers: &[(String, String)],
    known: &mut Findings,
    literals: &mut BTreeSet<String>,
) {
    const MAX_REGISTERED_FILE_CHARS: usize = 4096;
    let text = String::from_utf8_lossy(bytes).replace('\u{FFFD}', "\n");
    let _ = request_has_credentials("", headers, Some(&text), known, literals);
    let trimmed = text.trim();
    if trimmed.len() <= MAX_REGISTERED_FILE_CHARS {
        let _ = insert_generic_secret(trimmed, known);
        record_literal(trimmed, literals);
    }
}

fn record_literal(value: &str, literals: &mut BTreeSet<String>) {
    let trimmed = value.trim();
    if trimmed.is_empty() || !trimmed.chars().any(|ch| ch.is_ascii_alphanumeric()) {
        return;
    }
    literals.insert(trimmed.to_string());
    if let Some(decoded) = percent_decode(trimmed) {
        literals.insert(decoded);
    }
}

fn record_header_literals(name: &str, value: &str, literals: &mut BTreeSet<String>) {
    if name.eq_ignore_ascii_case("authorization")
        || name.eq_ignore_ascii_case("proxy-authorization")
    {
        let trimmed = value.trim();
        let credential = trimmed
            .split_once(char::is_whitespace)
            .map(|(_, rest)| rest.trim())
            .unwrap_or(trimmed);
        record_literal(credential, literals);
    } else if name.eq_ignore_ascii_case("cookie") {
        for pair in value.split(';') {
            if let Some((_, cookie_value)) = pair.trim().split_once('=') {
                record_literal(cookie_value.trim().trim_matches('"'), literals);
            }
        }
    } else {
        record_literal(value, literals);
    }
}

fn url_has_sensitive_parts(
    url: &str,
    known: &mut Findings,
    literals: &mut BTreeSet<String>,
) -> bool {
    let rules = known.rules().clone();
    let Ok(parsed) = url::Url::parse(url) else {
        return false;
    };
    let mut matched = false;
    if !parsed.username().is_empty() {
        matched = true;
        insert_url_credential(parsed.username(), known);
        record_literal(parsed.username(), literals);
    }
    if let Some(password) = parsed.password() {
        matched = true;
        insert_url_credential(password, known);
        record_literal(password, literals);
    }
    for pair in parsed
        .query()
        .unwrap_or("")
        .split(['&', ';', ',', '\n', '\r'])
    {
        if pair.is_empty() {
            continue;
        }
        let (raw_key, raw_value) = pair.split_once('=').unwrap_or((pair, ""));
        let raw_key = raw_key.trim();
        let raw_key = raw_key.split_whitespace().last().unwrap_or(raw_key);
        let decoded_key = percent_decode(raw_key).unwrap_or_else(|| raw_key.to_string());
        if rules.is_sensitive_key(&decoded_key, false) {
            matched = true;
            if !raw_value.is_empty() {
                insert_url_credential(raw_value, known);
                record_literal(raw_value, literals);
            }
        }
    }
    matched
}

fn insert_url_credential(value: &str, known: &mut Findings) {
    insert_credential(value, known);
    if let Some(decoded) = percent_decode(value) {
        insert_credential(&decoded, known);
    }
}

fn text_has_credential_shape_with_hint(
    text: &str,
    content_type: Option<&str>,
    known: &mut Findings,
    literals: &mut BTreeSet<String>,
) -> bool {
    let format = detect_format(text, content_type);
    text_has_credential_shape_at(text, Some(format), known, literals, text.len().max(1))
}

fn text_has_credential_shape_at(
    text: &str,
    format: Option<Format>,
    known: &mut Findings,
    literals: &mut BTreeSet<String>,
    depth: usize,
) -> bool {
    let rules = known.rules().clone();
    let mut matched = scan_existing_body_patterns(text, known);
    matched |= collect_body_url_password_literals(text, known, literals);
    if let Some(json_matched) = scan_request_json(text, known, literals, depth, false) {
        return matched || json_matched;
    }
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        if let Some(line_matched) =
            scan_request_json(line.trim_end_matches(','), known, literals, depth, false)
        {
            matched |= line_matched;
        }
    }
    for pair in text.split(['&', '?', ';', ',', '\n', '\r']) {
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        if value.is_empty() {
            continue;
        }
        let key = key.trim();
        let key = key.split_whitespace().last().unwrap_or(key);
        let decoded_key = percent_decode(key);
        let decoded_or_key = decoded_key.as_deref().unwrap_or(key);
        if rules.is_sensitive_key(decoded_or_key, false) {
            matched = true;
            let raw = extract_pair_value(value);
            insert_credential(&raw, known);
            record_literal(&raw, literals);
            let xml_decoded = decode_xml_entities(&raw);
            if xml_decoded != raw {
                insert_credential(&xml_decoded, known);
                record_literal(&xml_decoded, literals);
            }
            if let Some(decoded) = percent_decode(&raw)
                && decoded != raw
            {
                insert_credential(&decoded, known);
            }
        }
    }
    let braces = BraceIndex::new(text);
    let mut unclosed = UnclosedScan::default();
    let quoted = collect_sensitive_quoted_pairs(
        text,
        known,
        literals,
        depth.saturating_sub(1),
        &braces,
        &mut unclosed,
    );
    let unquoted = collect_unquoted_sensitive_pairs(
        text,
        known,
        literals,
        depth.saturating_sub(1),
        &braces,
        &mut unclosed,
    );
    let xml = collect_sensitive_xml_elements(text, known, literals, depth.saturating_sub(1));
    let form_pattern = has_sensitive_form_pair(text, &rules);
    let format = format.unwrap_or_else(|| detect_format(text, None));
    let mut fields = parse_fields(format, text);
    fields.extend(parse_line_fields(text));
    let prefix = if format == Format::Form {
        "form"
    } else {
        "key"
    };
    let fields = insert_field_values(&fields, known, literals, prefix, &rules);
    matched || quoted || unquoted || xml || form_pattern || fields
}

fn content_disposition_field_name(line: &str) -> Option<String> {
    const HEADER: &str = "content-disposition:";
    let line = line.trim();
    let prefix = line.get(..HEADER.len())?;
    if !prefix.eq_ignore_ascii_case(HEADER) {
        return None;
    }
    let args = line.get(HEADER.len()..)?;
    args.split(';').find_map(|segment| {
        let (key, value) = segment.split_once('=')?;
        key.trim().eq_ignore_ascii_case("name").then(|| {
            value
                .trim()
                .trim_matches(|ch| ch == '"' || ch == '\'')
                .to_string()
        })
    })
}

fn content_disposition_sensitivity(line: &str, rules: &RedactionRules) -> Option<bool> {
    content_disposition_field_name(line).map(|name| rules.is_sensitive_key(&name, false))
}

fn register_multipart_value(
    value: &str,
    known: &mut Findings,
    literals: &mut BTreeSet<String>,
) -> bool {
    let value = value.trim_end_matches(['\r', '\n']).trim();
    if value.is_empty() {
        return false;
    }
    let mut matched = true;
    insert_credential(value, known);
    record_literal(value, literals);
    if value.len() <= 4096 {
        for line in value.lines() {
            let line = line.trim();
            if !line.is_empty() {
                let _ = insert_generic_secret(line, known);
                record_literal(line, literals);
            }
            let stripped = line.trim_start_matches('-').trim();
            if !stripped.is_empty() && stripped != line {
                let _ = insert_generic_secret(stripped, known);
                record_literal(stripped, literals);
            }
        }
    }
    matched |= text_has_credential_shape_at(value, None, known, literals, value.len().max(1));
    matched
}

fn collect_multipart_field_values(
    text: &str,
    boundary: &str,
    known: &mut Findings,
    literals: &mut BTreeSet<String>,
) -> bool {
    let rules = known.rules().clone();
    let delimiter = format!("--{boundary}");
    let mut matched = false;
    for chunk in text.split(&delimiter).skip(1) {
        if chunk.starts_with("--") {
            break;
        }
        let chunk = chunk.trim_start_matches(['\r', '\n']);
        let (header_block, content_start) = if let Some(position) = chunk.find("\r\n\r\n") {
            (&chunk[..position], position + 4)
        } else if let Some(position) = chunk.find("\n\n") {
            (&chunk[..position], position + 2)
        } else {
            continue;
        };
        let Some(name) = header_block
            .lines()
            .find_map(content_disposition_field_name)
        else {
            continue;
        };
        if !rules.is_sensitive_key(&name, false) {
            continue;
        }
        matched |= register_multipart_value(&chunk[content_start..], known, literals);
    }
    matched
}

fn is_mime_header_line(line: &str) -> bool {
    let line = line.trim_start();
    let Some((name, _)) = line.split_once(':') else {
        return false;
    };
    let name = name.trim();
    [
        "content-type",
        "content-transfer-encoding",
        "content-id",
        "content-location",
        "content-description",
        "content-language",
        "content-md5",
        "content-disposition",
        "mime-version",
    ]
    .iter()
    .any(|known| name.eq_ignore_ascii_case(known))
}

fn collect_content_disposition_fields(
    text: &str,
    boundary: Option<&str>,
    known: &mut Findings,
    literals: &mut BTreeSet<String>,
) -> bool {
    let rules = known.rules().clone();
    let delimiter = boundary.map(|boundary| format!("--{boundary}"));
    let closing_delimiter = delimiter.as_ref().map(|delimiter| format!("{delimiter}--"));
    let mut matched = false;
    let mut offset = 0usize;
    let mut pending_sensitive = false;
    let mut value_start: Option<usize> = None;
    for chunk in text.split_inclusive('\n') {
        let line_start = offset;
        offset += chunk.len();
        let line = chunk.trim_end_matches(['\r', '\n']);
        if let (Some(delimiter), Some(closing_delimiter)) =
            (delimiter.as_deref(), closing_delimiter.as_deref())
        {
            let trimmed = line.trim();
            if trimmed == delimiter || trimmed == closing_delimiter {
                if let Some(start) = value_start.take() {
                    matched |= register_multipart_value(&text[start..line_start], known, literals);
                }
                pending_sensitive = false;
                continue;
            }
        }
        if value_start.is_some() {
            if content_disposition_sensitivity(line, &rules).is_some() {
                let start = value_start.take().unwrap();
                matched |= register_multipart_value(&text[start..line_start], known, literals);
            } else {
                continue;
            }
        }
        if pending_sensitive {
            if line.trim().is_empty() {
                pending_sensitive = false;
                value_start = Some(offset);
            } else if let Some(sensitive) = content_disposition_sensitivity(line, &rules) {
                pending_sensitive = sensitive;
            } else if is_mime_header_line(line) {
                // Keep waiting for the blank line between MIME headers and content.
            } else {
                pending_sensitive = false;
                value_start = Some(line_start);
            }
            continue;
        }
        if let Some(sensitive) = content_disposition_sensitivity(line, &rules) {
            pending_sensitive = sensitive;
        }
    }
    if let Some(start) = value_start {
        matched |= register_multipart_value(&text[start..], known, literals);
    }
    matched
}

/// Scan valid JSON with a streaming visitor so duplicate keys and every array element are visited.
fn insert_request_sensitive(
    text: &str,
    known: &mut Findings,
    literals: &mut BTreeSet<String>,
    rule: Option<&String>,
) {
    record_literal(text, literals);
    if let Some(rule) = rule {
        if text.trim().len() >= MIN_GENERIC_SECRET_LEN {
            known.add_certain(text.to_string(), rule.clone());
        }
    } else {
        insert_credential(text, known);
    }
}

fn scan_request_json_raw(
    raw: &str,
    sensitive: bool,
    rule: Option<String>,
    depth: usize,
    known: &mut Findings,
    literals: &mut BTreeSet<String>,
) -> bool {
    let mut source = serde_json::Deserializer::from_str(raw);
    let scan = RequestJsonScan {
        sensitive,
        rule,
        depth,
        known,
        literals,
    };
    scan.deserialize(&mut source).unwrap_or(false)
}

fn scan_request_json(
    text: &str,
    known: &mut Findings,
    literals: &mut BTreeSet<String>,
    depth: usize,
    initial_sensitive: bool,
) -> Option<bool> {
    let mut found = known.same_rules();
    let mut found_literals = BTreeSet::new();
    let mut source = serde_json::Deserializer::from_str(text);
    let scan = RequestJsonScan {
        sensitive: initial_sensitive,
        rule: None,
        depth,
        known: &mut found,
        literals: &mut found_literals,
    };
    let matched = scan.deserialize(&mut source).ok()?;
    if source.end().is_err() {
        return None;
    }
    known.merge_global(&found);
    literals.extend(found_literals);
    Some(matched)
}

struct RequestJsonScan<'a> {
    sensitive: bool,
    /// Set when a user-configured key matched, so even short values are hidden.
    rule: Option<String>,
    depth: usize,
    known: &'a mut Findings,
    literals: &'a mut BTreeSet<String>,
}

impl<'de> DeserializeSeed<'de> for RequestJsonScan<'_> {
    type Value = bool;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<bool, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for RequestJsonScan<'_> {
    type Value = bool;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JSON")
    }

    fn visit_unit<E>(self) -> Result<bool, E> {
        Ok(false)
    }

    fn visit_bool<E>(self, value: bool) -> Result<bool, E> {
        if self.sensitive {
            let text = if value { "true" } else { "false" };
            insert_request_sensitive(text, self.known, self.literals, self.rule.as_ref());
        }
        Ok(self.sensitive)
    }

    fn visit_i64<E>(self, value: i64) -> Result<bool, E> {
        if self.sensitive {
            let text = value.to_string();
            insert_request_sensitive(&text, self.known, self.literals, self.rule.as_ref());
        }
        Ok(self.sensitive)
    }

    fn visit_u64<E>(self, value: u64) -> Result<bool, E> {
        if self.sensitive {
            let text = value.to_string();
            insert_request_sensitive(&text, self.known, self.literals, self.rule.as_ref());
        }
        Ok(self.sensitive)
    }

    fn visit_f64<E>(self, value: f64) -> Result<bool, E> {
        if self.sensitive {
            let text = value.to_string();
            insert_request_sensitive(&text, self.known, self.literals, self.rule.as_ref());
        }
        Ok(self.sensitive)
    }

    fn visit_str<E>(self, text: &str) -> Result<bool, E> {
        let mut matched = false;
        if self.sensitive && !text.is_empty() {
            matched = true;
            insert_request_sensitive(text, self.known, self.literals, self.rule.as_ref());
        }
        if self.depth > 0 && !text.is_empty() {
            matched |=
                text_has_credential_shape_at(text, None, self.known, self.literals, self.depth - 1);
        }
        Ok(matched)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<bool, A::Error> {
        let known = self.known;
        let literals = self.literals;
        let mut matched = false;
        while let Some(item) = items.next_element_seed(RequestJsonScan {
            sensitive: self.sensitive,
            rule: self.rule.clone(),
            depth: self.depth,
            known: &mut *known,
            literals: &mut *literals,
        })? {
            matched |= item;
        }
        Ok(matched)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> Result<bool, A::Error> {
        let known = self.known;
        let literals = self.literals;
        let depth = self.depth;
        let base_sensitive = self.sensitive;
        let base_rule = self.rule;
        let rules = known.rules().clone();
        let mut matched = false;
        let mut pending_name: Option<String> = None;
        let mut deferred: Vec<Box<RawValue>> = Vec::new();
        while let Some(key) = entries.next_key::<Cow<'de, str>>()? {
            if key.eq_ignore_ascii_case("name") {
                let raw = entries.next_value_seed(RawValueSeed)?;
                let raw_text = raw.get();
                let sensitive = base_sensitive || rules.is_sensitive_key("name", base_sensitive);
                let rule = if rules.key_matches("name") {
                    Some("key:name".to_string())
                } else {
                    base_rule.clone()
                };
                matched |= scan_request_json_raw(
                    raw_text,
                    sensitive,
                    rule,
                    depth,
                    &mut *known,
                    &mut *literals,
                );
                pending_name = raw_text
                    .trim_start()
                    .starts_with('"')
                    .then(|| serde_json::from_str::<String>(raw_text).ok())
                    .flatten();
                continue;
            }
            let pair_sensitive = key.eq_ignore_ascii_case("value")
                && pending_name
                    .as_deref()
                    .is_some_and(|name| rules.is_sensitive_key(name, false));
            let key_sensitive = rules.is_sensitive_key(&key, base_sensitive);
            let sensitive = base_sensitive || key_sensitive || pair_sensitive;
            if key.eq_ignore_ascii_case("value") && !sensitive {
                deferred.push(entries.next_value_seed(RawValueSeed)?);
                continue;
            }
            let rule = if rules.key_matches(&key) {
                Some(format!("key:{}", key.to_ascii_lowercase()))
            } else if pair_sensitive
                && pending_name
                    .as_deref()
                    .is_some_and(|name| rules.key_matches(name))
            {
                pending_name
                    .as_deref()
                    .map(|name| format!("key:{}", name.to_ascii_lowercase()))
            } else {
                base_rule.clone()
            };
            let value = entries.next_value_seed(RequestJsonScan {
                sensitive,
                rule,
                depth,
                known: &mut *known,
                literals: &mut *literals,
            })?;
            matched |= value;
        }
        for raw in deferred {
            let pair_sensitive = pending_name
                .as_deref()
                .is_some_and(|name| rules.is_sensitive_key(name, false));
            let sensitive =
                base_sensitive || rules.is_sensitive_key("value", base_sensitive) || pair_sensitive;
            let rule = if pair_sensitive
                && pending_name
                    .as_deref()
                    .is_some_and(|name| rules.key_matches(name))
            {
                pending_name
                    .as_deref()
                    .map(|name| format!("key:{}", name.to_ascii_lowercase()))
            } else {
                base_rule.clone()
            };
            matched |= scan_request_json_raw(raw.get(), sensitive, rule, depth, known, literals);
        }
        Ok(matched)
    }
}

fn collect_xml_attribute_values(
    text: &str,
    tag_sensitive: bool,
    parent_sensitive: bool,
    known: &mut Findings,
    literals: &mut BTreeSet<String>,
    depth: usize,
) -> bool {
    let rules = known.rules().clone();
    let bytes = text.as_bytes();
    let mut index = 0;
    let mut matched = false;
    while index < bytes.len() {
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        if index >= bytes.len() {
            break;
        }
        let name_start = index;
        while index < bytes.len() {
            let ch = text[index..].chars().next().unwrap();
            if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | ':' | '.') {
                index += ch.len_utf8();
            } else {
                break;
            }
        }
        let name = &text[name_start..index];
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        if name.is_empty() {
            let ch = text[index..].chars().next().unwrap();
            index += ch.len_utf8();
            continue;
        }
        if index >= bytes.len() || bytes[index] != b'=' {
            let ch = text[index..].chars().next().unwrap_or('\0');
            index += if ch == '\0' { 1 } else { ch.len_utf8() };
            continue;
        }
        index += 1;
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        if index >= bytes.len() {
            break;
        }
        let (raw, next) = if bytes[index] == b'"' || bytes[index] == b'\'' {
            let quote = bytes[index];
            let value_start = index + 1;
            let end = text[value_start..]
                .find(quote as char)
                .map(|relative| value_start + relative)
                .unwrap_or(bytes.len());
            (
                &text[value_start..end],
                if end < bytes.len() { end + 1 } else { end },
            )
        } else {
            let value_start = index;
            let end = text[value_start..]
                .char_indices()
                .find(|(_, ch)| ch.is_whitespace() || matches!(ch, '/' | '>'))
                .map(|(offset, _)| value_start + offset)
                .unwrap_or(bytes.len());
            (&text[value_start..end], end)
        };
        if tag_sensitive || rules.is_sensitive_key(name, parent_sensitive) {
            matched |= register_xml_value(raw, known, literals, depth);
        }
        index = next;
    }
    matched
}

fn register_xml_value(
    value: &str,
    known: &mut Findings,
    literals: &mut BTreeSet<String>,
    depth: usize,
) -> bool {
    let decoded = decode_xml_entities(value);
    let mut matched = false;
    for candidate in [value.trim(), decoded.trim()] {
        if candidate.is_empty() {
            continue;
        }
        matched = true;
        insert_credential(candidate, known);
        record_literal(candidate, literals);
    }
    if depth > 0 && !decoded.trim().is_empty() {
        matched |= text_has_credential_shape_at(decoded.trim(), None, known, literals, depth - 1);
    }
    matched
}

fn find_xml_closing_tag(text: &str, start: usize, name: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut depth = 1usize;
    let mut index = start;
    while index < text.len() {
        let rest = &text[index..];
        if rest.starts_with("<!--") {
            index += rest.find("-->")? + 3;
        } else if rest.starts_with("<![CDATA[") {
            index += rest.find("]]>")? + 3;
        } else if let Some(after_slash) = rest.strip_prefix("</") {
            let boundary_ok = after_slash.strip_prefix(name).is_some_and(|tail| {
                tail.is_empty()
                    || tail.starts_with(|ch: char| ch.is_ascii_whitespace() || ch == '>')
            });
            let tag_end = find_xml_tag_end(text, index + 1)?;
            if boundary_ok {
                depth -= 1;
                if depth == 0 {
                    return Some(index);
                }
            }
            index = tag_end + 1;
        } else if rest.starts_with("<!") || rest.starts_with("<?") {
            index = find_xml_tag_end(text, index + 1)? + 1;
        } else if rest.starts_with('<') {
            let mut cursor = index + 1;
            while cursor < bytes.len()
                && (bytes[cursor].is_ascii_alphanumeric()
                    || matches!(bytes[cursor], b'_' | b'-' | b':' | b'.'))
            {
                cursor += 1;
            }
            let tag_name = &text[index + 1..cursor];
            let tag_end = find_xml_tag_end(text, cursor)?;
            if tag_name == name && !(tag_end > 0 && bytes[tag_end - 1] == b'/') {
                depth += 1;
            }
            index = tag_end + 1;
        } else {
            index += rest.find('<')?;
        }
    }
    None
}

fn extract_xml_parts(content: &str) -> (String, Vec<String>) {
    let mut out = String::with_capacity(content.len());
    let mut comments = Vec::new();
    let mut index = 0;
    while index < content.len() {
        let rest = &content[index..];
        if let Some(after) = rest.strip_prefix("<!--") {
            if let Some(end) = after.find("-->") {
                comments.push(after[..end].to_string());
                index += "<!--".len() + end + 3;
            } else {
                out.push_str(after);
                break;
            }
        } else if let Some(after) = rest.strip_prefix("<![CDATA[") {
            if let Some(end) = after.find("]]>") {
                out.push_str(&after[..end]);
                index += "<![CDATA[".len() + end + 3;
            } else {
                out.push_str(after);
                break;
            }
        } else if rest.starts_with('<') {
            if let Some(end) = rest.find('>') {
                index += end + 1;
            } else {
                out.push_str(rest);
                break;
            }
        } else {
            let end = rest.find('<').unwrap_or(rest.len());
            out.push_str(&rest[..end]);
            index += end;
        }
    }
    (out, comments)
}

fn collect_sensitive_xml_elements(
    text: &str,
    known: &mut Findings,
    literals: &mut BTreeSet<String>,
    depth: usize,
) -> bool {
    let rules = known.rules().clone();
    let bytes = text.as_bytes();
    let mut index = 0;
    let mut matched = false;
    let mut active_sensitive_end: Option<usize> = None;
    while let Some(relative) = text[index..].find('<') {
        let start = index + relative;
        if active_sensitive_end.is_some_and(|end| start >= end) {
            active_sensitive_end = None;
        }
        let mut cursor = start + 1;
        if cursor >= bytes.len() {
            break;
        }
        if matches!(bytes[cursor], b'/' | b'!' | b'?') {
            index = start + 1;
            continue;
        }
        let name_start = cursor;
        while cursor < bytes.len()
            && (bytes[cursor].is_ascii_alphanumeric()
                || matches!(bytes[cursor], b'_' | b'-' | b':' | b'.'))
        {
            cursor += 1;
        }
        if cursor == name_start {
            index = start + 1;
            continue;
        }
        let name = &text[name_start..cursor];
        let local = name.rsplit(':').next().unwrap_or(name);
        let parent_sensitive = active_sensitive_end.is_some();
        let tag_sensitive = rules.is_sensitive_key(local, parent_sensitive);
        let Some(tag_end) = find_xml_tag_end(text, cursor) else {
            if cursor < text.len() {
                matched |= collect_xml_attribute_values(
                    &text[cursor..],
                    tag_sensitive,
                    parent_sensitive,
                    known,
                    literals,
                    depth,
                );
            }
            break;
        };
        let self_closing = tag_end > 0 && bytes[tag_end - 1] == b'/';
        let attributes_end = if self_closing { tag_end - 1 } else { tag_end };
        if cursor < attributes_end {
            matched |= collect_xml_attribute_values(
                &text[cursor..attributes_end],
                tag_sensitive,
                parent_sensitive,
                known,
                literals,
                depth,
            );
        }
        if !tag_sensitive || self_closing {
            index = tag_end + 1;
            continue;
        }
        if active_sensitive_end.is_some() {
            index = tag_end + 1;
            continue;
        }
        let content_end = find_xml_closing_tag(text, tag_end + 1, name).unwrap_or(text.len());
        let content = &text[tag_end + 1..content_end];
        let (raw_content, comments) = extract_xml_parts(content);
        let decoded = decode_xml_entities(&raw_content);
        for value in [raw_content.trim(), decoded.trim()] {
            if value.is_empty() {
                continue;
            }
            matched = true;
            insert_credential(value, known);
            record_literal(value, literals);
        }
        for comment in comments {
            let decoded_comment = decode_xml_entities(&comment);
            for value in [comment.trim(), decoded_comment.trim()] {
                if value.is_empty() {
                    continue;
                }
                matched = true;
                insert_credential(value, known);
                record_literal(value, literals);
            }
        }
        if depth > 0 && !decoded.trim().is_empty() {
            matched |=
                text_has_credential_shape_at(decoded.trim(), None, known, literals, depth - 1);
        }
        active_sensitive_end = Some(content_end);
        index = tag_end + 1;
    }
    matched
}

fn collect_sensitive_quoted_pairs(
    text: &str,
    known: &mut Findings,
    literals: &mut BTreeSet<String>,
    depth: usize,
    braces: &BraceIndex,
    unclosed: &mut UnclosedScan,
) -> bool {
    let rules = known.rules().clone();
    let bytes = text.as_bytes();
    let mut index = 0;
    let mut matched = false;
    while index < bytes.len() {
        let quote = bytes[index];
        if quote != b'"' && quote != b'\'' {
            index += 1;
            continue;
        }
        let backslashes = bytes[..index]
            .iter()
            .rev()
            .take_while(|&&byte| byte == b'\\')
            .count();
        if backslashes % 2 == 1 {
            index += 1;
            continue;
        }
        let start = index + 1;
        let mut end = start;
        let mut escaped = false;
        while end < bytes.len() {
            match bytes[end] {
                b'\\' if !escaped => escaped = true,
                byte if byte == quote && !escaped => break,
                _ => escaped = false,
            }
            end += 1;
        }
        if end >= bytes.len() {
            index += 1;
            continue;
        }
        let key = decode_quoted_text(text, index, end, quote);
        let mut after = end + 1;
        while after < bytes.len() && bytes[after].is_ascii_whitespace() {
            after += 1;
        }
        if after < bytes.len() && bytes[after] == b':' {
            let sensitive = rules.is_sensitive_key(&key, false);
            matched |= collect_quoted_value(
                text,
                after + 1,
                sensitive,
                known,
                literals,
                depth,
                braces,
                unclosed,
            );
            index = end + 1;
        } else {
            index += 1;
        }
    }
    matched
}

fn extract_pair_value(value: &str) -> String {
    let trimmed = value.trim();
    let raw = if let Some(rest) = trimmed.strip_prefix('"') {
        let end = rest.find('"').unwrap_or(rest.len());
        &rest[..end]
    } else if let Some(rest) = trimmed.strip_prefix('\'') {
        let end = rest.find('\'').unwrap_or(rest.len());
        &rest[..end]
    } else {
        let end = trimmed.find(['>', '<', ')']).unwrap_or(trimmed.len());
        trimmed[..end].trim_end()
    };
    clean_pair_value(raw)
}

fn decode_quoted_text(text: &str, index: usize, end: usize, quote: u8) -> String {
    let raw = &text[index + 1..end];
    if quote == b'"' {
        serde_json::from_str::<String>(&text[index..end + 1]).unwrap_or_else(|_| raw.to_string())
    } else {
        raw.replace("\\'", "'").replace("\\\\", "\\")
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_quoted_value(
    text: &str,
    start: usize,
    sensitive: bool,
    known: &mut Findings,
    literals: &mut BTreeSet<String>,
    depth: usize,
    braces: &BraceIndex,
    unclosed: &mut UnclosedScan,
) -> bool {
    let bytes = text.as_bytes();
    let mut index = start;
    while index < bytes.len() && bytes[index].is_ascii_whitespace() {
        index += 1;
    }
    let Some(&first) = bytes.get(index) else {
        return false;
    };
    if text[index..].starts_with("\"\"\"") {
        let mut end = index + 3;
        let mut closed = false;
        while end < bytes.len() {
            if bytes[end..].starts_with(b"\\\"\"\"") {
                end += 4;
                continue;
            }
            if bytes[end..].starts_with(b"\"\"\"") {
                closed = true;
                break;
            }
            end += 1;
        }
        if !closed {
            return scan_sensitive_fragment(&text[index..], known, literals, depth, sensitive);
        }
        let value = &text[index + 3..end];
        let mut matched = false;
        if sensitive && !value.is_empty() {
            matched = true;
            insert_credential(value, known);
            record_literal(value, literals);
        }
        if depth > 0 && !value.is_empty() {
            matched |= text_has_credential_shape_at(value, None, known, literals, depth - 1);
        }
        return matched;
    }
    match first {
        b'"' | b'\'' => {
            let mut end = index + 1;
            let mut escaped = false;
            while end < bytes.len() {
                match bytes[end] {
                    b'\\' if !escaped => escaped = true,
                    byte if byte == first && !escaped => break,
                    _ => escaped = false,
                }
                end += 1;
            }
            if end >= bytes.len() {
                let raw = &text[index + 1..];
                if sensitive {
                    return scan_sensitive_fragment(
                        &text[index..],
                        known,
                        literals,
                        depth,
                        sensitive,
                    );
                }
                let unescaped = raw
                    .replace("\\\"", "\"")
                    .replace("\\'", "'")
                    .replace("\\\\", "\\");
                return text_has_credential_shape_at(
                    &unescaped,
                    None,
                    known,
                    literals,
                    depth.saturating_sub(1),
                );
            }
            if end <= index + 1 {
                return false;
            }
            let value = decode_quoted_text(text, index, end, first);
            let mut matched = false;
            if sensitive && !value.is_empty() {
                matched = true;
                insert_credential(&value, known);
                record_literal(&value, literals);
            }
            if depth > 0 && !value.is_empty() {
                matched |= text_has_credential_shape_at(&value, None, known, literals, depth - 1);
            }
            matched
        }
        b'{' | b'[' if sensitive => {
            let Some(end) = braces.matching_end(index) else {
                return unclosed.scan(text, index, known, literals, depth, sensitive);
            };
            let nested = &text[index..=end];
            if let Some(matched) =
                scan_request_json(nested, known, literals, depth.saturating_sub(1), true)
            {
                return matched;
            }
            scan_sensitive_fragment(nested, known, literals, depth, sensitive)
        }
        b',' | b'}' | b']' | b'{' | b'[' => false,
        b'n' if starts_with_null_token(text, index) => false,
        _ if !sensitive => false,
        _ => {
            let end = text[index..]
                .char_indices()
                .find(|(_, ch)| ch.is_whitespace() || matches!(ch, ',' | '}' | ']'))
                .map(|(offset, _)| index + offset)
                .unwrap_or(bytes.len());
            let token = &text[index..end];
            if token.is_empty() {
                false
            } else {
                insert_credential(token, known);
                record_literal(token, literals);
                true
            }
        }
    }
}

fn collect_unquoted_sensitive_pairs(
    text: &str,
    known: &mut Findings,
    literals: &mut BTreeSet<String>,
    depth: usize,
    braces: &BraceIndex,
    unclosed: &mut UnclosedScan,
) -> bool {
    let rules = known.rules().clone();
    let bytes = text.as_bytes();
    let mut matched = false;
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b':' {
            index += 1;
            continue;
        }
        let mut end = index;
        while end > 0 && bytes[end - 1].is_ascii_whitespace() {
            end -= 1;
        }
        let mut start = end;
        while start > 0 {
            let byte = bytes[start - 1];
            if byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-') {
                start -= 1;
            } else {
                break;
            }
        }
        if start < end && rules.is_sensitive_key(&text[start..end], false) {
            matched |= collect_quoted_value(
                text,
                index + 1,
                true,
                known,
                literals,
                depth,
                braces,
                unclosed,
            );
        }
        index += 1;
    }
    matched
}

fn starts_with_null_token(text: &str, index: usize) -> bool {
    if !text
        .get(index..)
        .is_some_and(|rest| rest.starts_with("null"))
    {
        return false;
    }
    match text.as_bytes().get(index + 4) {
        None => true,
        Some(byte) => byte.is_ascii_whitespace() || matches!(byte, b',' | b'}' | b']'),
    }
}

struct BraceIndex {
    pairs: Vec<(usize, usize)>,
}

impl BraceIndex {
    fn new(text: &str) -> Self {
        let bytes = text.as_bytes();
        let mut curly = Vec::new();
        let mut square = Vec::new();
        let mut pairs = Vec::new();
        let mut quote: Option<u8> = None;
        let mut escaped = false;
        let mut cursor = 0;
        while cursor < bytes.len() {
            let byte = bytes[cursor];
            if let Some(current) = quote {
                if escaped {
                    escaped = false;
                } else if byte == b'\\' {
                    escaped = true;
                } else if byte == current {
                    quote = None;
                }
                cursor += 1;
                continue;
            }
            match byte {
                b'"' | b'\'' if !curly.is_empty() || !square.is_empty() => quote = Some(byte),
                b'{' => curly.push(cursor),
                b'}' => {
                    if let Some(open) = curly.pop() {
                        pairs.push((open, cursor));
                    }
                }
                b'[' => square.push(cursor),
                b']' => {
                    if let Some(open) = square.pop() {
                        pairs.push((open, cursor));
                    }
                }
                _ => {}
            }
            cursor += 1;
        }
        pairs.sort_unstable_by_key(|&(open, _)| open);
        Self { pairs }
    }

    fn matching_end(&self, index: usize) -> Option<usize> {
        self.pairs
            .binary_search_by_key(&index, |&(open, _)| open)
            .ok()
            .map(|position| self.pairs[position].1)
    }
}

#[derive(Default)]
struct UnclosedScan {
    scanned_from: Option<usize>,
    sensitive: bool,
    matched: bool,
}

impl UnclosedScan {
    fn scan(
        &mut self,
        text: &str,
        index: usize,
        known: &mut Findings,
        literals: &mut BTreeSet<String>,
        depth: usize,
        sensitive: bool,
    ) -> bool {
        if self
            .scanned_from
            .is_some_and(|from| from <= index && (self.sensitive || !sensitive))
        {
            return self.matched;
        }
        let matched = scan_sensitive_fragment(&text[index..], known, literals, depth, sensitive);
        self.scanned_from = Some(index);
        self.sensitive = sensitive;
        self.matched = matched;
        matched
    }
}

fn scan_sensitive_fragment(
    text: &str,
    known: &mut Findings,
    literals: &mut BTreeSet<String>,
    depth: usize,
    sensitive: bool,
) -> bool {
    let bytes = text.as_bytes();
    let mut matched = false;
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'"' | b'\'' => {
                let quote = bytes[index];
                let start = index + 1;
                let mut end = start;
                let mut escaped = false;
                while end < bytes.len() {
                    match bytes[end] {
                        b'\\' if !escaped => escaped = true,
                        byte if byte == quote && !escaped => break,
                        _ => escaped = false,
                    }
                    end += 1;
                }
                if end >= bytes.len() {
                    let raw = text[start..].trim();
                    if !raw.is_empty() {
                        insert_credential(raw, known);
                        record_literal(raw, literals);
                        matched = true;
                    }
                    break;
                }
                let value = decode_quoted_text(text, index, end, quote);
                let mut after = end + 1;
                while after < bytes.len() && bytes[after].is_ascii_whitespace() {
                    after += 1;
                }
                if !(after < bytes.len() && bytes[after] == b':') && !value.is_empty() {
                    insert_credential(&value, known);
                    record_literal(&value, literals);
                    matched = true;
                    if depth > 0 {
                        matched |=
                            text_has_credential_shape_at(&value, None, known, literals, depth - 1);
                    }
                }
                index = end + 1;
            }
            b':' => {
                let mut next = index + 1;
                while next < bytes.len() && bytes[next].is_ascii_whitespace() {
                    next += 1;
                }
                if next < bytes.len()
                    && !matches!(bytes[next], b'"' | b'\'' | b'{' | b'[' | b'}' | b']' | b',')
                    && !starts_with_null_token(text, next)
                {
                    let end = text[next..]
                        .char_indices()
                        .find(|(_, ch)| ch.is_whitespace() || matches!(ch, ',' | '}' | ']'))
                        .map(|(offset, _)| next + offset)
                        .unwrap_or(bytes.len());
                    let token = text[next..end].trim();
                    if !token.is_empty() {
                        insert_credential(token, known);
                        record_literal(token, literals);
                        matched = true;
                    }
                    index = end;
                } else {
                    index += 1;
                }
            }
            byte if sensitive && (byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'+')) => {
                let end = text[index..]
                    .char_indices()
                    .find(|(_, ch)| {
                        ch.is_whitespace()
                            || matches!(ch, '"' | '\'' | ':' | '{' | '}' | '[' | ']' | ',')
                    })
                    .map(|(offset, _)| index + offset)
                    .unwrap_or(bytes.len());
                let token = text[index..end].trim();
                if token != "null" && token.chars().any(|ch| ch.is_ascii_alphanumeric()) {
                    insert_credential(token, known);
                    record_literal(token, literals);
                    matched = true;
                }
                index = end;
            }
            _ => index += 1,
        }
    }
    matched
}

/// Add a cookie value together with its unquoted and percent-decoded forms.
pub fn insert_cookie_value(value: &str, known: &mut Findings) {
    let value = value.trim();
    if value.is_empty() {
        return;
    }
    known.add_certain(value.to_string(), "cookie");
    let unquoted = value.trim_matches('"');
    if !unquoted.is_empty() {
        known.add_certain(unquoted.to_string(), "cookie");
        if let Some(decoded) = percent_decode(unquoted) {
            known.add_certain(decoded, "cookie");
        }
    }
}

/// Learn what a transport error reveals: credentials in a redirect target, and known values
/// that were part of a host name, which URL parsing lowercases.
pub fn collect_error_credentials(message: &str, known: &mut Findings) {
    scan_existing_body_patterns(message, known);
    collect_lowercased_values(message, known);
}

/// Add the lowercase form of known values that appear lowercased in `text`.
pub fn collect_lowercased_values(text: &str, known: &mut Findings) {
    let additions: Vec<Finding> = known
        .findings()
        .filter_map(|mut finding| {
            if finding.value.len() < MIN_LOWERCASED_LEN {
                return None;
            }
            let lower = finding.value.to_lowercase();
            if lower == finding.value || !text.contains(&lower) {
                return None;
            }
            finding.value = lower;
            Some(finding)
        })
        .collect();
    for finding in additions {
        known.add_global(finding.value, finding.strength, finding.rule);
    }
}

const MIN_ENTROPY_TOKEN_LEN: usize = 24;
const MAX_ENTROPY_TOKEN_LEN: usize = 512;
const MIN_ENTROPY_BITS_PER_CHAR: f64 = 4.0;

fn scan_text_rules(
    text: &str,
    rules: &RedactionRules,
    known: &mut Findings,
    include_named: bool,
) -> bool {
    let mut matched = scan_token_patterns(text, known);
    matched |= scan_form_pairs(text, known);
    if include_named {
        matched |= rules.scan_named_text(text, known);
    }
    matched
}

fn scan_json_value_rules(
    value: &Value,
    path: &mut Vec<PathStep>,
    allowed: &BTreeSet<Vec<PathStep>>,
    rules: &RedactionRules,
    known: &mut Findings,
) -> bool {
    if json_path_allowed(allowed, path) {
        return false;
    }
    let mut matched = false;
    match value {
        Value::Object(map) => {
            for (key, nested) in map {
                matched |= scan_text_rules(key, rules, known, true);
                path.push(PathStep::Key(key.clone()));
                matched |= scan_json_value_rules(nested, path, allowed, rules, known);
                path.pop();
            }
        }
        Value::Array(items) => {
            for (index, nested) in items.iter().enumerate() {
                path.push(PathStep::Index(index));
                matched |= scan_json_value_rules(nested, path, allowed, rules, known);
                path.pop();
            }
        }
        Value::String(text) => matched |= scan_text_rules(text, rules, known, true),
        Value::Number(number) => {
            matched |= scan_text_rules(&number.to_string(), rules, known, true);
        }
        Value::Bool(value) => matched |= scan_text_rules(&value.to_string(), rules, known, true),
        Value::Null => {}
    }
    matched
}

fn scan_json_text_rules(
    body: &str,
    rules: &RedactionRules,
    parsed: Option<&Value>,
    known: &mut Findings,
) -> bool {
    if let Some(value) = parsed {
        let allowed = rules.allowed_paths_in(value);
        if allowed.is_empty() {
            return scan_existing_body_patterns(body, known);
        }
        return scan_json_value_rules(value, &mut Vec::new(), &allowed, rules, known);
    }
    let lines: Vec<&str> = body.lines().collect();
    let mut any_json = false;
    let mut matched = false;
    for line in &lines {
        if let Ok(value) = serde_json::from_str::<Value>(line.trim()) {
            any_json = true;
            let allowed = rules.allowed_paths_in(&value);
            if allowed.is_empty() {
                matched |= scan_existing_body_patterns(line.trim(), known);
            } else {
                matched |= scan_json_value_rules(&value, &mut Vec::new(), &allowed, rules, known);
            }
        }
    }
    if any_json {
        for line in lines {
            if serde_json::from_str::<Value>(line.trim()).is_err() {
                matched |= scan_existing_body_patterns(line, known);
            }
        }
    } else {
        matched |= scan_existing_body_patterns(body, known);
    }
    matched
}

fn json_redaction_context(
    text: &str,
    rules: &RedactionRules,
) -> (BTreeSet<Vec<PathStep>>, Option<Value>) {
    if !rules.has_allow_paths() && !rules.has_jsonpath_rules() {
        return (BTreeSet::new(), None);
    }
    let parsed = serde_json::from_str::<Value>(text).ok();
    let allowed = if rules.has_allow_paths() {
        parsed
            .as_ref()
            .map(|value| rules.allowed_paths_in(value))
            .unwrap_or_default()
    } else {
        BTreeSet::new()
    };
    (allowed, parsed)
}

fn scan_body_credentials(body: &str, content_type: Option<&str>, known: &mut Findings) -> bool {
    if body.is_empty() {
        return false;
    }
    let rules = known.rules().clone();
    let bytes = body.as_bytes();
    let mut pos = 0;
    skip_comments_and_space(bytes, &mut pos);
    let json_like = matches!(bytes.get(pos), Some(b'{' | b'['));
    let (allowed, parsed_json) = if json_like {
        json_redaction_context(body, &rules)
    } else {
        (BTreeSet::new(), None)
    };
    let mut matched = if json_like && rules.has_allow_paths() {
        scan_json_text_rules(body, &rules, parsed_json.as_ref(), known)
    } else {
        scan_existing_body_patterns(body, known)
    };
    let is_json = json_like
        && scan_json_text_with_allowed(
            body,
            MAX_NESTED_JSON,
            known,
            true,
            &allowed,
            parsed_json.as_ref(),
        );
    if is_json {
        return matched;
    }
    let format = detect_format(body, content_type);
    if format == Format::Ndjson || looks_like_mixed_ndjson(body) {
        matched |= scan_ndjson_response(body, known);
        if format == Format::Ndjson {
            return matched;
        }
    }
    let mut covered: BTreeMap<(String, String), usize> = BTreeMap::new();
    if json_like {
        for finding in partial_json_contextual_with(body, &rules, &allowed) {
            *covered
                .entry((finding.value.trim().to_string(), finding.rule))
                .or_default() += 1;
        }
    }
    matched |= scan_quoted_pairs(body, known, &mut covered);
    let mut literals = BTreeSet::new();
    if !json_like {
        matched |= collect_sensitive_xml_elements(body, known, &mut literals, 0);
    }
    let mut fields = parse_fields(format, body);
    fields.extend(parse_line_fields(body));
    let prefix = if format == Format::Form {
        "form"
    } else {
        "key"
    };
    matched |= insert_field_values(&fields, known, &mut literals, prefix, &rules);
    matched
}

fn looks_like_mixed_ndjson(text: &str) -> bool {
    let mut nonempty = 0usize;
    let mut json_lines = 0usize;
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        nonempty += 1;
        if line.starts_with('{') || line.starts_with('[') {
            json_lines += 1;
        }
    }
    nonempty >= 2 && json_lines >= 1
}

fn scan_ndjson_response(body: &str, known: &mut Findings) -> bool {
    let rules = known.rules().clone();
    let mut valid_found = Findings::with_rules(rules.clone());
    let mut invalid_lines: Vec<&str> = Vec::new();
    let mut any = false;
    let mut found_anything = false;
    for (index, line) in body.lines().enumerate() {
        let line = if index == 0 {
            line.trim_start_matches('\u{feff}')
        } else {
            line
        }
        .trim();
        if line.is_empty() {
            continue;
        }
        any = true;
        let mut line_found = Findings::with_rules(rules.clone());
        let mut allowed = BTreeSet::new();
        let mut parsed = None;
        if json_like(line)
            && (rules.has_allow_paths() || rules.has_jsonpath_rules())
            && let Ok(value) = serde_json::from_str::<Value>(line)
        {
            if rules.has_allow_paths() {
                allowed = rules.allowed_paths_in(&value);
            }
            parsed = Some(value);
        }
        let valid = scan_json_text_with_allowed(
            line,
            MAX_NESTED_JSON,
            &mut line_found,
            true,
            &allowed,
            parsed.as_ref(),
        );
        found_anything |= !line_found.is_empty() || !line_found.contextual().is_empty();
        valid_found.merge(&line_found);
        if !valid {
            invalid_lines.push(line);
        }
    }
    if !any {
        return false;
    }
    known.merge(&valid_found);
    let mut literals = BTreeSet::new();
    let mut matched = found_anything;
    for line in invalid_lines {
        let mut covered = BTreeMap::new();
        matched |= scan_quoted_pairs(line, known, &mut covered);
        let fields = parse_line_fields(line);
        matched |= insert_field_values(&fields, known, &mut literals, "key", &rules);
    }
    matched
}

fn json_like(text: &str) -> bool {
    let mut pos = 0;
    skip_comments_and_space(text.as_bytes(), &mut pos);
    matches!(text.as_bytes().get(pos), Some(b'{' | b'['))
}

fn insert_field_values(
    fields: &[Field],
    known: &mut Findings,
    literals: &mut BTreeSet<String>,
    prefix: &str,
    rules: &RedactionRules,
) -> bool {
    let mut matched = false;
    for field in fields {
        let value = field.value.trim();
        if value.is_empty() || !field.is_sensitive_with(rules) {
            continue;
        }
        matched = true;
        let rule = format!("{prefix}:{}", field.name.to_ascii_lowercase());
        record_literal(value, literals);
        if let Some((scheme, rest)) = value.split_once(' ')
            && ["basic", "bearer", "token", "apikey"]
                .contains(&scheme.to_ascii_lowercase().as_str())
        {
            record_literal(rest.trim(), literals);
        }
        let _ = insert_credential_rule(value, known, &rule);
        let decoded = decode_xml_entities(value);
        if decoded != value {
            let _ = insert_credential_rule(&decoded, known, &rule);
            record_literal(&decoded, literals);
        }
        if let Some(percent) = percent_decode(value)
            && percent != value
        {
            let _ = insert_credential_rule(&percent, known, &rule);
        }
    }
    matched
}

fn scan_quoted_pairs(
    text: &str,
    known: &mut Findings,
    covered: &mut BTreeMap<(String, String), usize>,
) -> bool {
    let rules = known.rules().clone();
    let mut matched = false;
    for captures in QUOTED_PAIR.captures_iter(text) {
        let key = captures[1].trim();
        if !rules.is_sensitive_key(key, false) {
            continue;
        }
        let rule = format!("key:{}", key.to_ascii_lowercase());
        if let Some(quoted) = captures.get(2) {
            let quoted = quoted.as_str();
            let value = match serde_json::from_str::<String>(&format!("{quoted}\"")) {
                Ok(value) => value,
                Err(_) => quoted[1..].to_string(),
            };
            if take_covered(covered, &value, &rule) {
                matched = true;
            } else {
                matched |= insert_credential_rule(&value, known, &rule);
            }
        } else if let Some(quoted) = captures.get(3) {
            if take_covered(covered, quoted.as_str(), &rule) {
                matched = true;
            } else {
                matched |= insert_credential_rule(quoted.as_str(), known, &rule);
            }
        }
    }
    matched
}

fn take_covered(covered: &mut BTreeMap<(String, String), usize>, value: &str, rule: &str) -> bool {
    let key = (value.trim().to_string(), rule.to_string());
    match covered.get_mut(&key) {
        Some(count) if *count > 0 => {
            *count -= 1;
            true
        }
        _ => false,
    }
}

fn scan_existing_body_patterns(text: &str, known: &mut Findings) -> bool {
    let rules = known.rules().clone();
    scan_text_rules(text, &rules, known, true)
}

fn form_pair_key(raw: &str, rules: &RedactionRules) -> Option<String> {
    let decoded = percent_decode(raw).unwrap_or_else(|| raw.to_string());
    rules.is_sensitive_key(&decoded, false).then_some(decoded)
}

fn has_sensitive_form_pair(text: &str, rules: &RedactionRules) -> bool {
    FORM_PAIR
        .captures_iter(text)
        .any(|captures| form_pair_key(&captures[1], rules).is_some())
}

fn scan_form_pairs(text: &str, known: &mut Findings) -> bool {
    let rules = known.rules().clone();
    let mut matched = false;
    for captures in FORM_PAIR.captures_iter(text) {
        let Some(key) = form_pair_key(&captures[1], &rules) else {
            continue;
        };
        let raw = clean_pair_value(&captures[2]);
        let rule = format!("form:{key}");
        matched |= insert_generic_rule(&raw, known, &rule);
        if let Some(decoded) = percent_decode(&raw)
            && decoded != raw
        {
            matched |= insert_generic_rule(&decoded, known, &rule);
        }
    }
    matched
}

fn collect_body_url_password_literals(
    text: &str,
    known: &mut Findings,
    literals: &mut BTreeSet<String>,
) -> bool {
    let mut matched = false;
    for captures in URL_PASSWORD.captures_iter(text) {
        let raw = clean_pair_value(&captures[1]);
        if raw.is_empty() {
            continue;
        }
        matched = true;
        record_literal(&raw, literals);
        let _ = insert_generic_secret(&raw, known);
        if let Some(decoded) = percent_decode(&raw)
            && decoded != raw
        {
            let _ = insert_generic_secret(&decoded, known);
        }
    }
    matched
}

fn scan_pairs(regex: &Regex, text: &str, known: &mut Findings, rule: &str) -> bool {
    let mut matched = false;
    for captures in regex.captures_iter(text) {
        let raw = clean_pair_value(&captures[1]);
        matched |= insert_generic_rule(&raw, known, rule);
        if let Some(decoded) = percent_decode(&raw)
            && decoded != raw
        {
            matched |= insert_generic_rule(&decoded, known, rule);
        }
    }
    matched
}

/// Find credentials that are recognizable without the name of a key.
fn scan_token_patterns(text: &str, known: &mut Findings) -> bool {
    let mut matched = false;
    for captures in BEARER_TOKEN.captures_iter(text) {
        let token = &captures[1];
        if token.chars().any(|ch| ch.is_ascii_alphanumeric()) {
            known.add_certain(token.to_string(), "bearer");
            matched = true;
        }
    }
    for captures in BASIC_TOKEN.captures_iter(text) {
        matched |= insert_basic_credential(&captures[1], known);
    }
    for (token, rule) in token_matches(text) {
        known.add_certain(token, rule);
        matched = true;
    }
    matched |= scan_pairs(&URL_SIGNATURE, text, known, "url-signature");
    matched |= scan_pairs(&URL_PASSWORD, text, known, "url-password");
    for captures in PRIVATE_KEY.captures_iter(text) {
        // The Redactor also hides each line of a multi-line value.
        let key = captures[1].replace("\\r", "\r").replace("\\n", "\n");
        matched |= insert_generic_rule(&key.replace('\\', ""), known, "private-key");
    }
    matched
}

/// Cut a value taken from raw JSON text at the first escape that is not an escaped slash.
fn clean_pair_value(raw: &str) -> String {
    let value = raw.replace("\\/", "/");
    match value.find('\\') {
        Some(end) => value[..end].to_string(),
        None => value,
    }
}

/// Add a `user:password` Basic token and its password; other Base64 is left alone.
fn insert_basic_credential(token: &str, known: &mut Findings) -> bool {
    let Some(decoded) = decode_text_base64(token) else {
        return false;
    };
    let Some((_, password)) = decoded.split_once(':') else {
        return false;
    };
    known.add_certain(token.to_string(), "basic");
    insert_generic_rule(password, known, "basic");
    true
}

/// Add the value of a sensitive header without hiding the scheme word of an Authorization value.
fn insert_header_credential(name: &str, value: &str, known: &mut Findings) -> bool {
    if name.eq_ignore_ascii_case("authorization")
        || name.eq_ignore_ascii_case("proxy-authorization")
    {
        let trimmed = value.trim();
        let credential = trimmed
            .split_once(char::is_whitespace)
            .map(|(_, rest)| rest.trim())
            .unwrap_or(trimmed);
        return insert_generic_secret(credential, known);
    }
    if name.eq_ignore_ascii_case("cookie") {
        let mut matched = false;
        for pair in value.split(';') {
            if let Some((_, cookie_value)) = pair.trim().split_once('=') {
                let cookie_value = cookie_value.trim().trim_matches('"');
                if !cookie_value.is_empty() {
                    insert_cookie_value(cookie_value, known);
                    matched = true;
                }
            }
        }
        return matched;
    }
    insert_generic_secret(value, known)
}

/// Add the value of a sensitive key, and the part after an authorization scheme.
fn insert_credential(value: &str, known: &mut Findings) -> bool {
    insert_credential_rule(value, known, "known")
}

/// Add every string directly under a sensitive key, including in an array.
fn insert_sensitive_value(value: &Value, known: &mut Findings, key: &str) -> bool {
    let rule = format!("key:{}", key.to_ascii_lowercase());
    match value {
        Value::String(text) => insert_credential_rule(text, known, &rule),
        Value::Array(items) => {
            let mut matched = false;
            for item in items {
                if let Value::String(text) = item {
                    matched |= insert_credential_rule(text, known, &rule);
                }
            }
            matched
        }
        _ => false,
    }
}

/// Scan JSON text without building it in memory. `false`, with nothing learned, if it is not JSON.
#[cfg(test)]
fn scan_json_text(text: &str, depth: usize, known: &mut Findings) -> bool {
    let empty = BTreeSet::new();
    scan_json_text_with_allowed(text, depth, known, true, &empty, None)
}

fn scan_json_text_with_allowed(
    text: &str,
    depth: usize,
    known: &mut Findings,
    contextual: bool,
    allowed: &BTreeSet<Vec<PathStep>>,
    parsed: Option<&Value>,
) -> bool {
    let rules = known.rules().clone();
    let mut found = Findings::with_rules(rules.clone());
    let mut source = serde_json::Deserializer::from_str(text);
    let scan = JsonScan {
        place: Place::Ordinary,
        key: None,
        path: Vec::new(),
        depth,
        contextual,
        escapes: text.contains('\\'),
        allowed,
        known: &mut found,
    };
    let valid = scan.deserialize(&mut source).is_ok() && source.end().is_ok();
    if valid {
        known.merge(&found);
        if contextual {
            for finding in partial_json_contextual_with(text, &rules, allowed) {
                if !finding.is_string && is_json_number_token(&finding.value) {
                    known.add_contextual_typed(
                        finding.value,
                        finding.rule,
                        finding.location,
                        false,
                    );
                }
            }
        }
        if rules.has_jsonpath_rules() {
            let owned;
            let value = match parsed {
                Some(value) => value,
                None => {
                    owned = serde_json::from_str::<Value>(text).ok();
                    match &owned {
                        Some(value) => value,
                        None => return true,
                    }
                }
            };
            rules.scan_json_rules(value, allowed, contextual, known);
        }
        return true;
    }
    if contextual {
        for finding in partial_json_contextual_with(text, &rules, allowed) {
            let trimmed = finding.value.trim();
            if trimmed.is_empty()
                || trimmed == "***"
                || !trimmed.chars().any(|ch| ch.is_ascii_alphanumeric())
            {
                continue;
            }
            let credential = scheme_credential(trimmed);
            match field_strength(credential) {
                Strength::Contextual => {
                    known.add_contextual_typed(
                        finding.value,
                        finding.rule,
                        finding.location,
                        finding.is_string,
                    );
                }
                strength => {
                    known.add_global(credential.to_string(), strength, finding.rule);
                }
            }
        }
    }
    false
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    Ordinary,
    /// The value of a sensitive key.
    Sensitive,
    /// An item of an array that is the value of a sensitive key.
    SensitiveItem,
}

impl Place {
    fn is_sensitive(self) -> bool {
        self != Self::Ordinary
    }
}

struct RawValueSeed;

impl<'de> DeserializeSeed<'de> for RawValueSeed {
    type Value = Box<RawValue>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        serde::Deserialize::deserialize(deserializer)
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_json_raw<'a>(
    raw: &str,
    place: Place,
    key: Option<String>,
    path: Vec<PathStep>,
    depth: usize,
    contextual: bool,
    allowed: &'a BTreeSet<Vec<PathStep>>,
    known: &'a mut Findings,
) {
    let mut source = serde_json::Deserializer::from_str(raw);
    let scan = JsonScan {
        place,
        key,
        path,
        depth,
        contextual,
        escapes: raw.contains('\\'),
        allowed,
        known,
    };
    let _ = scan.deserialize(&mut source);
}

struct JsonScan<'a> {
    place: Place,
    /// The sensitive key for this value, when `place` is not ordinary.
    key: Option<String>,
    path: Vec<PathStep>,
    /// How many levels of JSON inside strings to scan.
    depth: usize,
    contextual: bool,
    /// The JSON source had string escapes, so decoded values may differ from raw text.
    escapes: bool,
    /// User-config JSONPaths whose values must remain readable.
    allowed: &'a BTreeSet<Vec<PathStep>>,
    known: &'a mut Findings,
}

fn add_json_field(
    value: &str,
    known: &mut Findings,
    key: &str,
    path: &[PathStep],
    contextual: bool,
) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed == "***"
        || !trimmed.chars().any(|ch| ch.is_ascii_alphanumeric())
    {
        return false;
    }
    let rule = format!("key:{}", key.to_ascii_lowercase());
    let credential = scheme_credential(trimmed);
    if contextual {
        match field_strength(credential) {
            Strength::Contextual => {
                known.add_contextual(value.to_string(), rule, Location::Json(path.to_vec()));
                true
            }
            strength => known.add_global(credential.to_string(), strength, rule),
        }
    } else {
        insert_credential_rule(trimmed, known, &rule)
    }
}

fn scheme_credential(value: &str) -> &str {
    if let Some((scheme, rest)) = value.trim().split_once(' ')
        && ["basic", "bearer", "token", "apikey"].contains(&scheme.to_ascii_lowercase().as_str())
        && !rest.trim().is_empty()
    {
        rest.trim()
    } else {
        value.trim()
    }
}

fn add_json_number(
    value: String,
    known: &mut Findings,
    contextual: bool,
    place: Place,
    key: Option<&str>,
    path: &[PathStep],
) {
    let Some(key) = key else {
        return;
    };
    let rule = format!("key:{}", key.to_ascii_lowercase());
    if !contextual || !place.is_sensitive() {
        return;
    }
    known.add_contextual_typed(value, rule, Location::Json(path.to_vec()), false);
}

impl<'de> DeserializeSeed<'de> for JsonScan<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for JsonScan<'_> {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JSON")
    }

    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E>(self, value: i64) -> Result<(), E> {
        if !json_path_allowed(self.allowed, &self.path) {
            add_json_number(
                value.to_string(),
                self.known,
                self.contextual,
                self.place,
                self.key.as_deref(),
                &self.path,
            );
        }
        Ok(())
    }

    fn visit_u64<E>(self, value: u64) -> Result<(), E> {
        if !json_path_allowed(self.allowed, &self.path) {
            add_json_number(
                value.to_string(),
                self.known,
                self.contextual,
                self.place,
                self.key.as_deref(),
                &self.path,
            );
        }
        Ok(())
    }

    fn visit_f64<E>(self, value: f64) -> Result<(), E> {
        if !json_path_allowed(self.allowed, &self.path) {
            add_json_number(
                value.to_string(),
                self.known,
                self.contextual,
                self.place,
                self.key.as_deref(),
                &self.path,
            );
        }
        Ok(())
    }

    fn visit_str<E>(self, text: &str) -> Result<(), E> {
        if json_path_allowed(self.allowed, &self.path) {
            return Ok(());
        }
        if self.place.is_sensitive()
            && let Some(key) = self.key.as_deref()
        {
            add_json_field(text, self.known, key, &self.path, self.contextual);
        }
        scan_json_string_candidate(text, self.known);
        if self.escapes {
            let _ = scan_token_patterns(text, self.known);
        }
        if text.contains('%')
            && let Some(decoded) = percent_decode(text)
        {
            let _ = scan_token_patterns(&decoded, self.known);
            if decoded.contains('%')
                && let Some(decoded_twice) = percent_decode(&decoded)
                && decoded_twice != decoded
            {
                let _ = scan_token_patterns(&decoded_twice, self.known);
            }
        }
        if self.depth > 0 && text.starts_with(['{', '[']) {
            let empty = BTreeSet::new();
            scan_json_text_with_allowed(text, self.depth - 1, self.known, false, &empty, None);
        }
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<(), A::Error> {
        let mut scan = self;
        let place = match scan.place {
            Place::Sensitive => Place::SensitiveItem,
            _ => Place::Ordinary,
        };
        let mut index = 0;
        loop {
            scan.path.push(PathStep::Index(index));
            let path = scan.path.clone();
            scan.path.pop();
            let key = scan.key.clone();
            let depth = scan.depth;
            let contextual = scan.contextual;
            let known = &mut *scan.known;
            if items
                .next_element_seed(JsonScan {
                    place,
                    key,
                    path,
                    depth,
                    contextual,
                    escapes: scan.escapes,
                    allowed: scan.allowed,
                    known,
                })?
                .is_none()
            {
                break;
            }
            index += 1;
        }
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> Result<(), A::Error> {
        let mut scan = self;
        let escapes = scan.escapes;
        let rules = scan.known.rules().clone();
        let mut pending_name: Option<String> = None;
        let mut deferred: Vec<(Box<RawValue>, Vec<PathStep>)> = Vec::new();
        while let Some(key) = entries.next_key::<Cow<'de, str>>()? {
            let key_text = key.into_owned();
            let parent_sensitive = scan.path.iter().any(
                |step| matches!(step, PathStep::Key(key) if rules.is_sensitive_key(key, false)),
            );
            if key_text.eq_ignore_ascii_case("name") {
                let raw = entries.next_value_seed(RawValueSeed)?;
                let raw_text = raw.get();
                let sensitive = rules.is_sensitive_key(&key_text, parent_sensitive);
                scan.path.push(PathStep::Key(key_text.clone()));
                let path = scan.path.clone();
                scan.path.pop();
                let depth = scan.depth;
                let contextual = scan.contextual;
                let known = &mut *scan.known;
                scan_json_raw(
                    raw_text,
                    if sensitive {
                        Place::Sensitive
                    } else {
                        Place::Ordinary
                    },
                    sensitive.then_some(key_text),
                    path,
                    depth,
                    contextual,
                    scan.allowed,
                    known,
                );
                pending_name = raw_text
                    .trim_start()
                    .starts_with('"')
                    .then(|| serde_json::from_str::<String>(raw_text).ok())
                    .flatten();
                continue;
            }
            let pair_name = pending_name
                .as_deref()
                .filter(|name| rules.is_sensitive_key(name, parent_sensitive));
            let pair_sensitive = key_text.eq_ignore_ascii_case("value") && pair_name.is_some();
            let sensitive = rules.is_sensitive_key(&key_text, parent_sensitive) || pair_sensitive;
            let rule_key = if pair_sensitive {
                pair_name.unwrap_or(&key_text).to_string()
            } else {
                key_text.clone()
            };
            scan.path.push(PathStep::Key(key_text.clone()));
            let path = scan.path.clone();
            scan.path.pop();
            if key_text.eq_ignore_ascii_case("value") && !sensitive {
                let raw = entries.next_value_seed(RawValueSeed)?;
                deferred.push((raw, path));
                continue;
            }
            let depth = scan.depth;
            let contextual = scan.contextual;
            let known = &mut *scan.known;
            entries.next_value_seed(JsonScan {
                place: if sensitive {
                    Place::Sensitive
                } else {
                    Place::Ordinary
                },
                key: sensitive.then_some(rule_key),
                path,
                depth,
                contextual,
                escapes,
                allowed: scan.allowed,
                known,
            })?;
        }
        let parent_sensitive = scan
            .path
            .iter()
            .any(|step| matches!(step, PathStep::Key(key) if rules.is_sensitive_key(key, false)));
        for (raw, path) in deferred {
            let pair_sensitive = pending_name
                .as_deref()
                .is_some_and(|name| rules.is_sensitive_key(name, parent_sensitive));
            let sensitive = rules.is_sensitive_key("value", parent_sensitive) || pair_sensitive;
            let rule_key = if pair_sensitive {
                pending_name.clone().unwrap_or_else(|| "value".to_string())
            } else {
                "value".to_string()
            };
            let depth = scan.depth;
            let contextual = scan.contextual;
            let known = &mut *scan.known;
            scan_json_raw(
                raw.get(),
                if sensitive {
                    Place::Sensitive
                } else {
                    Place::Ordinary
                },
                sensitive.then_some(rule_key),
                path,
                depth,
                contextual,
                scan.allowed,
                known,
            );
        }
        Ok(())
    }
}

fn scan_json_sensitive(value: &Value, known: &mut Findings) -> bool {
    let rules = known.rules().clone();
    scan_json_sensitive_under(value, known, false, &rules)
}

fn scan_json_sensitive_under(
    value: &Value,
    known: &mut Findings,
    parent_sensitive: bool,
    rules: &RedactionRules,
) -> bool {
    let mut matched = false;
    match value {
        Value::Object(map) => {
            let pair_name = map
                .get("name")
                .and_then(Value::as_str)
                .filter(|name| rules.is_sensitive_key(name, parent_sensitive))
                .map(str::to_string);
            for (key, nested) in map {
                let sensitive = rules.is_sensitive_key(key, parent_sensitive)
                    || (key.eq_ignore_ascii_case("value") && pair_name.is_some());
                if sensitive {
                    let rule_key = if key.eq_ignore_ascii_case("value") {
                        pair_name.as_deref().unwrap_or(key.as_str())
                    } else {
                        key.as_str()
                    };
                    matched |= insert_sensitive_value(nested, known, rule_key);
                }
                matched |=
                    scan_json_sensitive_under(nested, known, parent_sensitive || sensitive, rules);
            }
        }
        Value::Array(items) => {
            for item in items {
                matched |= scan_json_sensitive_under(item, known, parent_sensitive, rules);
            }
        }
        _ => {}
    }
    matched
}

fn scan_json_string_candidate(text: &str, known: &mut Findings) {
    if !is_token_candidate(text) || is_ordinary_value(text) {
        return;
    }
    if is_high_entropy_candidate(text) {
        known.add_likely(text.to_string(), "entropy");
    }
    scan_base64_candidate(text, known);
}

fn is_token_candidate(text: &str) -> bool {
    (MIN_ENTROPY_TOKEN_LEN..=MAX_ENTROPY_TOKEN_LEN).contains(&text.len())
        && text.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=' | b'_' | b'-')
        })
}

fn is_high_entropy_candidate(text: &str) -> bool {
    let mut has_letter = false;
    let mut has_digit = false;
    for byte in text.bytes() {
        if byte.is_ascii_alphabetic() {
            has_letter = true;
        }
        if byte.is_ascii_digit() {
            has_digit = true;
        }
    }
    has_letter
        && has_digit
        && !is_ordinary_value(text)
        && shannon_entropy(text) >= MIN_ENTROPY_BITS_PER_CHAR
}

fn is_ordinary_value(text: &str) -> bool {
    is_canonical_uuid(text)
        || is_ulid(text)
        || is_pure_hex(text)
        || is_integrity_value(text)
        || is_date_like(text)
        || is_word_like_id(text)
}

fn is_pure_hex(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn starts_with_ignore_ascii_case(text: &str, prefix: &str) -> bool {
    text.len() >= prefix.len()
        && text.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

fn is_integrity_value(text: &str) -> bool {
    let rest = ["sha256-", "sha384-", "sha512-"].iter().find_map(|prefix| {
        starts_with_ignore_ascii_case(text, prefix).then(|| &text[prefix.len()..])
    });
    rest.is_some_and(|rest| {
        rest.len() >= 16
            && rest.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=' | b'-' | b'_')
            })
    })
}

fn is_date_like(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() < 10
        || !bytes[..4].iter().all(u8::is_ascii_digit)
        || bytes[4] != b'-'
        || !bytes[5..7].iter().all(u8::is_ascii_digit)
        || bytes[7] != b'-'
        || !bytes[8..10].iter().all(u8::is_ascii_digit)
    {
        return false;
    }
    bytes[10..].iter().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'.' | b'+' | b'-' | b' ')
    })
}

static COMMON_LETTER_PAIRS: LazyLock<BTreeSet<[u8; 2]>> = LazyLock::new(|| {
    "th he in er an re on at en nd ti es or te of ed is it al ar st to nt ng se ha as ou io le ve co me de hi ri ro ic ne ea ra ce li ch ll be ma si om ur ca el ta la ns di fo ho pe ec pr no ct us ac ot il tr ly nc et ut ss so rs un lo wa ge ie wh ee wi em ad ol rt po we na ul ni ts mo ow pa im mi ai sh ir su id os iv ia am fi ci vi pl ig tu ev ld ry mp fe bl ab gh ty op wo sa ay ex ke fr oo av ag if ap gr od bo sp rd do uc bu ei ov by rm ep tt oc fa ef cu rn sc gi da yo cr cl du ga qu ue ff pp bb cc dd gg mm nn rr tt"
        .split_ascii_whitespace()
        .filter_map(|pair| {
            let bytes = pair.as_bytes();
            (bytes.len() == 2).then_some([bytes[0], bytes[1]])
        })
        .collect()
});

fn is_word_like_id(text: &str) -> bool {
    let mut pairs = 0usize;
    let mut common = 0usize;
    let mut previous: Option<u8> = None;
    for byte in text.bytes() {
        if byte.is_ascii_alphabetic() {
            let lower = byte.to_ascii_lowercase();
            if let Some(previous) = previous {
                pairs += 1;
                if COMMON_LETTER_PAIRS.contains(&[previous, lower]) {
                    common += 1;
                }
            }
            previous = Some(lower);
        } else {
            previous = None;
        }
    }
    pairs >= 8 && common * 100 >= pairs * 75
}

pub(crate) fn is_canonical_uuid(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(index, &byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

/// A ULID made between 1970 and 2039: 26 Crockford Base32 characters led by a timestamp.
fn is_ulid(text: &str) -> bool {
    text.len() == 26
        && (text.starts_with("00") || text.starts_with("01"))
        && text.bytes().all(|byte| {
            byte.is_ascii_digit()
                || (byte.is_ascii_uppercase() && !matches!(byte, b'I' | b'L' | b'O' | b'U'))
        })
}

fn shannon_entropy(text: &str) -> f64 {
    let mut counts = [0usize; 256];
    for &byte in text.as_bytes() {
        counts[byte as usize] += 1;
    }
    let len = text.len() as f64;
    counts
        .iter()
        .filter(|&&count| count > 0)
        .map(|&count| {
            let probability = count as f64 / len;
            -probability * probability.log2()
        })
        .sum()
}

fn scan_base64_candidate(candidate: &str, known: &mut Findings) {
    let Some(decoded) = decode_text_base64(candidate) else {
        return;
    };
    let mut matched = scan_existing_body_patterns(&decoded, known);
    let trimmed = decoded.trim_start();
    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && let Ok(value) = serde_json::from_str::<Value>(&decoded)
    {
        matched |= scan_json_sensitive(&value, known);
    }
    if matched {
        known.add_likely(candidate.to_string(), "base64");
    }
}

fn decode_text_base64(candidate: &str) -> Option<String> {
    let padded = candidate.contains('=');
    let url_safe = candidate.contains('-') || candidate.contains('_');
    let standard_only = candidate.contains('+') || candidate.contains('/');
    if url_safe && standard_only {
        return None;
    }
    let bytes = match (url_safe, padded) {
        (true, true) => URL_SAFE.decode(candidate).ok()?,
        (true, false) => URL_SAFE_NO_PAD.decode(candidate).ok()?,
        (false, true) => STANDARD.decode(candidate).ok()?,
        (false, false) => STANDARD_NO_PAD.decode(candidate).ok()?,
    };
    let text = std::str::from_utf8(&bytes).ok()?;
    if text
        .chars()
        .all(|ch| !ch.is_control() || matches!(ch, '\n' | '\t' | '\r'))
    {
        Some(text.to_string())
    } else {
        None
    }
}

fn insert_generic_secret(value: &str, known: &mut Findings) -> bool {
    insert_generic_rule(value, known, "known")
}

fn insert_generic_rule(value: &str, known: &mut Findings, rule: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.len() >= MIN_GENERIC_SECRET_LEN
        && trimmed != "***"
        && trimmed.chars().any(|ch| ch.is_ascii_alphanumeric())
    {
        known.add_likely(trimmed.to_string(), rule)
    } else {
        false
    }
}

fn insert_credential_rule(value: &str, known: &mut Findings, rule: &str) -> bool {
    if let Some((scheme, rest)) = value.trim().split_once(' ')
        && ["basic", "bearer", "token", "apikey"].contains(&scheme.to_ascii_lowercase().as_str())
    {
        insert_generic_rule(rest, known, rule);
    }
    insert_generic_rule(value, known, rule)
}

pub(crate) fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let high = hex_value(bytes[index + 1]);
            let low = hex_value(bytes[index + 2]);
            if let (Some(high), Some(low)) = (high, low) {
                output.push(high * 16 + low);
                index += 3;
                continue;
            }
        }
        output.push(bytes[index]);
        index += 1;
    }
    String::from_utf8(output).ok()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;

    const FAKE_GITHUB: &str = concat!(
        "ghp_FA", "KEFake", "Fake01", "234567", "89abcd", "efgh3z", "mABh"
    );
    const FAKE_GITHUB_FINE: &str = concat!(
        "github", "_pat_F", "AKE_fi", "ne_gra", "ined_p", "at_exa", "mple_0", "123456", "789FAK",
        "E_fine", "_grain", "ed_pat", "_examp", "le_012", "345678", "9FA"
    );
    const FAKE_AWS1: &str = concat!("AKIAAB", "CDEFGH", "IJKLMN", "OP");
    const FAKE_AWS2: &str = concat!("ASIAAB", "CDEFGH", "IJKLMN", "OP");
    const FAKE_SLACK_BOT: &str = concat!("xoxb-1", "234567", "890-ab", "cdef");
    const FAKE_JWT: &str = concat!(
        "eyJhbG", "ciOiJI", "UzI1Ni", "J9.eyJ", "zdWIiO", "iIxMjM", "ifQ.si", "gnatur", "e12345"
    );

    /// Limit for redactions that take under a second even in a debug build, but minutes if their
    /// work grows with the square of the input. Generous, because CI machines can be slow and busy.
    const NOT_QUADRATIC: Duration = Duration::from_secs(60);

    /// Found by `fuzz/fuzz_targets/redact.rs`.
    #[test]
    fn form_encoded_twice_is_redacted() {
        let redactor = Redactor::new(["dummy pass word".to_string()]);
        for spelling in ["dummy%2Bpass%2bword", "dummy+pass%2520word"] {
            assert_eq!(redactor.redact(&format!("a={spelling}&b")), "a=***&b");
        }
    }

    /// Found by `fuzz/fuzz_targets/redact.rs`.
    #[test]
    fn value_that_looks_like_a_character_reference_is_redacted() {
        let redactor = Redactor::new(["dummy&amp;word".to_string()]);
        for spelling in ["dummy&amp;word", "dummy&amp;amp;word", "dummy&#38;amp;word"] {
            assert_eq!(redactor.redact(&format!("<b>{spelling}</b>")), "<b>***</b>");
        }
    }

    #[test]
    fn json_scan_follows_places_and_learns_nothing_from_broken_json() {
        let scan = |text: &str| {
            let mut known = Findings::new();
            let valid = scan_json_text(text, MAX_NESTED_JSON, &mut known);
            (valid, known)
        };
        let words = |values: &[&str]| values.iter().map(|v| v.to_string()).collect::<Vec<_>>();
        let (valid, known) = scan(
            r#"{"password": ["fake-pw-one", ["plain-nested"], {"note": "plain-object"}],
                "n": [1, -2, 3.5, true, null], "outer": "{\"api_key\": \"fake-key-two\"}"}"#,
        );
        assert!(valid);
        assert_eq!(
            known.iter().cloned().collect::<Vec<_>>(),
            words(&["fake-key-two"])
        );
        assert!(known.contextual().iter().any(|finding| {
            finding.value == "fake-pw-one" && finding.location.to_string() == "$.password[0]"
        }));
        assert!(!scan(r#"{"password": "fake-pw-one""#).0);
        assert!(!scan(r#"{"password": "fake-pw-one"} x"#).0);
    }

    #[test]
    fn many_contextual_fields_do_not_stall() {
        let mut body = String::from("{\"items\":[");
        for index in 0..20_000 {
            if index > 0 {
                body.push(',');
            }
            body.push_str(&format!("{{\"password\":{index}}}"));
        }
        body.push_str("]}");
        let start = std::time::Instant::now();
        let mut known = Findings::new();
        collect_response_credentials(&body, &BTreeMap::new(), &mut known);
        assert_eq!(known.contextual().len(), 20_000);
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "scanning 20k contextual fields took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn malformed_contextual_fields_do_not_stall() {
        let mut body = String::from("[");
        for index in 0..20_000 {
            if index > 0 {
                body.push(',');
            }
            body.push_str(&format!("{{\"password\":\"a{index:05}\"}}"));
        }
        let start = std::time::Instant::now();
        let mut known = Findings::new();
        collect_response_credentials(&body, &BTreeMap::new(), &mut known);
        assert_eq!(known.contextual().len(), 20_000);
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "scanning 20k malformed contextual fields took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn mixed_global_and_contextual_fields_do_not_stall() {
        let mut body = String::from("{\"items\":[");
        for index in 0..20_000 {
            if index > 0 {
                body.push(',');
            }
            body.push_str(&format!(
                "{{\"password\":{index},\"access_token\":\"long-token-value-1234567890\"}}"
            ));
        }
        body.push_str("]}");
        let start = std::time::Instant::now();
        let mut known = Findings::new();
        collect_response_credentials(&body, &BTreeMap::new(), &mut known);
        assert_eq!(known.contextual().len(), 20_000);
        assert!(known.contains("long-token-value-1234567890"));
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "scanning 20k mixed fields took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn response_scanner_detects_body_patterns() {
        let body = format!(
            "{FAKE_GITHUB} {FAKE_GITHUB_FINE} {FAKE_AWS1} {FAKE_AWS2} {FAKE_SLACK_BOT} Bearer body-bearer-token-123 {FAKE_JWT}"
        );
        let mut known = Findings::new();
        collect_response_credentials(&body, &BTreeMap::new(), &mut known);
        for expected in [
            FAKE_GITHUB,
            FAKE_GITHUB_FINE,
            FAKE_AWS1,
            FAKE_AWS2,
            FAKE_SLACK_BOT,
            "body-bearer-token-123",
            FAKE_JWT,
        ] {
            assert!(known.contains(expected), "missing {expected}: {known:?}");
        }
    }

    #[test]
    fn response_scanner_detects_json_and_form_values() {
        let body = r#"{
            "access_token": "json-access-token-123",
            "nested": {"Password": "nested-password-456", "token": "token-value-789"},
            "note": "token=form-token-abc%20def&api_key=form-api-key-123",
            "short": "x"
        }"#;
        let mut known = Findings::new();
        collect_response_credentials(body, &BTreeMap::new(), &mut known);
        for expected in [
            "json-access-token-123",
            "nested-password-456",
            "token-value-789",
            "form-token-abc%20def",
            "form-token-abc def",
            "form-api-key-123",
        ] {
            assert!(known.contains(expected), "missing {expected}: {known:?}");
        }
    }

    #[test]
    fn scheme_prefixed_json_credentials_hide_stripped_value() {
        let body = r#"{"authorization":"Token abcdefghijklmnop","echo":"abcdefghijklmnop"}"#;
        let mut findings = Findings::new();
        collect_response_credentials(body, &BTreeMap::new(), &mut findings);
        assert!(findings.contains("abcdefghijklmnop"));
        let finding = findings
            .findings()
            .find(|finding| finding.value == "abcdefghijklmnop")
            .expect("stripped credential");
        assert_eq!(finding.strength, Strength::Likely);
        assert_eq!(finding.rule, "key:authorization");
        let redactor = Redactor::new(findings.iter().cloned());
        assert!(!redactor.redact(body).contains("abcdefghijklmnop"));
    }

    #[test]
    fn key_name_scoring_reaches_headers_forms_urls_xml_and_pairs() {
        let headers = BTreeMap::from([
            ("X-Acme-Secret".to_string(), "header-secret-123".to_string()),
            ("X-Request-Id".to_string(), "req-12345".to_string()),
        ]);
        let mut known = Findings::new();
        collect_response_credentials(
            "db_password=form-secret-123&token_type=bearer https://x.invalid/?api_key=url-secret-123",
            &headers,
            &mut known,
        );
        assert!(known.contains("header-secret-123"), "{known:?}");
        assert!(known.contains("form-secret-123"), "{known:?}");
        assert!(known.contains("url-secret-123"), "{known:?}");
        assert!(!known.contains("req-12345"), "{known:?}");
        let mut known = Findings::new();
        collect_response_credentials(
            "db%5Fpassword=encoded-secret-123",
            &BTreeMap::new(),
            &mut known,
        );
        assert!(known.contains("encoded-secret-123"), "{known:?}");

        let mut known = Findings::new();
        let mut literals = BTreeSet::new();
        assert!(request_has_credentials(
            "",
            &[],
            Some(r#"{"name":"DB_PASSWORD","value":"pair-secret-123"}"#),
            &mut known,
            &mut literals,
        ));
        assert!(known.contains("pair-secret-123"), "{known:?}");
        for body in [
            r#"{"value":"rev-secret-123","name":"DB_PASSWORD"}"#,
            r#"{"name":{"password":"nested-name-secret-123"}}"#,
            r#"{"name":"{"password":"nested-string-secret-123"}"}"#,
        ] {
            let mut known = Findings::new();
            collect_response_credentials(body, &BTreeMap::new(), &mut known);
            let expected = if body.contains("rev-secret-123") {
                "rev-secret-123"
            } else if body.contains("nested-name-secret-123") {
                "nested-name-secret-123"
            } else {
                "nested-string-secret-123"
            };
            assert!(known.contains(expected), "{body}: {known:?}");
            let mut request_known = Findings::new();
            let mut literals = BTreeSet::new();
            assert!(request_has_credentials(
                "",
                &[],
                Some(body),
                &mut request_known,
                &mut literals,
            ));
            assert!(
                request_known.contains(expected),
                "{body}: {request_known:?}"
            );
        }

        let mut known = Findings::new();
        let mut literals = BTreeSet::new();
        let xml = "<credentials><key>xml-secret-123</key></credentials>";
        assert!(request_has_credentials(
            "",
            &[],
            Some(xml),
            &mut known,
            &mut literals,
        ));
        let redacted = Redactor::new(known.iter().cloned()).redact(xml);
        assert!(!redacted.contains("xml-secret-123"), "{redacted}");

        let mut known = Findings::new();
        let mut literals = BTreeSet::new();
        let xml = r#"<credentials><entry key="xml-attr-secret-123"/></credentials>"#;
        assert!(request_has_credentials(
            "",
            &[],
            Some(xml),
            &mut known,
            &mut literals,
        ));
        let redacted = Redactor::new(known.iter().cloned()).redact(xml);
        assert!(!redacted.contains("xml-attr-secret-123"), "{redacted}");

        let mut known = Findings::new();
        collect_response_credentials(
            r#"<account><password>xml-response-secret-123</password></account>"#,
            &BTreeMap::new(),
            &mut known,
        );
        assert!(known.contains("xml-response-secret-123"), "{known:?}");

        let encoded = STANDARD.encode(r#"{"credentials":{"data":{"key":"base64-secret-123"}}}"#);
        let mut known = Findings::new();
        collect_response_credentials(
            &format!(r#"{{"blob":"{encoded}"}}"#),
            &BTreeMap::new(),
            &mut known,
        );
        assert!(known.contains("base64-secret-123"), "{known:?}");
    }

    #[test]
    fn response_and_request_scanning_cover_more_formats() {
        type FormatCase<'a> = (&'a str, Option<&'a str>, &'a [&'a str], &'a [&'a str]);
        let cases: &[FormatCase] = &[
            (
                "database:\n  password: yaml-resp-secret-123\n  token_type: bearer\nenv:\n  - name: DB_PASSWORD\n    value: yaml-pair-secret-123\n",
                Some("application/yaml"),
                &["yaml-resp-secret-123", "yaml-pair-secret-123"],
                &["token_type: bearer"],
            ),
            (
                "export DB_PASSWORD='env-resp-secret-123'\nAPP_NAME=fake-app\n",
                Some("text/x-env"),
                &["env-resp-secret-123"],
                &["APP_NAME=fake-app"],
            ),
            (
                "[database]\npassword = ini-resp-secret-123\n[credentials]\nkey = ini-key-secret-123\n",
                Some("text/ini"),
                &["ini-resp-secret-123", "ini-key-secret-123"],
                &["[database]"],
            ),
            (
                "Server=db.example.invalid;Database=app;User Id=app;Password=conn-resp-secret-123;",
                None,
                &["conn-resp-secret-123"],
                &["Database=app"],
            ),
            (
                "Server=db.example.invalid;ACCOUNTKEY=account-resp-secret-123;",
                None,
                &["account-resp-secret-123"],
                &["Server=db.example.invalid"],
            ),
            (
                "password: |2-\n  longsecret123456\n",
                Some("application/yaml"),
                &["longsecret123456"],
                &["password:"],
            ),
            (
                "password: >2-\n  foldedsecret123456\n",
                Some("application/yaml"),
                &["foldedsecret123456"],
                &["password:"],
            ),
            (
                "Password: plain-resp-secret-123\nName: fake-user\n",
                None,
                &["plain-resp-secret-123"],
                &["Name: fake-user"],
            ),
            (
                "{\"id\":1}\n{\"db_password\":\"ndjson-resp-secret-123\"}\n",
                Some("application/x-ndjson"),
                &["ndjson-resp-secret-123"],
                &["\"id\":1"],
            ),
            (
                "<form><input type=\"password\" name=\"password\" value=\"html-resp-secret-123\"><input name=\"username\" value=\"fake-user\"></form><meta name=\"csrf-token\" content=\"meta-resp-secret-123\">",
                Some("text/html"),
                &["html-resp-secret-123", "meta-resp-secret-123"],
                &["value=\"fake-user\""],
            ),
            (
                "<form><input name=\"password\" value=\"unclosed-resp-secret-123\"",
                Some("text/html"),
                &["unclosed-resp-secret-123"],
                &[],
            ),
        ];
        for (body, content_type, secrets, ordinary) in cases {
            let headers = content_type
                .map(|value| BTreeMap::from([("content-type".to_string(), value.to_string())]))
                .unwrap_or_default();
            let mut known = Findings::new();
            collect_response_credentials(body, &headers, &mut known);
            let redactor = Redactor::new(known.iter().cloned());
            let redacted = redactor.redact(body);
            for secret in *secrets {
                assert!(known.contains(*secret), "{body}: {known:?}");
                assert!(!redacted.contains(*secret), "{redacted}");
            }
            for ordinary in *ordinary {
                assert!(redacted.contains(*ordinary), "{body}: {redacted}");
            }
        }

        let body = "token: |\n  abc\n  def\n";
        let headers =
            BTreeMap::from([("content-type".to_string(), "application/yaml".to_string())]);
        let mut known = Findings::new();
        collect_response_credentials(body, &headers, &mut known);
        let redacted = Redactor::new(known.iter().cloned()).redact(body);
        assert!(
            !redacted.contains("abc") && !redacted.contains("def"),
            "short block lines leaked: {known:?} / {redacted}"
        );

        for (content_type, body, secret) in [
            (
                "application/yaml",
                "credentials:\n  key: request-yaml-secret-123\n",
                "request-yaml-secret-123",
            ),
            (
                "text/html",
                "<input name=\"password\" value=\"request-html-secret-123\">",
                "request-html-secret-123",
            ),
            (
                "text/plain",
                "Server=db.example.invalid;AccountKey=request-conn-secret-123;",
                "request-conn-secret-123",
            ),
            (
                "text/plain",
                "Server=db.example.invalid;ACCOUNTKEY=request-upper-account-secret-123;",
                "request-upper-account-secret-123",
            ),
            (
                "text/plain",
                "accountkey=request-lower-account-secret-123",
                "request-lower-account-secret-123",
            ),
            (
                "text/plain",
                "Authorization: Bearer request-line-secret-123",
                "request-line-secret-123",
            ),
        ] {
            let headers = vec![("Content-Type".to_string(), content_type.to_string())];
            let mut known = Findings::new();
            let mut literals = BTreeSet::new();
            assert!(request_has_credentials(
                "",
                &headers,
                Some(body),
                &mut known,
                &mut literals,
            ));
            assert!(known.contains(secret), "{body}: {known:?}");
            assert!(literals.contains(secret), "{body}: {literals:?}");
        }
    }

    #[test]
    fn mixed_ndjson_ini_comments_and_late_html_are_scanned() {
        for (body, secret, contextual) in [
            (
                "not json\n{\"password\": [\"ndjson-array-secret-123\"]}\n",
                "ndjson-array-secret-123",
                false,
            ),
            ("not json\n{\"password\": 987654}\n", "987654", true),
            ("not json\n{\"password\": \"abc\"}\n", "abc", true),
        ] {
            let mut known = Findings::new();
            collect_response_credentials(body, &BTreeMap::new(), &mut known);
            if contextual {
                assert!(
                    known
                        .contextual()
                        .iter()
                        .any(|finding| finding.value == secret),
                    "{body}: {known:?}"
                );
                let contextual_body =
                    crate::redact::redact_contextual_text(body, known.contextual());
                let redacted = Redactor::new(known.iter().cloned()).redact(&contextual_body);
                assert!(!redacted.contains(secret), "{body}: {redacted}");
            } else {
                let redactor = Redactor::new(known.iter().cloned());
                let redacted = redactor.redact(body);
                assert!(!redacted.contains(secret), "{body}: {known:?} {redacted}");
            }
        }

        let ini = "# config\n[credentials] ; note\nkey = ini-comment-secret-123\n";
        let mut known = Findings::new();
        collect_response_credentials(ini, &BTreeMap::new(), &mut known);
        let redacted = Redactor::new(known.iter().cloned()).redact(ini);
        assert!(!redacted.contains("ini-comment-secret-123"), "{redacted}");

        let html = format!(
            "<style>{}</style><form><input name=\"password\" value=\"html-late-secret-123\"></form>",
            "x".repeat(5000)
        );
        let mut known = Findings::new();
        collect_response_credentials(&html, &BTreeMap::new(), &mut known);
        let redacted = Redactor::new(known.iter().cloned()).redact(&html);
        assert!(!redacted.contains("html-late-secret-123"), "{redacted}");
    }

    #[test]
    fn boolean_html_nextline_yaml_and_brocketed_fallbacks_are_scanned() {
        for (content_type, body, secrets) in [
            (
                Some("text/html"),
                r#"<input type="password" disabled name="password" value="html-bool-secret-123"><input name="password" required value="html-bool2-secret-123">"#,
                &["html-bool-secret-123", "html-bool2-secret-123"][..],
            ),
            (
                Some("application/yaml"),
                "password:\n  yaml-nextline-secret-123\n",
                &["yaml-nextline-secret-123"][..],
            ),
            (
                Some("application/yaml"),
                "items:\n  - value: yaml-rev-secret-123\n    name: DB_PASSWORD\n",
                &["yaml-rev-secret-123"][..],
            ),
            (
                Some("application/yaml"),
                "items:\n  - name: DB_PASSWORD\n    value:\n      - yaml-nested-pair-secret-123\n",
                &["yaml-nested-pair-secret-123"][..],
            ),
            (
                Some("text/html"),
                "Password: <html-plain-angle-secret-123>",
                &["html-plain-angle-secret-123"][..],
            ),
            (
                Some("application/json"),
                "{broken json\nPassword: {json-brace-secret-123}",
                &["json-brace-secret-123"][..],
            ),
            (
                Some("application/json"),
                "{broken json\nPassword: [json-bracket-secret-123]",
                &["json-bracket-secret-123"][..],
            ),
        ] {
            let headers = content_type
                .map(|value| BTreeMap::from([("content-type".to_string(), value.to_string())]))
                .unwrap_or_default();
            let mut known = Findings::new();
            collect_response_credentials(body, &headers, &mut known);
            let redactor = Redactor::new(known.iter().cloned());
            let redacted = redactor.redact(body);
            for secret in secrets {
                assert!(!redacted.contains(*secret), "{body}: {known:?} {redacted}");
            }
        }

        for (content_type, body, secret) in [
            (
                "text/html",
                r#"<input type="password" disabled name="password" value="request-html-bool-secret-123">"#,
                "request-html-bool-secret-123",
            ),
            (
                "application/yaml",
                "password:\n  request-yaml-nextline-secret-123\n",
                "request-yaml-nextline-secret-123",
            ),
        ] {
            let headers = vec![("Content-Type".to_string(), content_type.to_string())];
            let mut known = Findings::new();
            let mut literals = BTreeSet::new();
            assert!(request_has_credentials(
                "",
                &headers,
                Some(body),
                &mut known,
                &mut literals,
            ));
            assert!(known.contains(secret), "{body}: {known:?}");
            assert!(literals.contains(secret), "{body}: {literals:?}");
        }
    }

    #[test]
    fn malformed_format_falls_back_to_line_patterns_and_never_skips_scanning() {
        for (content_type, body, expected) in [
            (
                Some("application/yaml"),
                "not: [valid yaml\nPassword:fallback-yaml-secret-123\n",
                "fallback-yaml-secret-123",
            ),
            (
                Some("text/html"),
                "broken markup with no tags\nPassword: fallback-html-secret-123",
                "fallback-html-secret-123",
            ),
            (
                Some("application/json"),
                "{broken json password: fallback-json-secret-123",
                "fallback-json-secret-123",
            ),
        ] {
            let headers = content_type
                .map(|value| BTreeMap::from([("content-type".to_string(), value.to_string())]))
                .unwrap_or_default();
            let mut known = Findings::new();
            collect_response_credentials(body, &headers, &mut known);
            let redactor = Redactor::new(known.iter().cloned());
            let redacted = redactor.redact(body);
            assert!(
                !redacted.contains(expected),
                "body: {body} known: {known:?} redacted: {redacted}"
            );
        }

        for (content_type, body, expected) in [
            (
                Some("application/x-ndjson"),
                "not json\n{\"x_very_long_sensitive_password\":\"ndjson-mixed-secret-123\"}\n",
                "ndjson-mixed-secret-123",
            ),
            (
                None,
                "not json\n{\"x_very_long_sensitive_password\":\"sniffed-ndjson-secret-123\"}\n",
                "sniffed-ndjson-secret-123",
            ),
        ] {
            let headers = content_type
                .map(|value| BTreeMap::from([("content-type".to_string(), value.to_string())]))
                .unwrap_or_default();
            let mut known = Findings::new();
            collect_response_credentials(body, &headers, &mut known);
            let redactor = Redactor::new(known.iter().cloned());
            let redacted = redactor.redact(body);
            assert!(
                !redacted.contains(expected),
                "body: {body} known: {known:?} redacted: {redacted}"
            );
        }

        for (content_type, body, expected) in [
            (
                Some("application/yaml"),
                "password: parsed-yaml-secret-123\n",
                "parsed-yaml-secret-123",
            ),
            (
                Some("text/html"),
                "<input name=\"password\" value=\"parsed-html-secret-123\">",
                "parsed-html-secret-123",
            ),
        ] {
            let headers = content_type
                .map(|value| BTreeMap::from([("content-type".to_string(), value.to_string())]))
                .unwrap_or_default();
            let mut known = Findings::new();
            collect_response_credentials(body, &headers, &mut known);
            let redactor = Redactor::new(known.iter().cloned());
            let redacted = redactor.redact(body);
            assert!(
                !redacted.contains(expected),
                "body: {body} known: {known:?} redacted: {redacted}"
            );
        }
    }

    #[test]
    fn response_scanner_labels_rules_and_strengths() {
        let body = r#"{"password":"required","token":"active","access_token":"long-secret-12345","api_key":4930}"#;
        let headers = BTreeMap::from([
            (
                "x-api-key".to_string(),
                "long-header-secret-12345".to_string(),
            ),
            ("x-auth-token".to_string(), "active".to_string()),
        ]);
        let mut findings = Findings::new();
        collect_response_credentials(body, &headers, &mut findings);
        let contextual = findings.contextual();
        for (value, rule, location) in [
            ("required", "key:password", "$.password"),
            ("active", "key:token", "$.token"),
            ("4930", "key:api_key", "$.api_key"),
            ("active", "header:x-auth-token", "header:x-auth-token"),
        ] {
            assert!(
                contextual.iter().any(|finding| {
                    finding.value == value
                        && finding.rule == rule
                        && finding.location.to_string() == location
                }),
                "missing contextual {value} {rule} {location}: {contextual:?}"
            );
        }
        let globals: Vec<Finding> = findings.findings().collect();
        for (value, rule, strength) in [
            ("long-secret-12345", "key:access_token", Strength::Likely),
            (
                "long-header-secret-12345",
                "header:x-api-key",
                Strength::Likely,
            ),
        ] {
            assert!(
                globals.iter().any(|finding| {
                    finding.value == value && finding.rule == rule && finding.strength == strength
                }),
                "missing global {value} {rule}: {globals:?}"
            );
        }
        assert!(!findings.contains("required"));
        assert!(!findings.contains("active"));

        let mut tokens = Findings::new();
        collect_response_credentials(
            &format!("Bearer bearer-token-123 {FAKE_GITHUB}"),
            &BTreeMap::new(),
            &mut tokens,
        );
        let globals: Vec<Finding> = tokens.findings().collect();
        for (value, rule) in [
            ("bearer-token-123", "bearer"),
            (FAKE_GITHUB, "issuer:github"),
        ] {
            assert!(
                globals.iter().any(|finding| {
                    finding.value == value
                        && finding.rule == rule
                        && finding.strength == Strength::Certain
                }),
                "missing certain {value} {rule}: {globals:?}"
            );
        }
    }

    #[test]
    fn response_scanner_detects_sensitive_headers() {
        let headers = BTreeMap::from([
            (
                "authorization".to_string(),
                "Bearer hdr-bearer-token-123".to_string(),
            ),
            (
                "proxy-authorization".to_string(),
                "Basic dXNlcjpwYXNzd29yZA==".to_string(),
            ),
            (
                "set-cookie".to_string(),
                "sid=cookie-secret-999; Path=/; HttpOnly".to_string(),
            ),
            ("x-api-key".to_string(), "header-api-key-123".to_string()),
            (
                "x-auth-token".to_string(),
                "header-auth-token-456".to_string(),
            ),
        ]);
        let mut known = Findings::new();
        collect_response_credentials("", &headers, &mut known);
        for expected in [
            "hdr-bearer-token-123",
            "dXNlcjpwYXNzd29yZA==",
            "cookie-secret-999",
            "header-api-key-123",
            "header-auth-token-456",
        ] {
            assert!(known.contains(expected), "missing {expected}: {known:?}");
        }
        assert!(!known.contains("Bearer"));
        assert!(!known.contains("Basic"));
        assert!(!known.contains("HttpOnly"));
        assert!(!known.contains("Path=/"));
    }

    #[test]
    fn response_scanner_skips_short_and_normal_values() {
        let body = r#"{"token":"abc","password":"12345","secret":"","api_key":"-----","data":"normal words"}"#;
        let headers = BTreeMap::from([
            ("authorization".to_string(), "Bearer short".to_string()),
            ("x-api-key".to_string(), "abc".to_string()),
            ("set-cookie".to_string(), "a=1; Path=/".to_string()),
        ]);
        let mut known = Findings::new();
        collect_response_credentials(body, &headers, &mut known);
        assert!(known.is_empty(), "unexpected redactions: {known:?}");

        let mut known = Findings::new();
        collect_response_credentials("plain text normal words", &BTreeMap::new(), &mut known);
        assert!(known.is_empty(), "unexpected redactions: {known:?}");
    }

    #[test]
    fn response_scanner_redacts_encoded_forms_via_redactor() {
        let token = "tok \"with\" spaces";
        let json_body = format!("{{\"access_token\":{:?}}}", token);
        let mut known = Findings::new();
        collect_response_credentials(&json_body, &BTreeMap::new(), &mut known);
        assert!(known.contains(token));
        let redactor = Redactor::new(known);
        assert_eq!(
            redactor.redact("{\"access_token\":\"tok%20%22with%22%20spaces\"}"),
            "{\"access_token\":\"***\"}"
        );
        assert_eq!(redactor.redact(&json_body), "{\"access_token\":\"***\"}");
    }

    #[test]
    fn redacts_overlapping_and_adjacent_known_values() {
        let overlap = Redactor::new(vec!["abc".to_string(), "cdef".to_string()]);
        assert_eq!(overlap.redact("abcdef"), "***");
        assert_eq!(overlap.redact("xabcdefy"), "x***y");
        let adjacent = Redactor::new(vec!["abc".to_string(), "def".to_string()]);
        assert_eq!(adjacent.redact("abcdef"), "******");
    }

    #[test]
    fn redacts_form_encoded_spaces() {
        let r = Redactor::new(vec!["pass word".to_string()]);
        assert_eq!(r.redact("pass word"), "***");
        assert_eq!(r.redact("pass+word"), "***");
        assert_eq!(r.redact("pass%20word"), "***");
        assert_eq!(r.redact("https://x/?q=pass+word"), "https://x/?q=***");
        assert_eq!(r.redact("{\"pass\":\"pass+word\"}"), "{\"pass\":\"***\"}");

        let long = format!("{} {}", "a".repeat(32), "b".repeat(31));
        let long_plus = long.replace(' ', "+");
        let long_redactor = Redactor::new(vec![long]);
        assert_eq!(long_redactor.redact(&long_plus), "***");
    }

    #[test]
    fn redacts_long_anchored_overlapping_values() {
        let first = "a".repeat(64);
        let second = format!("{}{}", "a".repeat(32), "b".repeat(32));
        let input = format!("{}{}", "a".repeat(64), "b".repeat(32));
        let r = Redactor::new(vec![first, second]);
        assert_eq!(r.redact(&input), "***");
    }

    #[test]
    fn redacts_duplicated_large_value_quickly() {
        let big = "a\"b\\".repeat(10_000);
        let r = Redactor::new(vec![big.clone()]);
        let input = format!("x{big}{big}y\\");
        let started = Instant::now();
        let output = r.redact(&input);
        let elapsed = started.elapsed();
        assert_eq!(output, "x***y\\");
        assert!(elapsed < NOT_QUADRATIC, "redaction took {elapsed:?}");
    }

    /// Found by `fuzz/fuzz_targets/redact.rs`: every backslash has many possible spellings.
    #[test]
    fn redacts_runs_of_backslashes_quickly() {
        let run = "\\".repeat(120);
        let value = format!("dummy-BEGIN-ZmFrZS1kdW1teQ-0123456789{run}END-dummy");
        let r = Redactor::new(vec![value.clone()]);
        let body = format!("[\"{}\"]", value.replace('\\', "\\\\")).repeat(10);
        let started = Instant::now();
        let output = r.redact(&body);
        let elapsed = started.elapsed();
        assert_eq!(output, "[\"***\"]".repeat(10));
        assert!(
            elapsed < Duration::from_secs(15),
            "redaction took {elapsed:?}"
        );
    }

    #[test]
    fn values_too_expensive_to_search_hide_the_rest() {
        let run = "\\".repeat(1500);
        let value = format!("dummy-BEGIN-ZmFrZS1kdW1teQ-0123456789{run}END-dummy");
        let r = Redactor::new(vec![value.clone()]);
        let output = r.redact(&format!("start [{value}]").repeat(8));
        assert!(output.starts_with("start [***"), "{output}");
        assert!(output.ends_with("***"), "{output}");
        assert!(!output.contains("dummy"), "{output}");
    }

    #[test]
    fn many_copies_of_an_escaped_key_leave_the_other_text() {
        let lines: Vec<String> = (0..26)
            .map(|line| format!("{line:02}").repeat(32))
            .collect();
        let value = format!("dummy key\n{}\nend", lines.join("\n"));
        let r = Redactor::new(vec![value.clone(), format!("{value}\n")]);
        let body = format!("[{}]", value.replace('\n', "\\n"));
        assert_eq!(r.redact(&body.repeat(40)), "[***]".repeat(40));
    }

    #[test]
    fn truncated_redaction_matches_full_redaction_then_truncation() {
        let r = Redactor::new(vec![
            "secret".to_string(),
            "abc".to_string(),
            "é".to_string(),
        ]);
        let body = format!("{}secret abcé{}", "x".repeat(40), "secret abcé".repeat(50));
        let full = r.redact(&body);
        for max in [0, 1, 2, 3, 4, 5, 10, 41, 42, 43, 100, 4096] {
            let (actual, truncated) = r.redact_truncated(&body, max);
            let (expected, expected_truncated) = crate::output::truncate_body_with_limit(
                &full,
                crate::output::BodyLimit::Bytes(max),
            );
            assert_eq!(actual, expected, "max={max}");
            assert_eq!(truncated, expected_truncated, "max={max}");
        }

        let long = format!("long-secret-{}", "x".repeat(80));
        let anchored = Redactor::new(vec![long.clone(), "abc".to_string()]);
        let long_body = format!("{}x{}", "a".repeat(32), long.repeat(8));
        let long_full = anchored.redact(&long_body);
        for max in [0, 1, 3, 64, 4096, long_full.len() - 1] {
            let (actual, truncated) = anchored.redact_truncated(&long_body, max);
            let (expected, expected_truncated) = crate::output::truncate_body_with_limit(
                &long_full,
                crate::output::BodyLimit::Bytes(max),
            );
            assert_eq!(actual, expected, "long max={max}");
            assert_eq!(truncated, expected_truncated, "long max={max}");
        }

        let empty = Redactor::new(Vec::<String>::new());
        assert_eq!(
            empty.redact_truncated("abcdef", 3),
            ("abc".to_string(), true)
        );
        assert_eq!(empty.redact_truncated("abc", 3), ("abc".to_string(), false));
        assert_eq!(empty.redact_truncated("aéé", 3), ("aé".to_string(), true));
    }

    #[test]
    fn redact_truncated_stops_after_output_limit() {
        let r = Redactor::new(vec!["secret".to_string()]);
        let body = "x".repeat(4 * 1024 * 1024);
        let started = Instant::now();
        r.redact(&body);
        let full = started.elapsed();
        let started = Instant::now();
        let (output, truncated) = r.redact_truncated(&body, 64);
        let elapsed = started.elapsed();
        assert_eq!(output.len(), 64);
        assert!(output.bytes().all(|byte| byte == b'x'));
        assert!(truncated);
        assert!(
            elapsed < full / 4,
            "truncated redaction took {elapsed:?}, all of it {full:?}"
        );
    }

    #[test]
    fn redact_truncated_handles_long_periodic_overlap_quickly() {
        let value = "a".repeat(128 * 1024);
        let r = Redactor::new(vec![value]);
        let body = "a".repeat(2 * 128 * 1024);
        let started = Instant::now();
        let (output, truncated) = r.redact_truncated(&body, 4096);
        let elapsed = started.elapsed();
        assert_eq!(output, "***");
        assert!(!truncated);
        assert!(
            elapsed < NOT_QUADRATIC,
            "long periodic truncated redaction took {elapsed:?}"
        );
    }

    #[test]
    fn redacts_overlap_when_anchor_leads_value() {
        let first = format!("zx{}", "a".repeat(61));
        let second = format!("x{}", "a".repeat(63));
        let input = format!("zx{}", "a".repeat(63));
        let r = Redactor::new(vec![first, second]);
        assert_eq!(r.redact(&input), "***");
    }

    #[test]
    fn redacts_many_repeated_anchored_matches_quickly() {
        let value = format!("{}b", "a".repeat(63));
        let input = value.repeat(8192);
        let r = Redactor::new(vec![value]);
        let started = Instant::now();
        let output = r.redact(&input);
        let elapsed = started.elapsed();
        assert_eq!(output.len(), 3 * 8192);
        assert!(output.bytes().all(|byte| byte == b'*'));
        assert!(elapsed < NOT_QUADRATIC, "redaction took {elapsed:?}");
    }

    #[test]
    fn redacts_longest_first_and_skips_empty() {
        let r = Redactor::new(vec![
            "tok".to_string(),
            "tok123".to_string(),
            String::new(),
            "supersecret".to_string(),
        ]);
        assert_eq!(r.redact("tok123 and tok"), "*** and ***");
        assert_eq!(
            r.redact("Bearer supersecret and tok123"),
            "Bearer *** and ***"
        );
        assert_eq!(r.redact("plain"), "plain");
        let empty = Redactor::new(vec![String::new()]);
        assert_eq!(empty.redact("anything"), "anything");
    }

    #[test]
    fn redacts_in_url_header_body_error_strings() {
        let r = Redactor::new(vec!["s3cr3t".to_string(), "cap_val".to_string()]);
        assert_eq!(r.redact("https://x/?token=s3cr3t"), "https://x/?token=***");
        assert_eq!(
            r.redact("Authorization: Bearer s3cr3t"),
            "Authorization: Bearer ***"
        );
        assert_eq!(r.redact("{\"v\":\"cap_val\"}"), "{\"v\":\"***\"}");
        assert_eq!(r.redact("error: cap_val failed"), "error: *** failed");
    }

    #[test]
    fn redacts_percent_encoded_and_json_escaped_variants() {
        let secret = "pa ss\"q\\w";
        let r = Redactor::new(vec![secret.to_string()]);
        assert_eq!(r.redact("?t=pa%20ss%22q\\w"), "?t=***");
        assert_eq!(r.redact("?t=pa+ss"), "?t=pa+ss");
        assert_eq!(
            r.redact("{\"seen\":\"pa ss\\\"q\\\\w\"}"),
            "{\"seen\":\"***\"}"
        );
        assert_eq!(
            r.redact("{\"seen\":\"pa%20ss%22q\\w\"}"),
            "{\"seen\":\"***\"}"
        );
        assert_eq!(r.redact("https://x/pa%20ss%22q%5Cw"), "https://x/***");
        assert_eq!(r.redact("https://x/p/pa%20ss%22q/w"), "https://x/p/***");
        let apostrophe = Redactor::new(vec!["pass word's".to_string()]);
        assert_eq!(
            apostrophe.redact("https://x/p/pass%20word's"),
            "https://x/p/***"
        );
        assert_eq!(
            apostrophe.redact("https://x/?q=pass%20word%27s"),
            "https://x/?q=***"
        );
    }

    #[test]
    fn redacts_alternate_json_escapes_and_lowercase_percent_escapes() {
        let r = Redactor::new(vec![
            "abc/def".to_string(),
            "päss".to_string(),
            "a<b&c".to_string(),
            "a+b".to_string(),
            "x=y'z".to_string(),
        ]);
        assert_eq!(r.redact("{\"t\":\"abc\\/def\"}"), "{\"t\":\"***\"}");
        assert_eq!(r.redact("{\"t\":\"p\\u00e4ss\"}"), "{\"t\":\"***\"}");
        assert_eq!(r.redact("{\"t\":\"p\\u00E4ss\"}"), "{\"t\":\"***\"}");
        assert_eq!(r.redact("{\"t\":\"a\\u003cb\\u0026c\"}"), "{\"t\":\"***\"}");
        assert_eq!(r.redact("{\"t\":\"a\\u002Bb\"}"), "{\"t\":\"***\"}");
        assert_eq!(r.redact("{\"t\":\"x\\u003dy\\u0027z\"}"), "{\"t\":\"***\"}");
        assert_eq!(r.redact("?t=abc%2fdef"), "?t=***");
        assert_eq!(r.redact("?t=p%c3%a4ss"), "?t=***");
    }

    #[test]
    fn redacts_per_character_json_escape_subsets_and_component_percent_forms() {
        let r = Redactor::new(vec![
            "pa ss\"q\\w".to_string(),
            "a`b".to_string(),
            "a=b'c".to_string(),
            "a=b<c".to_string(),
            "a=b&c".to_string(),
            "pa ss@!w".to_string(),
        ]);
        assert_eq!(
            r.redact("{\"x\":\"pa ss\\u0022q\\\\w\"}"),
            "{\"x\":\"***\"}"
        );
        assert_eq!(r.redact("{\"x\":\"a\\u0060b\"}"), "{\"x\":\"***\"}");
        assert_eq!(r.redact("{\"x\":\"a=b\\u0027c\"}"), "{\"x\":\"***\"}");
        assert_eq!(r.redact("{\"x\":\"a=b\\u003cc\"}"), "{\"x\":\"***\"}");
        assert_eq!(r.redact("{\"x\":\"a=b\\u003Cc\"}"), "{\"x\":\"***\"}");
        assert_eq!(r.redact("{\"x\":\"a=b\\u0026c\"}"), "{\"x\":\"***\"}");
        assert_eq!(r.redact("?q=pa%20ss%40!w"), "?q=***");
    }

    #[test]
    fn backtracks_over_ambiguous_backslash_and_percent_encodings() {
        let r = Redactor::new(vec![r"\\".to_string()]);
        assert_eq!(r.redact(r"\\%"), "***%");
        assert_eq!(r.redact(r"\\\\"), "***");
        let pct = Redactor::new(vec!["%25".to_string()]);
        assert_eq!(pct.redact("%2525"), "***");
    }

    #[test]
    fn redacts_large_values_without_panicking() {
        let big = "a\"b\\".repeat(10_000);
        let r = Redactor::new(vec![big.clone()]);
        assert_eq!(r.redact(&format!("x{big}y")), "x***y");
    }

    #[test]
    fn redacts_normalized_backslash_with_escaped_slashes() {
        let r = Redactor::new(vec!["a\\bc".to_string()]);
        assert_eq!(
            r.redact("{\"t\":\"\\/start\\/a\\/bc\"}"),
            "{\"t\":\"\\/start\\/***\"}"
        );
        assert_eq!(
            r.redact("{\"t\":\"\\/start\\/a\\u002fbc\"}"),
            "{\"t\":\"\\/start\\/***\"}"
        );
        assert_eq!(
            r.redact("{\"t\":\"\\/start\\/a\\u002Fbc\"}"),
            "{\"t\":\"\\/start\\/***\"}"
        );
        assert_eq!(r.redact("https://x/start/a%2Fbc"), "https://x/start/***");
    }

    #[test]
    fn redacts_large_json_escaped_backslash_value_quickly() {
        let value = "\\".repeat(10_000);
        let escaped = value.replace('\\', "\\\\");
        let input = format!("{{\"v\":\"{escaped}\"}}");
        let r = Redactor::new(vec![value]);
        let started = Instant::now();
        let output = r.redact(&input);
        let elapsed = started.elapsed();
        assert_eq!(output, "{\"v\":\"***\"}");
        assert!(elapsed < NOT_QUADRATIC, "redaction took {elapsed:?}");
    }

    #[test]
    fn prefilter_rejects_long_late_mismatch_quickly() {
        let value = format!("{}x", "\\".repeat(1_000));
        let body = "\\".repeat(20_001);
        let r = Redactor::new(vec![value]);
        let started = Instant::now();
        let output = r.redact(&body);
        let elapsed = started.elapsed();
        assert_eq!(output, body);
        assert!(elapsed < NOT_QUADRATIC, "redaction took {elapsed:?}");
    }

    #[test]
    fn long_value_with_rare_anchor_still_redacts() {
        let value = format!("{}x", "\\".repeat(100));
        let r = Redactor::new(vec![value.clone()]);
        assert_eq!(r.redact(&format!("pre{value}post")), "pre***post");
        let escaped = format!("{}x", "\\".repeat(200));
        assert_eq!(r.redact(&format!("pre{escaped}post")), "pre***post");
    }

    #[test]
    fn replacement_marker_is_not_reprocessed_and_unicode_ok() {
        let r = Redactor::new(vec!["*".to_string(), "é".to_string()]);
        assert_eq!(r.redact("a*é"), "a******");
    }

    #[test]
    fn redacts_standard_and_url_safe_base64_padded_and_unpadded() {
        let r = Redactor::new(vec!["secret?a>bc?x".to_string()]);
        for form in [
            "c2VjcmV0P2E+YmM/eA==",
            "c2VjcmV0P2E+YmM/eA",
            "c2VjcmV0P2E-YmM_eA==",
            "c2VjcmV0P2E-YmM_eA",
        ] {
            assert_eq!(r.redact(form), "***", "form {form}");
            assert_eq!(r.redact(&format!("pre {form} post")), "pre *** post");
        }

        let padded = Redactor::new(vec!["ab".to_string()]);
        assert_eq!(padded.redact("YWI="), "***");
        assert_eq!(padded.redact("YWI"), "***");
    }

    #[test]
    fn redacts_percent_and_json_escaped_base64_forms() {
        let r = Redactor::new(vec!["secret?a>bc?x".to_string()]);
        assert_eq!(r.redact("c2VjcmV0P2E%2BYmM%2FeA%3D%3D"), "***");
        assert_eq!(r.redact("c2VjcmV0P2E%2bYmM%2feA%3d%3d"), "***");
        assert_eq!(r.redact("c2VjcmV0P2E%2DYmM%5FeA%3D%3D"), "***");
        assert_eq!(r.redact(r"c2VjcmV0P2E+YmM\/eA=="), "***");
        assert_eq!(r.redact(r"c2VjcmV0P2E\u002BYmM\u002feA=="), "***");
        assert_eq!(r.redact(r"c2VjcmV0P2E\u002bYmM\u002FeA=="), "***");
        assert_eq!(
            r.redact(r#"{"a":"c2VjcmV0P2E+YmM\/eA==","b":"c2VjcmV0P2E\u002BYmM\u002feA=="}"#),
            r#"{"a":"***","b":"***"}"#
        );
    }

    #[test]
    fn redacts_short_values_base64_and_skips_empty() {
        let short = Redactor::new(vec!["a".to_string()]);
        assert_eq!(short.redact("YQ=="), "***");
        assert_eq!(short.redact("YQ"), "***");
        // `YR` shares the leading bits of `YQ` but has non-zero trailing padding bits.
        assert_eq!(short.redact("YR"), "YR");

        let empty = Redactor::new(vec![String::new()]);
        assert_eq!(empty.redact("YQ== c2VjcmV0"), "YQ== c2VjcmV0");

        let mixed = Redactor::new(vec![String::new(), "secret".to_string()]);
        assert_eq!(mixed.redact("c2VjcmV0"), "***");
        assert_eq!(mixed.redact(""), "");
    }

    #[test]
    fn base64_inner_mixed_chars_are_hidden_across_line_breaks() {
        let r = Redactor::new(vec!["12345".to_string()]);
        // `ayAxMjM0NT4-` is Base64 for `k 12345>>`; `A` and `T` mix value bits with
        // neighbors. Wrapping between them and the value must still hide both.
        for (wrapped, expected) in [
            ("ayA\nxMjM0N\r\nT4-", "ay\n***4-"),
            ("ayA\\nxMjM0N\\r\\nT4-", "ay\\n***4-"),
        ] {
            assert_eq!(r.redact(wrapped), expected, "{wrapped:?}");
        }
    }

    #[test]
    fn redacts_overlapping_known_values_and_base64_forms() {
        let r = Redactor::new(vec!["tok".to_string(), "tok123".to_string()]);
        assert_eq!(r.redact("tok123 and tok"), "*** and ***");
        assert_eq!(r.redact("dG9rMTIz and dG9r"), "*** and ***");
    }

    #[test]
    fn base64_expansion_covers_two_levels_only() {
        let r = Redactor::new(vec!["secret".to_string()]);
        assert_eq!(r.redact("c2VjcmV0"), "***");
        assert_eq!(r.redact("YzJWamNtVjA="), "***");
        assert_eq!(r.redact("WXpKV2FtTnRWakE9"), "WXpKV2FtTnRWakE9");
        let explicit = Redactor::new(vec!["secret".to_string(), "YzJWamNtVjA=".to_string()]);
        assert_eq!(explicit.redact("YzJWamNtVjA="), "***");

        let known_base64 = Redactor::new(vec!["c2VjcmV0".to_string()]);
        assert_eq!(known_base64.redact("c2VjcmV0"), "***");
        assert_eq!(known_base64.redact("YzJWamNtVjA="), "***");
        assert_eq!(known_base64.redact("WXpKV2FtTnRWakE9"), "***");
        assert_eq!(
            known_base64.redact("V1hwS1YyRnRUblJXYWtFOQ=="),
            "V1hwS1YyRnRUblJXYWtFOQ=="
        );
    }

    #[test]
    fn md5_hex_matches_known_vectors() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex(b"message digest"),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
        assert_eq!(
            md5_hex(
                b"12345678901234567890123456789012345678901234567890123456789012345678901234567890"
            ),
            "57edf4a22be3c955ac49da2e2107b67a"
        );
        for (input, expected) in [
            (vec![b'a'; 55], "ef1772b6dff9a122358552954ad0df65"),
            (vec![b'a'; 56], "3b0c8ac703f828b04c6c197006d17218"),
            (vec![b'a'; 64], "014842d480b571495a4a0363793f7367"),
            (vec![b'a'; 65], "c743a45e0d2e6a95cb859adae0248435"),
        ] {
            assert_eq!(md5_hex(&input), expected);
        }
    }

    #[test]
    fn case_hashes_and_random_secret_pieces_are_redacted() {
        let secret = "limit-Secret-0123456789";
        let r = Redactor::new(vec![secret.to_string()]);
        let sha = hex_encode(&Sha256::digest(secret.as_bytes()));
        let md5 = md5_hex(secret.as_bytes());
        for form in [
            secret.to_string(),
            secret.to_uppercase(),
            secret.to_lowercase(),
            STANDARD.encode(STANDARD.encode(secret)),
            sha.clone(),
            sha.to_uppercase(),
            md5.clone(),
            md5.to_uppercase(),
        ] {
            assert_eq!(
                r.redact(&form),
                "***",
                "known value spelling was not hidden"
            );
        }
        let start = &secret[..12];
        assert_eq!(r.redact(start), start);
        let reversed: String = secret.chars().rev().collect();
        assert_eq!(r.redact(&reversed), reversed);
        let base64 = STANDARD.encode(secret.as_bytes());
        let upper_base64 = base64.to_uppercase();
        assert_eq!(r.redact(&upper_base64), upper_base64);

        let random = "Zx9Kq2Lm7Rt4Vw8Yb3Nc6Hd1Pf5Jg0";
        let rp = Redactor::new(vec![random.to_string()]);
        for piece in [
            random[..12].to_string(),
            random[5..20].to_string(),
            random[random.len() - 12..].to_string(),
            random[..12].to_uppercase(),
        ] {
            assert_eq!(rp.redact(&piece), "***", "random piece was not hidden");
        }
        let short = &random[..11];
        assert_eq!(rp.redact(short), short);
        assert_eq!(
            rp.redact(&format!("{}truncated", &random[..12])),
            "***truncated"
        );
        assert_eq!(
            rp.redact(&format!("a{}", &random[..12])),
            format!("a{}", &random[..12])
        );
    }

    #[test]
    fn short_hex_and_digest_forms_stay_case_insensitive() {
        let short = "éé";
        let r = Redactor::new(vec![short.to_string()]);
        assert_eq!(r.redact("C3A9C3A9"), "***");
        let r = Redactor::new(vec!["abc".to_string()]);
        let sha = hex_encode(&Sha256::digest(b"abc")).to_uppercase();
        let md5 = md5_hex(b"abc").to_uppercase();
        assert_eq!(r.redact(&sha), "***");
        assert_eq!(r.redact(&md5), "***");
        assert_eq!(r.redact("ABC"), "ABC");
    }

    #[test]
    fn encoded_value_spellings_are_held_at_stream_tail() {
        let secret = "Zx9Kq2Lm7Rt4Vw8Yb3Nc6Hd1Pf5Jg0";
        let r = Redactor::new(vec![secret.to_string()]);
        let base64 = STANDARD.encode(secret);
        assert_eq!(r.split_tail_len(&format!("x {}", &base64[..10])), 10);
        let hex = hex_encode(secret.as_bytes());
        assert_eq!(r.split_tail_len(&format!("x {}", &hex[..12])), 12);
        let sha = hex_encode(&Sha256::digest(secret.as_bytes()));
        assert_eq!(r.split_tail_len(&format!("x {}", &sha[..12])), 12);
        let escaped = serde_json::to_string(secret).unwrap();
        let escaped = &escaped[1..escaped.len() - 1];
        let encoded = escaped.replace('/', r"\/");
        assert_eq!(r.split_tail_len(&format!("x {}", &encoded[..12])), 12);
        let short = Redactor::new(vec!["abcd".to_string()]);
        assert_eq!(short.split_tail_len("x ab"), 2);
        let slash_secret = "Zx9/Kq2+Lm7Rt4Vw8Yb3Nc6Hd1Pf5Jg0";
        let escaped_secret = slash_secret.replace('/', r"\/");
        let percent_secret = slash_secret.replace('/', "%2F").replace('+', "%2B");
        let double_secret = slash_secret.replace('/', "%252F").replace('+', "%252B");
        let rslash = Redactor::new(vec![slash_secret.to_string()]);
        assert_eq!(
            rslash.split_tail_len(&format!("x {}", &escaped_secret[..12])),
            12
        );
        assert_eq!(
            rslash.split_tail_len(&format!("x {}", &percent_secret[..12])),
            12
        );
        assert_eq!(
            rslash.split_tail_len(&format!("x {}", &double_secret[..12])),
            12
        );
        let unicode = "café";
        let ru = Redactor::new(vec![unicode.to_string()]);
        assert_eq!(ru.split_tail_len("pre caf\\u00"), 7);
        assert_eq!(ru.split_tail_len("pre caf\\u00E"), 8);
        assert_eq!(ru.extending_tail_len("pre caf\\u00", "e9 x post"), 7);
        let ra = Redactor::new(vec!["secret".to_string()]);
        assert_eq!(ra.split_tail_len("pre \\u0073e"), 7);
        assert_eq!(ra.extending_tail_len("pre \\u0073e", "cret x"), 7);
        let short_percent = Redactor::new(vec!["a+b".to_string()]);
        assert_eq!(short_percent.split_tail_len("pre a%2"), 3);
        assert_eq!(short_percent.extending_tail_len("pre a%2", "bb x"), 3);
        let long = "Ab3dE5fG7hI9jK1lM2nO4pQ6".repeat(200);
        let half = long.len() / 2;
        let cap = MAX_SPLIT_VALUE_LEN;
        assert!(long.len() > cap);
        let rlong = Redactor::new(vec![long.clone()]);
        assert_eq!(rlong.split_tail_len(&long[..half]), half);
        assert_eq!(rlong.split_tail_len(&long[..cap]), cap);
        assert_eq!(
            rlong.split_tail_len(&format!("pre {}", &long[..3000])),
            3000
        );
        assert_eq!(
            rlong.extending_tail_len(&format!("pre {}", &long[..3000]), &long[3000..cap]),
            3000
        );
        assert_eq!(
            rlong.extending_tail_len(&format!("pre {}", &long[..cap]), &long[cap..]),
            cap
        );
    }

    #[test]
    fn large_captures_skip_partial_index_and_ordinary_ids_are_not_piece_matched() {
        let big = "A1b2C3d4E5f6G7h8".repeat(6_250);
        let r = Redactor::new(vec![big]);
        assert!(r.partials.windows.is_empty());
        let order = "order-2026-12-29-shipping-label-7";
        let r = Redactor::new(vec![order.to_string()]);
        assert_eq!(r.redact("shipping-lab"), "shipping-lab");
        let r = Redactor::new(vec!["application/json".to_string()]);
        assert_eq!(r.redact("application/"), "application/");
    }

    #[test]
    fn split_tail_len_finds_known_value_prefix_suffixes() {
        let secret = "limit-Secret-0123456789";
        let r = Redactor::new(vec![secret.to_string()]);
        assert_eq!(r.split_tail_len("prefix limit-Se"), 8);
        assert_eq!(r.split_tail_len("prefix LIMIT-SE"), 8);
        assert_eq!(r.split_tail_len("send limit-"), 6);
        assert_eq!(r.split_tail_len("send lim"), 3);
        assert_eq!(r.split_tail_len("ordinary words"), 0);
        assert_eq!(r.split_tail_len(secret), 0);
    }

    #[test]
    fn ordinary_values_are_shown_under_ordinary_keys_and_hidden_under_sensitive_keys() {
        let uuid = "123e4567-e89b-12d3-a456-426614174000";
        let commit = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
        let integrity = "sha512-ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef";
        let date = "2026-01-02T03:04:05.678Z";
        let order_id = "order-2026-12-29-shipping-label-7";
        let random = "Zx9Kq2Lm7Rt4Vw8Yb3Nc6Hd1Pf5Jg0";
        let ordinary = [
            ("uuid", uuid),
            ("commit", commit),
            ("integrity", integrity),
            ("created", date),
            ("order_id", order_id),
        ];
        let body = format!(
            r#"{{"uuid":"{uuid}","commit":"{commit}","integrity":"{integrity}","created":"{date}","order_id":"{order_id}","random":"{random}"}}"#
        );
        let mut known = Findings::new();
        collect_response_credentials(&body, &BTreeMap::new(), &mut known);
        for (_, value) in ordinary {
            assert!(!known.contains(value), "ordinary value was hidden");
        }
        assert!(known.contains(random), "random token not hidden: {known:?}");

        let sensitive = format!(
            r#"{{"password":"{uuid}","token":"{commit}","secret":"{integrity}","api_key":"{date}","session_id":"{order_id}"}}"#
        );
        let mut known = Findings::new();
        collect_response_credentials(&sensitive, &BTreeMap::new(), &mut known);
        let redactor = Redactor::new(known.iter().cloned());
        let redacted = redactor.redact(&sensitive);
        for secret in [uuid, commit, integrity, date, order_id] {
            assert!(!redacted.contains(secret), "sensitive field leaked");
        }
    }

    #[test]
    fn ordinary_value_shape_checks_and_letter_pair_score() {
        for ordinary in [
            "123e4567-e89b-12d3-a456-426614174000",
            "01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            "sha512-ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef",
            "2026-01-02T03:04:05.678Z",
            "order-2026-12-29-shipping-label-7",
            "customer-20260102-shipping-label-abcdef",
        ] {
            assert!(is_ordinary_value(ordinary), "{ordinary}");
            assert!(!is_high_entropy_candidate(ordinary), "{ordinary}");
        }
        let hex64 = "0123456789abcdef".repeat(4);
        let hex128 = "0123456789abcdef".repeat(8);
        for hex in [&hex64, &hex128] {
            assert!(is_ordinary_value(hex), "{hex}");
            assert!(!is_high_entropy_candidate(hex), "{hex}");
        }
        let encoded = "eyJub3RlIjoib3JkaW5hcnkgcmVzcG9uc2UgdGV4dCJ9";
        assert!(is_high_entropy_candidate(encoded), "{encoded}");
        let random = "Zx9Kq2Lm7Rt4Vw8Yb3Nc6Hd1Pf5Jg0";
        assert!(is_high_entropy_candidate(random), "{random}");
        assert!(!is_word_like_id(random), "{random}");
        let near_threshold = "M1vY66a8DtsEE7U10aBadIfO";
        assert!(!is_word_like_id(near_threshold), "{near_threshold}");
        assert!(
            is_high_entropy_candidate(near_threshold),
            "{near_threshold}"
        );
        assert!(is_word_like_id("order-2026-12-29-shipping-label-7"));
    }

    #[test]
    fn response_scanner_detects_extended_issuers_and_checksums() {
        let ids = [
            "perplexity",
            "openrouter",
            "vault",
            "pulumi",
            "slack_webhook",
            "slack_workflow_webhook",
            "discord_webhook",
        ];
        let examples: Vec<&str> = ids
            .iter()
            .map(|id| crate::redact::issuers::example_for(id).expect("table example"))
            .collect();
        let body = examples.join(" ");
        let mut known = Findings::new();
        collect_response_credentials(&body, &BTreeMap::new(), &mut known);
        for example in &examples {
            let secret = token_matches(example)
                .into_iter()
                .next()
                .expect("example token")
                .0;
            assert!(known.contains(&secret), "missing example secret");
        }
        assert!(!known.contains(examples[4]), "slack URL prefix hidden");
        assert!(
            !known.contains(examples[5]),
            "slack workflow URL prefix hidden"
        );
        assert!(!known.contains(examples[6]), "discord URL prefix hidden");

        let invalid = ["ghp_", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "000000"].concat();
        let mut known = Findings::new();
        collect_response_credentials(&invalid, &BTreeMap::new(), &mut known);
        assert!(!known.contains(&invalid), "bad checksum hidden: {known:?}");

        let valid = crate::redact::issuers::example_for("github_classic").expect("github example");
        let mut known = Findings::new();
        collect_response_credentials(valid, &BTreeMap::new(), &mut known);
        assert!(known.contains(valid), "{known:?}");
    }

    #[test]
    fn escaped_json_webhook_urls_are_scanned_and_redacted() {
        for id in ["slack_webhook", "discord_webhook"] {
            let example = crate::redact::issuers::example_for(id).expect("webhook example");
            let secret = token_matches(example)
                .into_iter()
                .next()
                .expect("webhook secret")
                .0;
            for escaped in [
                example.replace('/', r"\/"),
                example.replace('/', r"\u002f"),
                example.replace(':', "%3A").replace('/', "%2F"),
            ] {
                let body = format!(r#"{{"url":"{escaped}"}}"#);
                let mut known = Findings::new();
                collect_response_credentials(&body, &BTreeMap::new(), &mut known);
                assert!(known.contains(&secret), "escaped webhook secret missing");
                let redacted = Redactor::new(known.iter().cloned()).redact(&body);
                assert!(!redacted.contains(&secret), "escaped webhook secret leaked");
            }
        }
    }

    #[test]
    fn response_scanner_detects_high_entropy_json_values_under_any_key() {
        let opaque = "Zx9Kq2Lm7Rt4Vw8Yb3Nc6Hd1Pf5Jg0";
        let nested = "aB3dE5fG7hI9jK1lM2nO4pQ6";
        let body = format!(
            r#"{{"opaque":"{opaque}","nested":{{"inner":["{nested}"]}},"list":[{{"v":"{opaque}"}}]}}"#
        );
        let mut known = Findings::new();
        collect_response_credentials(&body, &BTreeMap::new(), &mut known);
        assert!(known.contains(opaque), "missing opaque: {known:?}");
        assert!(known.contains(nested), "missing nested: {known:?}");
        let redactor = Redactor::new(known);
        assert_eq!(redactor.redact(&format!("url?x={opaque}")), "url?x=***");
        assert_eq!(
            redactor.redact(&format!("{{\"v\":\"{nested}\"}}")),
            "{\"v\":\"***\"}"
        );
    }

    #[test]
    fn response_scanner_decodes_base64_wrapped_credentials_in_all_forms() {
        let cases = [
            (
                "sensitive json",
                [
                    "eyJ0b2tlbiI6InNlY3JldD9hPmJjP3g+In0=",
                    "eyJ0b2tlbiI6InNlY3JldD9hPmJjP3g+In0",
                    "eyJ0b2tlbiI6InNlY3JldD9hPmJjP3g-In0=",
                    "eyJ0b2tlbiI6InNlY3JldD9hPmJjP3g-In0",
                ],
                "secret?a>bc?x>",
            ),
            (
                "form pair",
                [
                    "dG9rZW49c2VjcmV0P2E/YmM/eA==",
                    "dG9rZW49c2VjcmV0P2E/YmM/eA",
                    "dG9rZW49c2VjcmV0P2E_YmM_eA==",
                    "dG9rZW49c2VjcmV0P2E_YmM_eA",
                ],
                "secret?a?bc?x",
            ),
            (
                "bearer payload",
                [
                    "QmVhcmVyIGFiY35kZWZ+Z2hpfmprbH5tbm8=",
                    "QmVhcmVyIGFiY35kZWZ+Z2hpfmprbH5tbm8",
                    "QmVhcmVyIGFiY35kZWZ-Z2hpfmprbH5tbm8=",
                    "QmVhcmVyIGFiY35kZWZ-Z2hpfmprbH5tbm8",
                ],
                "abc~def~ghi~jkl~mno",
            ),
        ];
        for (label, forms, expected) in cases {
            for form in forms {
                let body = format!(r#"{{"blob":"{form}"}}"#);
                let mut known = Findings::new();
                collect_response_credentials(&body, &BTreeMap::new(), &mut known);
                assert!(
                    known.contains(form),
                    "{label}: missing original {form}: {known:?}"
                );
                assert!(
                    known.contains(expected),
                    "{label}: missing decoded {expected} from {form}: {known:?}"
                );
            }
        }
    }

    #[test]
    fn response_scanner_decodes_low_entropy_base64_of_sensitive_json() {
        for form in [
            "eyJ0b2tlbiI6ImFhYWFhYWFhYWFhYWFhYWFhYWFhIn0=",
            "eyJ0b2tlbiI6ImFhYWFhYWFhYWFhYWFhYWFhYWFhIn0",
        ] {
            assert!(
                !is_high_entropy_candidate(form),
                "test fixture should be low entropy: {form}"
            );
            let body = format!(r#"{{"blob":"{form}"}}"#);
            let mut known = Findings::new();
            collect_response_credentials(&body, &BTreeMap::new(), &mut known);
            assert!(known.contains(form), "missing original: {known:?}");
            assert!(
                known.contains("aaaaaaaaaaaaaaaaaaaa"),
                "missing decoded value: {known:?}"
            );
        }
    }

    #[test]
    fn response_scanner_redacts_raw_percent_and_json_escaped_entropy_and_base64_forms() {
        let opaque = "Zx9Kq2Lm7Rt4Vw8Yb3Nc+6Hd1Pf5/g0";
        let json_b64 = "eyJ0b2tlbiI6InNlY3JldD9hPmJjP3g+In0=";
        let form_b64 = "dG9rZW49c2VjcmV0P2E/YmM/eA==";
        let bearer_b64 = "QmVhcmVyIGFiY35kZWZ+Z2hpfmprbH5tbm8=";
        let body =
            format!(r#"{{"a":"{opaque}","b":"{json_b64}","c":"{form_b64}","d":"{bearer_b64}"}}"#);
        let mut known = Findings::new();
        collect_response_credentials(&body, &BTreeMap::new(), &mut known);
        assert!(known.contains(opaque), "{known:?}");
        assert!(known.contains("secret?a>bc?x>"), "{known:?}");
        assert!(known.contains("secret?a?bc?x"), "{known:?}");
        assert!(known.contains("abc~def~ghi~jkl~mno"), "{known:?}");

        let redactor = Redactor::new(known);
        assert_eq!(redactor.redact(&format!("raw {opaque}")), "raw ***");
        assert_eq!(
            redactor.redact("Zx9Kq2Lm7Rt4Vw8Yb3Nc%2B6Hd1Pf5%2Fg0"),
            "***"
        );
        assert_eq!(
            redactor.redact(r#"{"a":"Zx9Kq2Lm7Rt4Vw8Yb3Nc\u002B6Hd1Pf5\/g0"}"#),
            r#"{"a":"***"}"#
        );
        assert_eq!(
            redactor.redact("b=eyJ0b2tlbiI6InNlY3JldD9hPmJjP3g%2BIn0%3D"),
            "b=***"
        );
        assert_eq!(
            redactor.redact(r#"b="eyJ0b2tlbiI6InNlY3JldD9hPmJjP3g\u002BIn0\u003d""#),
            r#"b="***""#
        );
        assert_eq!(
            redactor.redact("c=dG9rZW49c2VjcmV0P2E%2FYmM%2FeA%3D%3D"),
            "c=***"
        );
        assert_eq!(
            redactor.redact(r#"d="QmVhcmVyIGFiY35kZWZ+Z2hpfmprbH5tbm8\u003d""#),
            r#"d="***""#
        );
        assert_eq!(
            redactor.redact("decoded secret?a?bc?x and abc~def~ghi~jkl~mno"),
            "decoded *** and ***"
        );
    }

    #[test]
    fn response_scanner_skips_non_credential_values_and_bad_base64() {
        let token_hex = "deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567";
        let too_long = "Zx9Kq2Lm7Rt4Vw8Yb3Nc6Hd1Pf5Jg0".repeat(18);
        let low_entropy = "z".repeat(23) + "1";
        let non_utf8_b64 = low_entropy.clone();
        let invalid_b64 = "w".repeat(24) + "1";
        let non_sensitive_b64 = [
            "eyJub3RlIjoiYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhIn0=",
            "eyJub3RlIjoiYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhIn0",
        ];
        let body = format!(
            r#"{{
                "uuid":"123e4567-e89b-12d3-a456-426614174000",
                "hash":"{token_hex}",
                "short":"aB3dE5fG7hI9jK1lM2nO4p",
                "too_long":"{too_long}",
                "prose":"ordinary prose with spaces and digits 1234567890",
                "low":"{low_entropy}",
                "stars":"***",
                "non_utf8":"{non_utf8_b64}",
                "invalid_b64":"{invalid_b64}",
                "non_sensitive":"{}",
                "non_sensitive_unpadded":"{}"
            }}"#,
            non_sensitive_b64[0], non_sensitive_b64[1]
        );
        let mut known = Findings::new();
        collect_response_credentials(&body, &BTreeMap::new(), &mut known);
        assert!(known.is_empty(), "unexpected redactions: {known:?}");
    }

    #[test]
    fn response_scanner_non_sensitive_base64_can_still_be_added_by_entropy_rule() {
        let encoded = "eyJub3RlIjoib3JkaW5hcnkgcmVzcG9uc2UgdGV4dCJ9";
        let body = format!(r#"{{"blob":"{encoded}"}}"#);
        let mut known = Findings::new();
        collect_response_credentials(&body, &BTreeMap::new(), &mut known);
        assert!(known.contains(encoded), "{known:?}");
        assert!(!known.contains("ordinary response text"), "{known:?}");
    }

    #[test]
    fn response_scanner_only_checks_entropy_inside_valid_json_bodies() {
        let token = "Zx9Kq2Lm7Rt4Vw8Yb3Nc6Hd1Pf5Jg0";
        let mut known = Findings::new();
        collect_response_credentials(&format!("not json {token}"), &BTreeMap::new(), &mut known);
        assert!(!known.contains(token), "unexpected redactions: {known:?}");
        assert!(known.is_empty(), "unexpected redactions: {known:?}");

        let mut known = Findings::new();
        collect_response_credentials(
            "Bearer body-bearer-token-123 token=form-token-xyz",
            &BTreeMap::new(),
            &mut known,
        );
        assert!(known.contains("body-bearer-token-123"), "{known:?}");
        assert!(known.contains("form-token-xyz"), "{known:?}");
    }
}
