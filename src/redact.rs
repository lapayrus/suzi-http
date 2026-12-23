use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::LazyLock;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use regex::Regex;
use serde_json::Value;

const MAX_MATCH_LENGTHS: usize = 8;
const SPARSE_POPCOUNT: usize = 64;
const ANCHOR_MIN_RAW_LEN: usize = 64;

fn truncate_utf8(input: &str, max: usize) -> (String, bool) {
    if input.len() <= max {
        return (input.to_string(), false);
    }
    let mut end = max;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    (input[..end].to_string(), true)
}

fn truncate_owned_utf8(output: &mut String, max: usize) {
    let mut end = max;
    while end > 0 && !output.is_char_boundary(end) {
        end -= 1;
    }
    output.truncate(end);
}

/// Known-value redactor: replaces known secrets and captured values with `***`,
/// longest value first, including standard/URL-safe Base64 forms, skipping empty values.
#[derive(Debug, Clone, Default)]
pub struct Redactor {
    matchers: Vec<ValueMatcher>,
}

impl Redactor {
    pub fn new(values: impl IntoIterator<Item = String>) -> Self {
        let mut unique: BTreeSet<String> = BTreeSet::new();
        for value in values {
            if value.is_empty() {
                continue;
            }
            let bytes = value.as_bytes();
            unique.insert(STANDARD.encode(bytes));
            unique.insert(STANDARD_NO_PAD.encode(bytes));
            unique.insert(URL_SAFE.encode(bytes));
            unique.insert(URL_SAFE_NO_PAD.encode(bytes));
            unique.insert(value);
        }
        let matchers = unique
            .iter()
            .map(|value| ValueMatcher::new(value))
            .collect();
        Self { matchers }
    }

    pub fn redact(&self, input: &str) -> String {
        self.redact_impl(input, None).0
    }

    /// Redact up to `max_bytes` bytes of output, stopping once the limit is exceeded.
    pub fn redact_truncated(&self, input: &str, max_bytes: usize) -> (String, bool) {
        self.redact_impl(input, Some(max_bytes))
    }

    fn redact_impl(&self, input: &str, max_bytes: Option<usize>) -> (String, bool) {
        if input.is_empty() {
            return (String::new(), false);
        }
        if self.matchers.is_empty() {
            return match max_bytes {
                Some(max) => truncate_utf8(input, max),
                None => (input.to_string(), false),
            };
        }
        let bytes = input.as_bytes();
        // Bounded rendering stops once output exceeds the limit, so build anchors
        // up front only when the whole input will be scanned anyway. A long match
        // encountered under a cap builds them lazily so overlap extension cannot
        // degrade into repeated full scans of each interior start position.
        let mut anchors_ready = !max_bytes.is_some_and(|max| max < input.len());
        let mut anchors: Vec<Option<Anchor>> = if anchors_ready {
            self.matchers
                .iter()
                .map(|matcher| matcher.anchor_for(bytes))
                .collect()
        } else {
            vec![None; self.matchers.len()]
        };
        let capacity = max_bytes.map_or(input.len(), |max| max.min(input.len()).saturating_add(3));
        let mut out = String::with_capacity(capacity);
        let mut pos = 0;
        while pos < input.len() {
            let rest = &input[pos..];
            let ch = rest.chars().next().unwrap();
            let step = ch.len_utf8();
            let mut matched = 0;
            for (index, matcher) in self.matchers.iter().enumerate() {
                if let Some(anchor) = &anchors[index]
                    && !anchor.may_match(pos)
                {
                    continue;
                }
                matched = matched.max(matcher.match_at(rest));
            }
            if matched == 0 {
                out.push(ch);
                pos += step;
            } else {
                if let Some(max) = max_bytes
                    && out.len() + 3 > max
                {
                    out.push_str("***");
                    truncate_owned_utf8(&mut out, max);
                    return (out, true);
                }
                if !anchors_ready && matched >= ANCHOR_MIN_RAW_LEN {
                    anchors = self
                        .matchers
                        .iter()
                        .map(|matcher| matcher.anchor_for(bytes))
                        .collect();
                    anchors_ready = true;
                }
                let mut has_unanchored = anchors.iter().any(Option::is_none);
                let mut span_end = pos + matched;
                let mut ranges: Vec<(usize, usize)> = Vec::new();
                if has_unanchored && pos + step < span_end {
                    ranges.push((pos + step, span_end));
                }
                loop {
                    let mut pending_extended = false;
                    if has_unanchored {
                        while let Some((lo, hi)) = ranges.pop() {
                            let mut cursor = hi;
                            while cursor > lo {
                                let prev = input[..cursor].chars().next_back().unwrap();
                                cursor -= prev.len_utf8();
                                if cursor < lo {
                                    break;
                                }
                                let mut candidate = 0;
                                for (index, matcher) in self.matchers.iter().enumerate() {
                                    if anchors[index].is_some() {
                                        continue;
                                    }
                                    candidate = candidate.max(matcher.match_at(&input[cursor..]));
                                }
                                if candidate > 0 {
                                    if !anchors_ready && candidate >= ANCHOR_MIN_RAW_LEN {
                                        anchors = self
                                            .matchers
                                            .iter()
                                            .map(|matcher| matcher.anchor_for(bytes))
                                            .collect();
                                        anchors_ready = true;
                                        has_unanchored = anchors.iter().any(Option::is_none);
                                    }
                                    let extended = cursor + candidate;
                                    if extended > span_end {
                                        let old_end = span_end;
                                        span_end = extended;
                                        if lo < cursor {
                                            ranges.push((lo, cursor));
                                        }
                                        ranges.push((old_end, span_end));
                                        pending_extended = true;
                                        break;
                                    }
                                }
                            }
                            if pending_extended {
                                break;
                            }
                        }
                    }
                    if pending_extended {
                        continue;
                    }
                    let old_end = span_end;
                    let mut best = span_end;
                    if anchors_ready {
                        self.extend_anchored(&anchors, input, pos, span_end, &mut best);
                    }
                    if best > span_end {
                        span_end = best;
                        if has_unanchored && old_end < span_end {
                            ranges.push((old_end, span_end));
                        }
                        continue;
                    }
                    break;
                }
                out.push_str("***");
                pos = span_end;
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

    fn extend_anchored(
        &self,
        anchors: &[Option<Anchor>],
        input: &str,
        span_start: usize,
        span_end: usize,
        best: &mut usize,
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
                    .saturating_add(max_encoded_len(anchor_char))
            });
            if candidate_start >= upper {
                continue;
            }
            for &anchor_end in anchor.ends[candidate_start..upper].iter().rev() {
                if anchor_end.saturating_add(anchor.suffix_max_after) <= *best {
                    break;
                }
                let ending_lengths = matching_lengths_ending(bytes, anchor_end, anchor_char);
                for &anchor_len in ending_lengths.iter() {
                    if anchor_len == 0 {
                        continue;
                    }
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
                        anchor.char_index,
                        anchor_start,
                        span_start,
                        span_end,
                    );
                    for start in starts {
                        let matched = matcher.match_at(&input[start..]);
                        if matched > 0 {
                            *best = (*best).max(start + matched);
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

#[derive(Debug, Clone)]
struct ValueMatcher {
    chars: Vec<char>,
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
        let mut raw_buf = [0u8; 4];
        let raw = anchor_char.encode_utf8(&mut raw_buf).as_bytes();
        let raw_first = raw[0];
        let mut ends = Vec::new();
        for start in 0..bytes.len() {
            let byte = bytes[start];
            if byte == raw_first && bytes.get(start..start + raw.len()) == Some(raw) {
                ends.push(start + raw.len());
            }
            if byte == b'%'
                || byte == b'\\'
                || (anchor_char == ' ' && byte == b'+')
                || (anchor_char == '\\' && byte == b'/')
            {
                for len in matching_lengths(bytes, start, anchor_char) {
                    if len > 0 && start + len <= bytes.len() {
                        ends.push(start + len);
                    }
                }
            }
        }
        ends.sort_unstable();
        ends.dedup();
        let prefix_before_min = self.suffix_min[0] - self.suffix_min[index];
        let prefix_before_max = self.suffix_max[0] - self.suffix_max[index];
        Some(Anchor {
            char_index: index,
            end_min_offset: prefix_before_min + anchor_char.len_utf8(),
            end_max_offset: prefix_before_max + max_encoded_len(anchor_char),
            prefix_before_min,
            prefix_before_max,
            suffix_max_after: self.suffix_max[index + 1],
            ends,
        })
    }

    fn new(value: &str) -> Self {
        let chars: Vec<char> = value.chars().collect();
        let mut suffix_min = vec![0usize; chars.len() + 1];
        let mut suffix_max = vec![0usize; chars.len() + 1];
        for index in (0..chars.len()).rev() {
            let ch = chars[index];
            suffix_min[index] = suffix_min[index + 1] + ch.len_utf8();
            suffix_max[index] = suffix_max[index + 1] + max_encoded_len(ch);
        }
        Self {
            chars,
            suffix_min,
            suffix_max,
        }
    }

    /// Longest byte length of an encoded form of the known value matching at the
    /// start of `input`; 0 when none matches.
    fn match_at(&self, input: &str) -> usize {
        let bytes = input.as_bytes();
        let Some(&first) = self.chars.first() else {
            return 0;
        };
        if bytes.len() < self.suffix_min[0] {
            return 0;
        }
        if !matching_lengths(bytes, 0, first)
            .iter()
            .any(|&len| len > 0 && len + self.suffix_min[1] <= bytes.len())
        {
            return 0;
        }
        let max_len = self.suffix_max[0].min(bytes.len());
        let words = max_len / 64 + 1;
        let mut cur = vec![0u64; words];
        let mut next = vec![0u64; words];
        cur[0] = 1;
        let mut cur_start = 0usize;
        let mut cur_end = 0usize;
        let mut masks: HashMap<char, Vec<(usize, Vec<u64>)>> = HashMap::new();

        for (index, &ch) in self.chars.iter().enumerate() {
            let popcount: usize = cur[cur_start..=cur_end]
                .iter()
                .map(|word| word.count_ones() as usize)
                .sum();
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
                        for len in matching_lengths(bytes, pos, ch) {
                            if len == 0 {
                                continue;
                            }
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
                let char_masks = masks
                    .entry(ch)
                    .or_insert_with(|| build_masks(bytes, ch, max_len, words));
                for (len, mask) in char_masks.iter() {
                    let shift = *len;
                    let word_shift = shift / 64;
                    let bit_shift = shift % 64;
                    for word_index in cur_start..=cur_end {
                        let value = cur[word_index] & mask[word_index];
                        if value == 0 {
                            continue;
                        }
                        let target = word_index + word_shift;
                        if target >= words {
                            continue;
                        }
                        next[target] |= value << bit_shift;
                        let mut high = target;
                        if bit_shift != 0 && target + 1 < words {
                            let carried = value >> (64 - bit_shift);
                            next[target + 1] |= carried;
                            if carried != 0 {
                                high = target + 1;
                            }
                        }
                        if !any_next {
                            any_next = true;
                            next_start = target;
                            next_end = high;
                        } else {
                            next_start = next_start.min(target);
                            next_end = next_end.max(high);
                        }
                    }
                }
                if any_next {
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

    fn backward_prefix_starts(
        &self,
        bytes: &[u8],
        anchor_index: usize,
        anchor_start: usize,
        span_start: usize,
        span_end: usize,
    ) -> Vec<usize> {
        let mut positions = vec![anchor_start];
        let mut next = Vec::new();
        for index in (0..anchor_index).rev() {
            let ch = self.chars[index];
            let remaining_min = self.suffix_min[0] - self.suffix_min[index];
            let remaining_max = self.suffix_max[0] - self.suffix_max[index];
            next.clear();
            for &end in &positions {
                let lengths = matching_lengths_ending(bytes, end, ch);
                for &len in lengths.iter() {
                    if len == 0 {
                        continue;
                    }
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
}

fn max_encoded_len(ch: char) -> usize {
    let mut buf = [0u16; 2];
    let units = ch.encode_utf16(&mut buf).len();
    (3 * ch.len_utf8()).max(6 * units)
}

fn tail_mask(limit: usize) -> u64 {
    let bits = limit % 64 + 1;
    if bits == 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

fn build_masks(bytes: &[u8], ch: char, max_len: usize, words: usize) -> Vec<(usize, Vec<u64>)> {
    let mut by_len: Vec<(usize, Vec<u64>)> = Vec::new();
    for pos in 0..=max_len {
        for len in matching_lengths(bytes, pos, ch) {
            if len == 0 || pos + len > max_len {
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
    by_len.retain(|(_, mask)| mask.iter().any(|&word| word != 0));
    by_len
}

fn hex_matches(actual: u8, nibble: u8) -> bool {
    let lower = if nibble < 10 {
        b'0' + nibble
    } else {
        b'a' + nibble - 10
    };
    actual.to_ascii_lowercase() == lower
}

fn matches_percent(bytes: &[u8], pos: usize, raw: &[u8]) -> bool {
    let Some(slice) = bytes.get(pos..pos.saturating_add(3 * raw.len())) else {
        return false;
    };
    for (index, &byte) in raw.iter().enumerate() {
        let offset = index * 3;
        if slice[offset] != b'%'
            || !hex_matches(slice[offset + 1], byte >> 4)
            || !hex_matches(slice[offset + 2], byte & 0x0f)
        {
            return false;
        }
    }
    true
}

fn matches_unicode_escape(bytes: &[u8], pos: usize, units: &[u16]) -> bool {
    let Some(slice) = bytes.get(pos..pos.saturating_add(6 * units.len())) else {
        return false;
    };
    let mut offset = 0;
    for &unit in units {
        if slice[offset] != b'\\' || slice[offset + 1] != b'u' {
            return false;
        }
        for (digit, shift) in [12, 8, 4, 0].iter().enumerate() {
            if !hex_matches(slice[offset + 2 + digit], ((unit >> shift) & 0x0f) as u8) {
                return false;
            }
        }
        offset += 6;
    }
    true
}

fn short_escape_byte(ch: char) -> Option<u8> {
    match ch {
        '"' => Some(b'"'),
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

fn add_encodings(
    lengths: &mut [usize; MAX_MATCH_LENGTHS],
    count: &mut usize,
    bytes: &[u8],
    pos: usize,
    ch: char,
) {
    let mut raw_buf = [0u8; 4];
    let raw = ch.encode_utf8(&mut raw_buf).as_bytes();
    if bytes.get(pos..pos.saturating_add(raw.len())) == Some(raw) {
        lengths[*count] = raw.len();
        *count += 1;
    }
    if matches_percent(bytes, pos, raw) {
        lengths[*count] = 3 * raw.len();
        *count += 1;
    }
    if let Some(code) = short_escape_byte(ch)
        && bytes.get(pos) == Some(&b'\\')
        && bytes.get(pos + 1) == Some(&code)
    {
        lengths[*count] = 2;
        *count += 1;
    }
    let mut unit_buf = [0u16; 2];
    let units = ch.encode_utf16(&mut unit_buf);
    if matches_unicode_escape(bytes, pos, units) {
        lengths[*count] = 6 * units.len();
        *count += 1;
    }
}

fn push_ending_length(lengths: &mut [usize; MAX_MATCH_LENGTHS], count: &mut usize, len: usize) {
    if *count < MAX_MATCH_LENGTHS {
        lengths[*count] = len;
        *count += 1;
    }
}

fn add_encoding_ends(
    lengths: &mut [usize; MAX_MATCH_LENGTHS],
    count: &mut usize,
    bytes: &[u8],
    end: usize,
    ch: char,
) {
    let mut raw_buf = [0u8; 4];
    let raw = ch.encode_utf8(&mut raw_buf).as_bytes();
    if end >= raw.len() && &bytes[end - raw.len()..end] == raw {
        push_ending_length(lengths, count, raw.len());
    }
    let percent_len = 3 * raw.len();
    if let Some(start) = end.checked_sub(percent_len)
        && matches_percent(bytes, start, raw)
    {
        push_ending_length(lengths, count, percent_len);
    }
    if let Some(code) = short_escape_byte(ch)
        && end >= 2
        && bytes[end - 2] == b'\\'
        && bytes[end - 1] == code
    {
        push_ending_length(lengths, count, 2);
    }
    let mut unit_buf = [0u16; 2];
    let units = ch.encode_utf16(&mut unit_buf);
    let unicode_len = 6 * units.len();
    if let Some(start) = end.checked_sub(unicode_len)
        && matches_unicode_escape(bytes, start, units)
    {
        push_ending_length(lengths, count, unicode_len);
    }
}

fn matching_lengths_ending(bytes: &[u8], end: usize, ch: char) -> [usize; MAX_MATCH_LENGTHS] {
    let mut lengths = [0usize; MAX_MATCH_LENGTHS];
    let mut count = 0;
    add_encoding_ends(&mut lengths, &mut count, bytes, end, ch);
    if ch == '\\' {
        add_encoding_ends(&mut lengths, &mut count, bytes, end, '/');
    }
    if ch == ' ' && end >= 1 && bytes[end - 1] == b'+' {
        push_ending_length(&mut lengths, &mut count, 1);
    }
    lengths
}

fn matching_lengths(bytes: &[u8], pos: usize, ch: char) -> [usize; MAX_MATCH_LENGTHS] {
    let mut lengths = [0usize; MAX_MATCH_LENGTHS];
    let mut count = 0;
    add_encodings(&mut lengths, &mut count, bytes, pos, ch);
    if ch == '\\' {
        add_encodings(&mut lengths, &mut count, bytes, pos, '/');
    }
    if ch == ' ' && bytes.get(pos) == Some(&b'+') && count < MAX_MATCH_LENGTHS {
        lengths[count] = 1;
    }
    lengths
}

const MIN_GENERIC_SECRET_LEN: usize = 6;

const SENSITIVE_KEYS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "client_secret",
    "access_token",
    "refresh_token",
    "id_token",
    "api_key",
    "apikey",
    "authorization",
    "private_key",
    "token",
];

static BEARER_TOKEN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bBearer\s+([A-Za-z0-9._~+/=-]{8,})").unwrap());
static GITHUB_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:gh[pousr]_[A-Za-z0-9]{8,}|github_pat_[A-Za-z0-9_]{8,})\b").unwrap()
});
static AWS_ACCESS_KEY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b").unwrap());
static SLACK_TOKEN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bxox[baprs]-[A-Za-z0-9-]{8,}\b").unwrap());
static JWT_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}=*").unwrap()
});
static SENSITIVE_FORM_PAIR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(?:^|[?&;\s"'])(?:password|passwd|secret|client_secret|access_token|refresh_token|id_token|api_key|apikey|authorization|private_key|token)=([^&\s;"'<>]+)"#,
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
    known: &mut BTreeSet<String>,
) {
    scan_body_credentials(body, known);
    for (name, value) in headers {
        match name.to_ascii_lowercase().as_str() {
            "authorization" | "proxy-authorization" => {
                let trimmed = value.trim();
                let credential = trimmed
                    .split_once(char::is_whitespace)
                    .map(|(_, rest)| rest.trim())
                    .unwrap_or(trimmed);
                insert_generic_secret(credential, known);
            }
            "x-api-key" | "x-auth-token" => {
                insert_generic_secret(value, known);
            }
            "set-cookie" => {
                for captures in SET_COOKIE_VALUE.captures_iter(value) {
                    if let Some(captured) = captures.get(1) {
                        insert_generic_secret(captured.as_str(), known);
                    }
                }
            }
            _ => {}
        }
    }
}

const MIN_ENTROPY_TOKEN_LEN: usize = 24;
const MAX_ENTROPY_TOKEN_LEN: usize = 512;
const MIN_ENTROPY_BITS_PER_CHAR: f64 = 4.0;

fn scan_body_credentials(body: &str, known: &mut BTreeSet<String>) {
    if body.is_empty() {
        return;
    }
    scan_existing_body_patterns(body, known);
    let trimmed = body.trim_start();
    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && let Ok(value) = serde_json::from_str::<Value>(body)
    {
        scan_json_value(&value, known);
    }
}

fn scan_existing_body_patterns(text: &str, known: &mut BTreeSet<String>) -> bool {
    let mut matched = false;
    for captures in BEARER_TOKEN.captures_iter(text) {
        if let Some(captured) = captures.get(1) {
            let token = captured.as_str();
            if token.chars().any(|ch| ch.is_ascii_alphanumeric()) {
                known.insert(token.to_string());
                matched = true;
            }
        }
    }
    for regex in [&*GITHUB_TOKEN, &*AWS_ACCESS_KEY, &*SLACK_TOKEN, &*JWT_TOKEN] {
        for found in regex.find_iter(text) {
            known.insert(found.as_str().to_string());
            matched = true;
        }
    }
    for captures in SENSITIVE_FORM_PAIR.captures_iter(text) {
        if let Some(captured) = captures.get(1) {
            let raw = captured.as_str();
            if insert_generic_secret(raw, known) {
                matched = true;
            }
            if let Some(decoded) = percent_decode(raw)
                && decoded != raw
                && insert_generic_secret(&decoded, known)
            {
                matched = true;
            }
        }
    }
    matched
}

fn scan_json_value(value: &Value, known: &mut BTreeSet<String>) {
    match value {
        Value::Object(map) => {
            for (key, nested) in map {
                if is_sensitive_key(key)
                    && let Value::String(text) = nested
                {
                    insert_generic_secret(text, known);
                }
                scan_json_value(nested, known);
            }
        }
        Value::Array(items) => {
            for item in items {
                scan_json_value(item, known);
            }
        }
        Value::String(text) => scan_json_string_candidate(text, known),
        _ => {}
    }
}

fn scan_json_sensitive(value: &Value, known: &mut BTreeSet<String>) -> bool {
    match value {
        Value::Object(map) => {
            let mut matched = false;
            for (key, nested) in map {
                if is_sensitive_key(key)
                    && let Value::String(text) = nested
                {
                    matched |= insert_generic_secret(text, known);
                }
                matched |= scan_json_sensitive(nested, known);
            }
            matched
        }
        Value::Array(items) => {
            let mut matched = false;
            for item in items {
                matched |= scan_json_sensitive(item, known);
            }
            matched
        }
        _ => false,
    }
}

fn scan_json_string_candidate(text: &str, known: &mut BTreeSet<String>) {
    if !is_token_candidate(text) {
        return;
    }
    if is_high_entropy_candidate(text) {
        known.insert(text.to_string());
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
        && !text.bytes().all(|byte| byte.is_ascii_hexdigit())
        && !is_canonical_uuid(text)
        && shannon_entropy(text) >= MIN_ENTROPY_BITS_PER_CHAR
}

fn is_canonical_uuid(text: &str) -> bool {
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

fn scan_base64_candidate(candidate: &str, known: &mut BTreeSet<String>) {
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
        known.insert(candidate.to_string());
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

fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SENSITIVE_KEYS.contains(&lower.as_str())
}

fn insert_generic_secret(value: &str, known: &mut BTreeSet<String>) -> bool {
    let trimmed = value.trim();
    if trimmed.len() >= MIN_GENERIC_SECRET_LEN
        && trimmed != "***"
        && trimmed.chars().any(|ch| ch.is_ascii_alphanumeric())
    {
        known.insert(trimmed.to_string());
        true
    } else {
        false
    }
}

fn percent_decode(input: &str) -> Option<String> {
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
    use super::*;

    #[test]
    fn response_scanner_detects_body_patterns() {
        let body = "\
ghp_abcdefgh12345678 \
github_pat_abcdefgh_12345678 \
AKIAABCDEFGHIJKLMNOP \
ASIAABCDEFGHIJKLMNOP \
xoxb-1234567890-abcdef \
Bearer body-bearer-token-123 \
eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signature12345";
        let mut known = BTreeSet::new();
        collect_response_credentials(body, &BTreeMap::new(), &mut known);
        for expected in [
            "ghp_abcdefgh12345678",
            "github_pat_abcdefgh_12345678",
            "AKIAABCDEFGHIJKLMNOP",
            "ASIAABCDEFGHIJKLMNOP",
            "xoxb-1234567890-abcdef",
            "body-bearer-token-123",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signature12345",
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
        let mut known = BTreeSet::new();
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
        let mut known = BTreeSet::new();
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
        let mut known = BTreeSet::new();
        collect_response_credentials(body, &headers, &mut known);
        assert!(known.is_empty(), "unexpected redactions: {known:?}");

        let mut known = BTreeSet::new();
        collect_response_credentials("plain text normal words", &BTreeMap::new(), &mut known);
        assert!(known.is_empty(), "unexpected redactions: {known:?}");
    }

    #[test]
    fn response_scanner_redacts_encoded_forms_via_redactor() {
        let token = "tok \"with\" spaces";
        let json_body = format!("{{\"access_token\":{:?}}}", token);
        let mut known = BTreeSet::new();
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
        use std::time::{Duration, Instant};

        let big = "a\"b\\".repeat(10_000);
        let r = Redactor::new(vec![big.clone()]);
        let input = format!("x{big}{big}y\\");
        let started = Instant::now();
        let output = r.redact(&input);
        let elapsed = started.elapsed();
        assert_eq!(output, "x***y\\");
        assert!(
            elapsed < Duration::from_secs(5),
            "redaction took {elapsed:?}"
        );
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
        use std::time::{Duration, Instant};

        let r = Redactor::new(vec!["secret".to_string()]);
        let body = "x".repeat(4 * 1024 * 1024);
        let started = Instant::now();
        let (output, truncated) = r.redact_truncated(&body, 64);
        let elapsed = started.elapsed();
        assert_eq!(output.len(), 64);
        assert!(output.bytes().all(|byte| byte == b'x'));
        assert!(truncated);
        assert!(
            elapsed < Duration::from_secs(1),
            "truncated redaction took {elapsed:?}"
        );
    }

    #[test]
    fn redact_truncated_handles_long_periodic_overlap_quickly() {
        use std::time::{Duration, Instant};

        let value = "a".repeat(256 * 1024);
        let r = Redactor::new(vec![value]);
        let body = "a".repeat(2 * 256 * 1024);
        let started = Instant::now();
        let (output, truncated) = r.redact_truncated(&body, 4096);
        let elapsed = started.elapsed();
        assert_eq!(output, "***");
        assert!(!truncated);
        assert!(
            elapsed < Duration::from_secs(5),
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
        use std::time::{Duration, Instant};

        let value = format!("{}b", "a".repeat(63));
        let input = value.repeat(32_768);
        let r = Redactor::new(vec![value]);
        let started = Instant::now();
        let output = r.redact(&input);
        let elapsed = started.elapsed();
        assert_eq!(output.len(), 3 * 32_768);
        assert!(output.bytes().all(|byte| byte == b'*'));
        // Debug builds on slower CI runners need headroom; quadratic behavior still far exceeds this.
        assert!(
            elapsed < Duration::from_secs(20),
            "redaction took {elapsed:?}"
        );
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
        use std::time::{Duration, Instant};

        let value = "\\".repeat(20_000);
        let escaped = value.replace('\\', "\\\\");
        let input = format!("{{\"v\":\"{escaped}\"}}");
        let r = Redactor::new(vec![value]);
        let started = Instant::now();
        let output = r.redact(&input);
        let elapsed = started.elapsed();
        assert_eq!(output, "{\"v\":\"***\"}");
        assert!(
            elapsed < Duration::from_secs(5),
            "redaction took {elapsed:?}"
        );
    }

    #[test]
    fn prefilter_rejects_long_late_mismatch_quickly() {
        use std::time::{Duration, Instant};

        let value = format!("{}x", "\\".repeat(2_000));
        let body = "\\".repeat(40_001);
        let r = Redactor::new(vec![value]);
        let started = Instant::now();
        let output = r.redact(&body);
        let elapsed = started.elapsed();
        assert_eq!(output, body);
        assert!(
            elapsed < Duration::from_secs(5),
            "redaction took {elapsed:?}"
        );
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

        let empty = Redactor::new(vec![String::new()]);
        assert_eq!(empty.redact("YQ== c2VjcmV0"), "YQ== c2VjcmV0");

        let mixed = Redactor::new(vec![String::new(), "secret".to_string()]);
        assert_eq!(mixed.redact("c2VjcmV0"), "***");
        assert_eq!(mixed.redact(""), "");
    }

    #[test]
    fn redacts_overlapping_known_values_and_base64_forms() {
        let r = Redactor::new(vec!["tok".to_string(), "tok123".to_string()]);
        assert_eq!(r.redact("tok123 and tok"), "*** and ***");
        assert_eq!(r.redact("dG9rMTIz and dG9r"), "*** and ***");
    }

    #[test]
    fn base64_expansion_is_not_recursive() {
        let r = Redactor::new(vec!["secret".to_string()]);
        assert_eq!(r.redact("c2VjcmV0"), "***");
        assert_eq!(r.redact("YzJWamNtVjA="), "YzJWamNtVjA=");
        let explicit = Redactor::new(vec!["secret".to_string(), "YzJWamNtVjA=".to_string()]);
        assert_eq!(explicit.redact("YzJWamNtVjA="), "***");

        let known_base64 = Redactor::new(vec!["c2VjcmV0".to_string()]);
        assert_eq!(known_base64.redact("c2VjcmV0"), "***");
        assert_eq!(known_base64.redact("YzJWamNtVjA="), "***");
        assert_eq!(known_base64.redact("WXpKV2FtTnRWakE9"), "WXpKV2FtTnRWakE9");
    }

    #[test]
    fn response_scanner_detects_high_entropy_json_values_under_any_key() {
        let opaque = "Zx9Kq2Lm7Rt4Vw8Yb3Nc6Hd1Pf5Jg0";
        let nested = "aB3dE5fG7hI9jK1lM2nO4pQ6";
        let body = format!(
            r#"{{"opaque":"{opaque}","nested":{{"inner":["{nested}"]}},"list":[{{"v":"{opaque}"}}]}}"#
        );
        let mut known = BTreeSet::new();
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
                let mut known = BTreeSet::new();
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
            let mut known = BTreeSet::new();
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
        let mut known = BTreeSet::new();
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
        let mut known = BTreeSet::new();
        collect_response_credentials(&body, &BTreeMap::new(), &mut known);
        assert!(known.is_empty(), "unexpected redactions: {known:?}");
    }

    #[test]
    fn response_scanner_non_sensitive_base64_can_still_be_added_by_entropy_rule() {
        let encoded = "eyJub3RlIjoib3JkaW5hcnkgcmVzcG9uc2UgdGV4dCJ9";
        let body = format!(r#"{{"blob":"{encoded}"}}"#);
        let mut known = BTreeSet::new();
        collect_response_credentials(&body, &BTreeMap::new(), &mut known);
        assert!(known.contains(encoded), "{known:?}");
        assert!(!known.contains("ordinary response text"), "{known:?}");
    }

    #[test]
    fn response_scanner_only_checks_entropy_inside_valid_json_bodies() {
        let token = "Zx9Kq2Lm7Rt4Vw8Yb3Nc6Hd1Pf5Jg0";
        let mut known = BTreeSet::new();
        collect_response_credentials(&format!("not json {token}"), &BTreeMap::new(), &mut known);
        assert!(!known.contains(token), "unexpected redactions: {known:?}");
        assert!(known.is_empty(), "unexpected redactions: {known:?}");

        let mut known = BTreeSet::new();
        collect_response_credentials(
            "Bearer body-bearer-token-123 token=form-token-xyz",
            &BTreeMap::new(),
            &mut known,
        );
        assert!(known.contains("body-bearer-token-123"), "{known:?}");
        assert!(known.contains("form-token-xyz"), "{known:?}");
    }
}
