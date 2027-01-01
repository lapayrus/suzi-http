//! Findings from response scanning: what was found, by which rule, and how far to hide it.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::ops::Deref;
use std::sync::Arc;

use super::rules::RedactionRules;

/// Nesting limit for recursive JSON scanners, matching serde_json's recursion limit.
const MAX_SCAN_DEPTH: usize = 128;

/// How far a finding is hidden.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Strength {
    /// Resolved secret, capture, cookie, issuer token, or user rule: everywhere, in every spelling.
    Certain,
    /// A long random value or a long value under a sensitive name: everywhere, in every spelling.
    Likely,
    /// A short, common, or numeric value under a sensitive name: only in that field.
    Contextual,
}

impl Strength {
    fn rank(self) -> u8 {
        match self {
            Self::Certain => 2,
            Self::Likely => 1,
            Self::Contextual => 0,
        }
    }
}

/// One value hidden everywhere with its rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub value: String,
    pub rule: String,
    pub strength: Strength,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PathStep {
    Key(String),
    Index(usize),
}

/// Where a contextual finding lives.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Location {
    Json(Vec<PathStep>),
    Header(String),
}

impl fmt::Display for Location {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(path) => {
                f.write_str("$")?;
                for step in path {
                    match step {
                        PathStep::Key(key)
                            if !key.is_empty()
                                && !key.as_bytes()[0].is_ascii_digit()
                                && key
                                    .bytes()
                                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_') =>
                        {
                            write!(f, ".{key}")?;
                        }
                        PathStep::Key(key) => {
                            let mut escaped = String::new();
                            for ch in key.chars() {
                                match ch {
                                    '\\' => escaped.push_str("\\\\"),
                                    '\'' => escaped.push_str("\\'"),
                                    '\n' => escaped.push_str("\\n"),
                                    '\r' => escaped.push_str("\\r"),
                                    '\t' => escaped.push_str("\\t"),
                                    ch if ch.is_control() => {
                                        escaped.push_str(&format!("\\u{{{:x}}}", ch as u32));
                                    }
                                    ch => escaped.push(ch),
                                }
                            }
                            write!(f, "['{escaped}']")?;
                        }
                        PathStep::Index(index) => write!(f, "[{index}]")?,
                    }
                }
                Ok(())
            }
            Self::Header(name) => write!(f, "header:{name}"),
        }
    }
}

/// One value hidden only at `location`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ContextualFinding {
    pub value: String,
    pub rule: String,
    pub location: Location,
    pub is_string: bool,
}

/// Response findings collected during a run.
#[derive(Debug, Clone, Default)]
pub struct Findings {
    /// Global values hidden everywhere.
    values: BTreeSet<String>,
    /// Rule and strength for global values.
    global: BTreeMap<String, Finding>,
    contextual: Vec<ContextualFinding>,
    contextual_set: BTreeSet<ContextualFinding>,
    contextual_values: BTreeSet<String>,
    /// Rule matches recorded while redacting output that no longer contains the raw value
    /// (stream events are redacted before they are stored).
    recorded_redactions: BTreeMap<(String, String), usize>,
    /// Literal fragments used only to redact rendered URLs with bounded matching.
    url_literals: BTreeSet<String>,
    /// Redaction rules active for the current request.
    rules: Arc<RedactionRules>,
}

impl PartialEq for Findings {
    fn eq(&self, other: &Self) -> bool {
        self.values == other.values
            && self.global == other.global
            && self.contextual == other.contextual
            && self.contextual_set == other.contextual_set
            && self.contextual_values == other.contextual_values
            && self.recorded_redactions == other.recorded_redactions
            && self.url_literals == other.url_literals
    }
}

impl Eq for Findings {}

impl Findings {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_rules(rules: Arc<RedactionRules>) -> Self {
        Self {
            rules,
            ..Self::default()
        }
    }

    /// An empty findings set sharing this set's rules, for a nested scan.
    pub fn same_rules(&self) -> Self {
        Self::with_rules(Arc::clone(&self.rules))
    }

    pub fn rules(&self) -> &Arc<RedactionRules> {
        &self.rules
    }

    pub fn set_rules(&mut self, rules: Arc<RedactionRules>) {
        self.rules = rules;
    }

    pub fn from_values(values: impl IntoIterator<Item = impl Into<String>>) -> Self {
        let mut findings = Self::new();
        for value in values {
            findings.insert(value.into());
        }
        findings
    }

    pub fn add_certain(&mut self, value: impl Into<String>, rule: impl Into<String>) -> bool {
        self.add_global(value.into(), Strength::Certain, rule.into())
    }

    pub fn add_likely(&mut self, value: impl Into<String>, rule: impl Into<String>) -> bool {
        self.add_global(value.into(), Strength::Likely, rule.into())
    }

    /// Add a hidden global value. `Strength::Contextual` needs a location; use `add_contextual`.
    pub fn add_global(&mut self, value: String, strength: Strength, rule: String) -> bool {
        if value.trim().is_empty() {
            return false;
        }
        debug_assert_ne!(strength, Strength::Contextual);
        let added = self.values.insert(value.clone());
        if self.contextual_values.remove(&value) {
            self.contextual.retain(|finding| finding.value != value);
            self.contextual_set = self.contextual.iter().cloned().collect();
            self.contextual_values = self
                .contextual
                .iter()
                .map(|finding| finding.value.clone())
                .collect();
        }
        match self.global.get_mut(&value) {
            Some(existing) if existing.strength.rank() < strength.rank() => {
                existing.strength = strength;
                existing.rule = rule;
            }
            Some(_) => {}
            None => {
                self.global.insert(
                    value.clone(),
                    Finding {
                        value,
                        rule,
                        strength,
                    },
                );
            }
        }
        added
    }

    pub fn add_contextual(
        &mut self,
        value: impl Into<String>,
        rule: impl Into<String>,
        location: Location,
    ) {
        self.add_contextual_typed(value, rule, location, true);
    }

    pub(crate) fn add_contextual_typed(
        &mut self,
        value: impl Into<String>,
        rule: impl Into<String>,
        location: Location,
        is_string: bool,
    ) {
        let value = value.into();
        if value.trim().is_empty() || self.values.contains(&value) {
            return;
        }
        let finding = ContextualFinding {
            value,
            rule: rule.into(),
            location,
            is_string,
        };
        if self.contextual_set.insert(finding.clone()) {
            self.contextual_values.insert(finding.value.clone());
            self.contextual.push(finding);
        }
    }

    /// Compatibility insert: a value known as a secret or capture.
    pub fn insert(&mut self, value: String) -> bool {
        self.add_certain(value, "known")
    }

    /// Merge another set of findings into this one.
    pub fn merge(&mut self, other: &Findings) {
        self.url_literals.extend(other.url_literals.iter().cloned());
        for (value, finding) in &other.global {
            self.add_global(value.clone(), finding.strength, finding.rule.clone());
        }
        for finding in &other.contextual {
            if self.contextual_set.insert(finding.clone()) {
                self.contextual_values.insert(finding.value.clone());
                self.contextual.push(finding.clone());
            }
        }
        for ((location, rule), count) in &other.recorded_redactions {
            self.add_redaction_record(location.clone(), rule.clone(), *count);
        }
    }

    pub(crate) fn add_redaction_record(&mut self, location: String, rule: String, count: usize) {
        if count > 0 {
            *self
                .recorded_redactions
                .entry((location, rule))
                .or_default() += count;
        }
    }

    pub(crate) fn recorded_redactions(&self) -> &BTreeMap<(String, String), usize> {
        &self.recorded_redactions
    }

    /// Merge only the global values (used for request-side scanning, which has no response fields).
    pub fn merge_global(&mut self, other: &Findings) {
        for (value, finding) in &other.global {
            self.add_global(value.clone(), finding.strength, finding.rule.clone());
        }
    }

    pub fn contextual(&self) -> &[ContextualFinding] {
        &self.contextual
    }

    pub(crate) fn add_url_literal(&mut self, value: String) {
        self.url_literals.insert(value);
    }

    pub(crate) fn url_literals(&self) -> &BTreeSet<String> {
        &self.url_literals
    }

    /// Every global finding, with a generic rule for values inserted as a plain set.
    pub fn findings(&self) -> impl Iterator<Item = Finding> + '_ {
        self.values.iter().map(|value| {
            self.global.get(value).cloned().unwrap_or_else(|| Finding {
                value: value.clone(),
                rule: "known".to_string(),
                strength: Strength::Certain,
            })
        })
    }

    /// Keep only global values for which `keep` is true.
    pub fn retain(&mut self, keep: impl Fn(&String) -> bool) {
        self.values.retain(|value| keep(value));
        self.global.retain(|value, _| self.values.contains(value));
        self.contextual
            .retain(|finding| !self.values.contains(&finding.value));
        self.contextual_set = self.contextual.iter().cloned().collect();
        self.contextual_values = self
            .contextual
            .iter()
            .map(|finding| finding.value.clone())
            .collect();
    }
}

impl Deref for Findings {
    type Target = BTreeSet<String>;

    fn deref(&self) -> &Self::Target {
        &self.values
    }
}

impl IntoIterator for Findings {
    type Item = String;
    type IntoIter = std::collections::btree_set::IntoIter<String>;

    fn into_iter(self) -> Self::IntoIter {
        self.values.into_iter()
    }
}

impl<'a> IntoIterator for &'a Findings {
    type Item = &'a String;
    type IntoIter = std::collections::btree_set::Iter<'a, String>;

    fn into_iter(self) -> Self::IntoIter {
        self.values.iter()
    }
}

pub(crate) fn is_json_number_token(value: &str) -> bool {
    let bytes = value.as_bytes();
    let mut index = 0;
    if bytes.first() == Some(&b'-') {
        index += 1;
    }
    let int_start = index;
    while index < bytes.len() && bytes[index].is_ascii_digit() {
        index += 1;
    }
    if int_start == index {
        return false;
    }
    if index < bytes.len() && bytes[index] == b'.' {
        index += 1;
        let frac_start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if frac_start == index {
            return false;
        }
    }
    if index < bytes.len() && matches!(bytes[index], b'e' | b'E') {
        index += 1;
        if index < bytes.len() && matches!(bytes[index], b'+' | b'-') {
            index += 1;
        }
        let exp_start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if exp_start == index {
            return false;
        }
    }
    index == bytes.len()
}

/// A short/common or numeric field value is hidden only in its field; a long one everywhere.
pub fn field_strength(value: &str) -> Strength {
    const LIKELY_MIN_CHARS: usize = 12;
    let trimmed = value.trim();
    if is_json_number_token(trimmed) || trimmed.chars().count() < LIKELY_MIN_CHARS {
        Strength::Contextual
    } else {
        Strength::Likely
    }
}

pub fn redact_contextual_text(text: &str, findings: &[ContextualFinding]) -> String {
    replace_contextual_json_with(text, findings, |_, is_string| {
        if is_string {
            "***".to_string()
        } else {
            "\"***\"".to_string()
        }
    })
    .unwrap_or_else(|| text.to_string())
}

/// Replace matching JSON values with `replacement(finding, is_string)`. For a string value the
/// replacement is the string content without quotes; for other values it is the raw JSON token.
pub(crate) fn replace_contextual_json_with(
    text: &str,
    findings: &[ContextualFinding],
    replacement: impl FnMut(&ContextualFinding, bool) -> String,
) -> Option<String> {
    replace_contextual_json_with_impl(text, findings, replacement, false)
}

pub(crate) fn replace_contextual_json_with_preserving_lines(
    text: &str,
    findings: &[ContextualFinding],
    replacement: impl FnMut(&ContextualFinding, bool) -> String,
) -> Option<String> {
    replace_contextual_json_with_impl(text, findings, replacement, true)
}

fn replace_contextual_json_with_impl(
    text: &str,
    findings: &[ContextualFinding],
    mut replacement: impl FnMut(&ContextualFinding, bool) -> String,
    preserve_lines: bool,
) -> Option<String> {
    let mut targets: BTreeMap<Vec<PathStep>, Vec<usize>> = BTreeMap::new();
    for (index, finding) in findings.iter().enumerate() {
        if let Location::Json(path) = &finding.location {
            targets.entry(path.clone()).or_default().push(index);
        }
    }
    if targets.is_empty() {
        return Some(text.to_string());
    }
    map_json_paths(
        text,
        &targets,
        findings,
        preserve_lines,
        |index, is_string| replacement(&findings[index], is_string),
    )
}

pub fn redact_contextual_header<'a>(
    name: &str,
    value: &'a str,
    findings: &[ContextualFinding],
) -> &'a str {
    if findings.iter().any(|finding| {
        matches!(&finding.location, Location::Header(header)
            if header.eq_ignore_ascii_case(name) && finding.value.trim() == value.trim())
    }) {
        "***"
    } else {
        value
    }
}

/// Replace values at matching JSON paths in `text`, preserving the surrounding bytes.
fn map_json_paths(
    text: &str,
    targets: &BTreeMap<Vec<PathStep>, Vec<usize>>,
    findings: &[ContextualFinding],
    preserve_lines: bool,
    mut replace: impl FnMut(usize, bool) -> String,
) -> Option<String> {
    let mut scanner = JsonScanner {
        text,
        bytes: text.as_bytes(),
        pos: 0,
        spans: Vec::new(),
        targets,
        findings,
    };
    let mut path = Vec::new();
    loop {
        scanner.skip_ws();
        if scanner.pos >= scanner.bytes.len() {
            break;
        }
        let start = scanner.pos;
        let _ = scanner.scan_value(&mut path, 0);
        if scanner.pos == start {
            let Some(ch) = text[scanner.pos..].chars().next() else {
                break;
            };
            scanner.pos += ch.len_utf8();
        }
    }
    if scanner.spans.is_empty() {
        return Some(text.to_string());
    }
    let mut spans = scanner.spans;
    spans.sort_by_key(|(start, _, _, _)| *start);
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    for (start, end, is_string, index) in spans {
        if start < cursor || end > text.len() {
            continue;
        }
        out.push_str(&text[cursor..start]);
        let mut replaced = replace(index, is_string);
        if preserve_lines {
            let newlines = text[start..end].matches('\n').count();
            if newlines > 0 {
                replaced.push_str(&"\n".repeat(newlines));
            }
        }
        out.push_str(&replaced);
        cursor = end;
    }
    out.push_str(&text[cursor..]);
    Some(out)
}

fn same_json_number(expected: &str, actual: &str) -> bool {
    if serde_json::from_str::<serde_json::Number>(expected).is_err()
        || serde_json::from_str::<serde_json::Number>(actual).is_err()
    {
        return false;
    }
    decimal_repr(expected) == decimal_repr(actual)
}

/// Exact decimal form: sign, significant digits, and power of ten.
fn decimal_repr(value: &str) -> Option<(bool, String, i64)> {
    let bytes = value.trim().as_bytes();
    let mut index = 0;
    let negative = bytes.first() == Some(&b'-');
    if negative {
        index += 1;
    }
    let int_start = index;
    while index < bytes.len() && bytes[index].is_ascii_digit() {
        index += 1;
    }
    let int_part = &value.trim()[int_start..index];
    let mut frac_part = "";
    if index < bytes.len() && bytes[index] == b'.' {
        index += 1;
        let frac_start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        frac_part = &value.trim()[frac_start..index];
    }
    let mut exponent: i64 = 0;
    if index < bytes.len() && matches!(bytes[index], b'e' | b'E') {
        index += 1;
        let exp_start = index;
        if index < bytes.len() && matches!(bytes[index], b'+' | b'-') {
            index += 1;
        }
        let digits_start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if digits_start == index {
            return None;
        }
        exponent = value.trim()[exp_start..index].parse().ok()?;
    }
    if index != bytes.len() {
        return None;
    }
    let digits = format!("{int_part}{frac_part}");
    let trimmed = digits.trim_start_matches('0');
    if trimmed.is_empty() {
        return Some((false, String::new(), 0));
    }
    let trailing = trimmed.len() - trimmed.trim_end_matches('0').len();
    let significant = &trimmed[..trimmed.len() - trailing];
    Some((
        negative,
        significant.to_string(),
        exponent - frac_part.len() as i64 + trailing as i64,
    ))
}

fn skip_separator(bytes: &[u8], pos: &mut usize) {
    while let Some(&byte) = bytes.get(*pos) {
        if matches!(byte, b',' | b'}' | b']' | b'"') {
            break;
        }
        *pos += 1;
    }
}

pub(crate) fn skip_comments_and_space(bytes: &[u8], pos: &mut usize) {
    loop {
        while matches!(bytes.get(*pos), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            *pos += 1;
        }
        if bytes.get(*pos) == Some(&b'/') && bytes.get(*pos + 1) == Some(&b'*') {
            *pos += 2;
            let mut closed = false;
            while *pos + 1 < bytes.len() {
                if bytes[*pos] == b'*' && bytes[*pos + 1] == b'/' {
                    *pos += 2;
                    closed = true;
                    break;
                }
                *pos += 1;
            }
            if !closed {
                *pos = bytes.len();
            }
            continue;
        }
        if bytes.get(*pos) == Some(&b'/') && bytes.get(*pos + 1) == Some(&b'/') {
            *pos += 2;
            while *pos < bytes.len() && bytes[*pos] != b'\n' {
                *pos += 1;
            }
            continue;
        }
        break;
    }
}

fn skip_nested_value(bytes: &[u8], pos: &mut usize) {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    while let Some(&byte) = bytes.get(*pos) {
        if in_string {
            *pos += 1;
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match byte {
            b'"' => {
                in_string = true;
                *pos += 1;
            }
            b'{' | b'[' => {
                depth += 1;
                *pos += 1;
            }
            b'}' | b']' => {
                if depth == 0 {
                    break;
                }
                depth -= 1;
                *pos += 1;
                if depth == 0 {
                    break;
                }
            }
            _ => *pos += 1,
        }
    }
}

struct JsonScanner<'a> {
    text: &'a str,
    bytes: &'a [u8],
    pos: usize,
    spans: Vec<(usize, usize, bool, usize)>,
    targets: &'a BTreeMap<Vec<PathStep>, Vec<usize>>,
    findings: &'a [ContextualFinding],
}

impl JsonScanner<'_> {
    fn skip_ws(&mut self) {
        while matches!(self.bytes.get(self.pos), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }

    fn eat(&mut self, byte: u8) -> bool {
        if self.bytes.get(self.pos) == Some(&byte) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn scan_string(&mut self) -> Option<(usize, usize)> {
        let start = self.pos;
        if !self.eat(b'"') {
            return None;
        }
        while let Some(&byte) = self.bytes.get(self.pos) {
            self.pos += 1;
            match byte {
                b'\\' => {
                    self.pos += 1;
                    if self.pos > self.bytes.len() {
                        return None;
                    }
                }
                b'"' => return Some((start, self.pos)),
                _ => {}
            }
        }
        None
    }

    fn matching_finding(&self, path: &[PathStep], value: &str, is_string: bool) -> Option<usize> {
        let targets = self.targets.get(path)?;
        let exact = targets.iter().copied().find(|&index| {
            let finding = &self.findings[index];
            finding.is_string == is_string && finding.value == value
        });
        exact.or_else(|| {
            (!is_string)
                .then(|| {
                    targets.iter().copied().find(|&index| {
                        let finding = &self.findings[index];
                        !finding.is_string && same_json_number(&finding.value, value)
                    })
                })
                .flatten()
        })
    }

    fn scan_value(&mut self, path: &mut Vec<PathStep>, depth: usize) -> Option<()> {
        skip_comments_and_space(self.bytes, &mut self.pos);
        match *self.bytes.get(self.pos)? {
            b'{' => {
                if depth >= MAX_SCAN_DEPTH {
                    skip_nested_value(self.bytes, &mut self.pos);
                    return Some(());
                }
                self.pos += 1;
                self.skip_ws();
                if self.eat(b'}') {
                    return Some(());
                }
                loop {
                    self.skip_ws();
                    while self.eat(b',') {
                        self.skip_ws();
                    }
                    skip_comments_and_space(self.bytes, &mut self.pos);
                    if self.eat(b'}') {
                        return Some(());
                    }
                    let Some((key_start, key_end)) = self.scan_string() else {
                        if self.pos >= self.bytes.len() {
                            return None;
                        }
                        let ch = self.text[self.pos..].chars().next()?;
                        self.pos += ch.len_utf8();
                        continue;
                    };
                    let key: String = serde_json::from_str(&self.text[key_start..key_end])
                        .unwrap_or_else(|_| self.text[key_start + 1..key_end - 1].to_string());
                    skip_comments_and_space(self.bytes, &mut self.pos);
                    let _ = self.eat(b':');
                    path.push(PathStep::Key(key));
                    let _ = self.scan_value(path, depth + 1);
                    path.pop();
                    skip_comments_and_space(self.bytes, &mut self.pos);
                    if self.eat(b',') {
                        continue;
                    }
                    if self.eat(b'}') {
                        return Some(());
                    }
                    if self.bytes.get(self.pos) == Some(&b'"') {
                        continue;
                    }
                    skip_separator(self.bytes, &mut self.pos);
                    if self.eat(b',') {
                        continue;
                    }
                    if self.eat(b'}') {
                        return Some(());
                    }
                    if self.bytes.get(self.pos) == Some(&b'"') {
                        continue;
                    }
                    return None;
                }
            }
            b'[' => {
                if depth >= MAX_SCAN_DEPTH {
                    skip_nested_value(self.bytes, &mut self.pos);
                    return Some(());
                }
                self.pos += 1;
                self.skip_ws();
                if self.eat(b']') {
                    return Some(());
                }
                let mut index = 0;
                loop {
                    self.skip_ws();
                    while self.eat(b',') {
                        self.skip_ws();
                    }
                    skip_comments_and_space(self.bytes, &mut self.pos);
                    if self.eat(b']') {
                        return Some(());
                    }
                    let start = self.pos;
                    path.push(PathStep::Index(index));
                    let complete = self.scan_value(path, depth + 1).is_some();
                    path.pop();
                    index += 1;
                    skip_comments_and_space(self.bytes, &mut self.pos);
                    if self.eat(b',') {
                        self.skip_ws();
                        continue;
                    }
                    if self.eat(b']') {
                        return Some(());
                    }
                    if !complete && self.pos == start {
                        return None;
                    }
                    if self
                        .bytes
                        .get(self.pos)
                        .is_some_and(|byte| !matches!(byte, b',' | b']' | b'}'))
                    {
                        continue;
                    }
                    return None;
                }
            }
            b'"' => {
                let (start, end) = self.scan_string()?;
                let value = serde_json::from_str::<String>(&self.text[start..end])
                    .unwrap_or_else(|_| self.text[start + 1..end - 1].to_string());
                if let Some(index) = self.matching_finding(path, &value, true) {
                    self.spans.push((start + 1, end - 1, true, index));
                }
                Some(())
            }
            _ => {
                let start = self.pos;
                while let Some(&byte) = self.bytes.get(self.pos) {
                    if byte.is_ascii_whitespace() || matches!(byte, b',' | b'}' | b']') {
                        break;
                    }
                    self.pos += 1;
                }
                if self.pos == start {
                    return None;
                }
                let value = self.text[start..self.pos].trim();
                if let Some(index) = self.matching_finding(path, value, false) {
                    self.spans.push((start, self.pos, false, index));
                }
                Some(())
            }
        }
    }
}

/// Find completed sensitive fields in truncated JSON text.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn partial_json_contextual(text: &str) -> Vec<ContextualFinding> {
    let rules = RedactionRules::default();
    let allowed = BTreeSet::new();
    partial_json_contextual_with(text, &rules, &allowed)
}

pub(crate) fn partial_json_contextual_with(
    text: &str,
    rules: &RedactionRules,
    allowed: &BTreeSet<Vec<PathStep>>,
) -> Vec<ContextualFinding> {
    let mut scanner = PartialScanner {
        text,
        bytes: text.as_bytes(),
        pos: 0,
        findings: Vec::new(),
        rules,
        allowed,
    };
    let mut path = Vec::new();
    loop {
        scanner.skip_ws();
        if scanner.pos >= scanner.bytes.len() {
            break;
        }
        let start = scanner.pos;
        let _ = scanner.scan_value(&mut path, None, false, 0);
        if scanner.pos == start {
            let Some(ch) = scanner.text[scanner.pos..].chars().next() else {
                break;
            };
            scanner.pos += ch.len_utf8();
        }
    }
    scanner.findings
}

struct PartialScanner<'a> {
    text: &'a str,
    bytes: &'a [u8],
    pos: usize,
    findings: Vec<ContextualFinding>,
    rules: &'a RedactionRules,
    allowed: &'a BTreeSet<Vec<PathStep>>,
}

impl PartialScanner<'_> {
    fn skip_ws(&mut self) {
        while matches!(self.bytes.get(self.pos), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }

    fn eat(&mut self, byte: u8) -> bool {
        if self.bytes.get(self.pos) == Some(&byte) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn parse_string(&mut self) -> Option<String> {
        let start = self.pos;
        if !self.eat(b'"') {
            return None;
        }
        while let Some(&byte) = self.bytes.get(self.pos) {
            self.pos += 1;
            match byte {
                b'\\' => {
                    if self.pos >= self.bytes.len() {
                        return None;
                    }
                    self.pos += 1;
                }
                b'"' => {
                    return Some(
                        serde_json::from_str::<String>(&self.text[start..self.pos])
                            .unwrap_or_else(|_| self.text[start + 1..self.pos - 1].to_string()),
                    );
                }
                _ => {}
            }
        }
        None
    }

    fn scan_value(
        &mut self,
        path: &mut Vec<PathStep>,
        sensitive: Option<&str>,
        array_item: bool,
        depth: usize,
    ) -> bool {
        skip_comments_and_space(self.bytes, &mut self.pos);
        let Some(&byte) = self.bytes.get(self.pos) else {
            return false;
        };
        match byte {
            b'{' => {
                if depth >= MAX_SCAN_DEPTH {
                    skip_nested_value(self.bytes, &mut self.pos);
                    return true;
                }
                self.pos += 1;
                self.skip_ws();
                if self.eat(b'}') {
                    return true;
                }
                let mut pending_name: Option<String> = None;
                loop {
                    self.skip_ws();
                    while self.eat(b',') {
                        self.skip_ws();
                    }
                    skip_comments_and_space(self.bytes, &mut self.pos);
                    if self.eat(b'}') {
                        return true;
                    }
                    let Some(key) = self.parse_string() else {
                        if self.pos >= self.bytes.len() {
                            return false;
                        }
                        let Some(ch) = self.text[self.pos..].chars().next() else {
                            return false;
                        };
                        self.pos += ch.len_utf8();
                        continue;
                    };
                    skip_comments_and_space(self.bytes, &mut self.pos);
                    let _ = self.eat(b':');
                    skip_comments_and_space(self.bytes, &mut self.pos);
                    let parent_sensitive = path
                        .iter()
                        .any(|step| matches!(step, PathStep::Key(key) if self.rules.is_sensitive_key(key, false)));
                    if key.eq_ignore_ascii_case("name") {
                        if self.bytes.get(self.pos) == Some(&b'"') {
                            pending_name = self.parse_string();
                        } else {
                            pending_name = None;
                            path.push(PathStep::Key(key.clone()));
                            let _ = self.scan_value(path, None, false, depth + 1);
                            path.pop();
                        }
                    } else {
                        let pair_sensitive = key.eq_ignore_ascii_case("value")
                            && pending_name.as_deref().is_some_and(|name| {
                                self.rules.is_sensitive_key(name, parent_sensitive)
                            });
                        let sensitive =
                            self.rules.is_sensitive_key(&key, parent_sensitive) || pair_sensitive;
                        let rule_key = if pair_sensitive {
                            pending_name.as_deref().unwrap_or(&key).to_string()
                        } else {
                            key.clone()
                        };
                        path.push(PathStep::Key(key.clone()));
                        let _ = self.scan_value(
                            path,
                            sensitive.then_some(rule_key.as_str()),
                            false,
                            depth + 1,
                        );
                        path.pop();
                    }
                    skip_comments_and_space(self.bytes, &mut self.pos);
                    if self.eat(b',') {
                        continue;
                    }
                    if self.eat(b'}') {
                        return true;
                    }
                    if self.bytes.get(self.pos) == Some(&b'"') {
                        continue;
                    }
                    skip_separator(self.bytes, &mut self.pos);
                    if self.eat(b',') {
                        continue;
                    }
                    if self.eat(b'}') {
                        return true;
                    }
                    if self.bytes.get(self.pos) == Some(&b'"') {
                        continue;
                    }
                    return false;
                }
            }
            b'[' => {
                if depth >= MAX_SCAN_DEPTH {
                    skip_nested_value(self.bytes, &mut self.pos);
                    return true;
                }
                self.pos += 1;
                self.skip_ws();
                if self.eat(b']') {
                    return true;
                }
                let item_sensitive = if array_item { None } else { sensitive };
                let mut index = 0;
                loop {
                    self.skip_ws();
                    while self.eat(b',') {
                        self.skip_ws();
                    }
                    skip_comments_and_space(self.bytes, &mut self.pos);
                    if self.eat(b']') {
                        return true;
                    }
                    let start = self.pos;
                    path.push(PathStep::Index(index));
                    let complete = self.scan_value(path, item_sensitive, true, depth + 1);
                    path.pop();
                    index += 1;
                    skip_comments_and_space(self.bytes, &mut self.pos);
                    if self.eat(b',') {
                        continue;
                    }
                    if self.eat(b']') {
                        return true;
                    }
                    if !complete && self.pos == start {
                        return false;
                    }
                    if self
                        .bytes
                        .get(self.pos)
                        .is_some_and(|byte| !matches!(byte, b',' | b']' | b'}'))
                    {
                        continue;
                    }
                    return false;
                }
            }
            b'"' => {
                let Some(value) = self.parse_string() else {
                    return false;
                };
                if let Some(key) = sensitive {
                    self.record(value, key, path, true);
                }
                true
            }
            _ => {
                let start = self.pos;
                while let Some(&byte) = self.bytes.get(self.pos) {
                    if byte.is_ascii_whitespace() || matches!(byte, b',' | b'}' | b']') {
                        break;
                    }
                    self.pos += 1;
                }
                if self.pos == start {
                    return false;
                }
                if let Some(key) = sensitive {
                    let token = self.text[start..self.pos].to_string();
                    if !matches!(token.as_str(), "true" | "false" | "null") {
                        self.record(token, key, path, false);
                    }
                }
                true
            }
        }
    }

    fn record(&mut self, value: String, key: &str, path: &[PathStep], is_string: bool) {
        if !self.allowed.is_empty() && self.allowed.iter().any(|allowed| path.starts_with(allowed))
        {
            return;
        }
        let trimmed = value.trim();
        if trimmed.is_empty()
            || trimmed == "***"
            || !trimmed.chars().any(|ch| ch.is_ascii_alphanumeric())
        {
            return;
        }
        self.findings.push(ContextualFinding {
            value,
            rule: format!("key:{}", key.to_ascii_lowercase()),
            location: Location::Json(path.to_vec()),
            is_string,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contextual_values_hide_only_at_their_json_path() {
        let body = r#"{"token":"active","status":"active","items":[{"password":4930}]}"#;
        let findings = BTreeMap::from([
            (
                vec![PathStep::Key("token".to_string())],
                ContextualFinding {
                    value: "active".to_string(),
                    rule: "key:token".to_string(),
                    location: Location::Json(vec![PathStep::Key("token".to_string())]),
                    is_string: true,
                },
            ),
            (
                vec![
                    PathStep::Key("items".to_string()),
                    PathStep::Index(0),
                    PathStep::Key("password".to_string()),
                ],
                ContextualFinding {
                    value: "4930".to_string(),
                    rule: "key:password".to_string(),
                    location: Location::Json(vec![
                        PathStep::Key("items".to_string()),
                        PathStep::Index(0),
                        PathStep::Key("password".to_string()),
                    ]),
                    is_string: false,
                },
            ),
        ]);
        let contextual: Vec<_> = findings.values().cloned().collect();
        assert_eq!(
            redact_contextual_text(body, &contextual),
            r#"{"token":"***","status":"active","items":[{"password":"***"}]}"#
        );
    }

    #[test]
    fn contextual_header_hides_only_the_matching_header() {
        let finding = ContextualFinding {
            value: "active".to_string(),
            rule: "header:x-api-key".to_string(),
            location: Location::Header("x-api-key".to_string()),
            is_string: true,
        };
        assert_eq!(
            redact_contextual_header("X-Api-Key", "active", std::slice::from_ref(&finding)),
            "***"
        );
        assert_eq!(
            redact_contextual_header("X-Other", "active", std::slice::from_ref(&finding)),
            "active"
        );
    }

    #[test]
    fn location_display_uses_json_paths() {
        let location = Location::Json(vec![
            PathStep::Key("data".to_string()),
            PathStep::Key("pin".to_string()),
        ]);
        assert_eq!(location.to_string(), "$.data.pin");
        assert_eq!(
            Location::Json(vec![PathStep::Key("k-1".to_string())]).to_string(),
            "$['k-1']"
        );
        assert_eq!(
            Location::Json(vec![
                PathStep::Key("123".to_string()),
                PathStep::Key("password".to_string())
            ])
            .to_string(),
            "$['123'].password"
        );
        assert_eq!(
            Location::Json(vec![PathStep::Key("a'b\\c".to_string())]).to_string(),
            "$['a\\'b\\\\c']"
        );
        assert_eq!(
            Location::Header("x-vault-token".to_string()).to_string(),
            "header:x-vault-token"
        );
    }

    #[test]
    fn json_numbers_match_exact_value_not_rounded_float() {
        assert!(same_json_number("1", "1.0"));
        assert!(same_json_number("1000", "1e3"));
        assert!(same_json_number("-0", "0"));
        assert!(!same_json_number("001", "1"));
        assert!(!same_json_number("9007199254740992", "9007199254740993"));
        assert!(!same_json_number("1", "2"));
    }

    #[test]
    fn long_values_are_likely_and_short_or_numeric_are_contextual() {
        assert_eq!(field_strength("required"), Strength::Contextual);
        assert_eq!(field_strength("4930"), Strength::Contextual);
        assert_eq!(field_strength("123456789012.5"), Strength::Contextual);
        assert_eq!(field_strength("1e4000000000"), Strength::Contextual);
        assert_eq!(field_strength("open-Sesame-42"), Strength::Likely);
        let mut findings = Findings::new();
        findings.add_likely("open-Sesame-42", "key:password");
        findings.add_certain("open-Sesame-42", "secret:TOKEN");
        assert_eq!(
            findings.findings().next().unwrap().strength,
            Strength::Certain
        );
    }
}
