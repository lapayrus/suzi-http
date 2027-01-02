//! User-configured redaction rules: key/header globs, variables, PII packs, regular
//! expressions, JSONPaths, and user-config allow paths.

use std::collections::BTreeSet;

use jsonpath_rust::JsonPath;
use regex::{Regex, RegexBuilder};
use serde::Deserialize;
use serde_json::Value;

use super::detect::{Findings, Location, PathStep, field_strength};
use super::keys::{is_sensitive_key, is_sensitive_key_under};

pub const MAX_REDACTION_RULES: usize = 64;
pub const MAX_REDACTION_PATTERN_LEN: usize = 512;
pub const MAX_REDACTION_NAME_LEN: usize = MAX_REDACTION_PATTERN_LEN + 16;
pub const MAX_REDACTION_JSONPATH_LEN: usize = 256;
pub const MAX_REDACTION_GLOBS: usize = 128;
pub const MAX_REDACTION_GLOB_LEN: usize = 128;
const MAX_REDACTION_REGEX_SIZE: usize = 256 * 1024;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawRedaction {
    #[serde(default)]
    pub keys: Vec<String>,
    #[serde(default)]
    pub headers: Vec<String>,
    #[serde(default)]
    pub variables: Vec<String>,
    #[serde(default)]
    pub packs: Vec<String>,
    #[serde(default)]
    pub rules: Vec<RawRule>,
    #[serde(default)]
    pub allow: Vec<RawAllow>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawRule {
    pub name: String,
    pub pattern: Option<String>,
    pub jsonpath: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawAllow {
    pub jsonpath: String,
}

impl RawRedaction {
    pub fn merge(&mut self, other: RawRedaction) {
        self.keys.extend(other.keys);
        self.headers.extend(other.headers);
        self.variables.extend(other.variables);
        self.packs.extend(other.packs);
        self.rules.extend(other.rules);
        self.allow.extend(other.allow);
    }
}

#[derive(Debug, Clone)]
struct RegexRule {
    name: String,
    regex: Regex,
}

#[derive(Debug, Clone)]
struct JsonPathRule {
    name: String,
    expr: String,
}

#[derive(Debug, Clone, Default)]
pub struct RedactionRules {
    keys: Vec<String>,
    headers: Vec<String>,
    variables: BTreeSet<String>,
    packs: BTreeSet<String>,
    regex_rules: Vec<RegexRule>,
    jsonpath_rules: Vec<JsonPathRule>,
    allow_paths: Vec<String>,
}

fn has_control(value: &str) -> bool {
    value.chars().any(char::is_control)
}

fn compile_regex(pattern: &str) -> Result<Regex, String> {
    if pattern.is_empty() || pattern.len() > MAX_REDACTION_PATTERN_LEN {
        return Err("pattern must be 1..=512 bytes".to_string());
    }
    let regex = RegexBuilder::new(pattern)
        .size_limit(MAX_REDACTION_REGEX_SIZE)
        .dfa_size_limit(MAX_REDACTION_REGEX_SIZE)
        .build()
        .map_err(|_| "invalid regular expression".to_string())?;
    if regex.is_match("")
        || regex
            .find_iter("a \n")
            .any(|found| found.start() == found.end())
        || regex
            .find_iter("\n")
            .any(|found| found.start() == found.end())
    {
        return Err("regular expression matches empty text".to_string());
    }
    Ok(regex)
}

pub fn validate_regex_pattern(pattern: &str) -> Result<(), String> {
    compile_regex(pattern).map(|_| ())
}

pub fn validate_jsonpath(expr: &str) -> Result<(), String> {
    if expr.is_empty() || expr.len() > MAX_REDACTION_JSONPATH_LEN {
        return Err("JSONPath must be 1..=256 bytes".to_string());
    }
    jsonpath_rust::parser::parse_json_path(expr)
        .map(|_| ())
        .map_err(|_| "invalid JSONPath".to_string())
}

pub fn validate_header_pattern(pattern: &str) -> Result<(), String> {
    if pattern.is_empty() || pattern.len() > MAX_REDACTION_GLOB_LEN || has_control(pattern) {
        return Err("header pattern must be 1..=128 bytes".to_string());
    }
    if !pattern
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~?".contains(&byte))
    {
        return Err("invalid header pattern".to_string());
    }
    Ok(())
}

fn validate_glob(pattern: &str, what: &str, problems: &mut Vec<String>) {
    if pattern.is_empty() || pattern.len() > MAX_REDACTION_GLOB_LEN || has_control(pattern) {
        problems.push(format!("{what} must be 1..=128 characters"));
    }
}

fn validate_variable(name: &str, problems: &mut Vec<String>) {
    let mut chars = name.chars();
    let valid = chars
        .next()
        .is_some_and(|ch| ch.is_ascii_alphabetic() || ch == '_')
        && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_');
    if !valid {
        problems.push(format!(
            "variable `{name}` must match [A-Za-z_][A-Za-z0-9_]*"
        ));
    }
}

/// Every invalid value in one redaction table. `allow_allowed` is false for `.http` directives
/// and MCP arguments; project configs are validated here and gated by the trust check.
pub fn validate_raw(raw: &RawRedaction, allow_allowed: bool) -> Vec<String> {
    let mut problems = Vec::new();
    if raw.keys.len() > MAX_REDACTION_GLOBS {
        problems.push(format!(
            "at most {MAX_REDACTION_GLOBS} redact keys patterns are allowed"
        ));
    }
    for pattern in &raw.keys {
        validate_glob(pattern, "redact keys pattern", &mut problems);
    }
    if raw.headers.len() > MAX_REDACTION_GLOBS {
        problems.push(format!(
            "at most {MAX_REDACTION_GLOBS} redact headers patterns are allowed"
        ));
    }
    for pattern in &raw.headers {
        if let Err(problem) = validate_header_pattern(pattern) {
            problems.push(format!("redact headers pattern `{pattern}`: {problem}"));
        }
    }
    if raw.variables.len() > MAX_REDACTION_GLOBS {
        problems.push(format!(
            "at most {MAX_REDACTION_GLOBS} redact variables are allowed"
        ));
    }
    for name in &raw.variables {
        validate_variable(name, &mut problems);
    }
    if raw.packs.len() > MAX_REDACTION_GLOBS {
        problems.push(format!(
            "at most {MAX_REDACTION_GLOBS} redact packs are allowed"
        ));
    }
    for pack in &raw.packs {
        if !pack.eq_ignore_ascii_case("pii") {
            problems.push(format!("unknown redact pack `{pack}` (supported: pii)"));
        }
    }
    if raw.rules.len() > MAX_REDACTION_RULES {
        problems.push(format!(
            "at most {MAX_REDACTION_RULES} redact rules are allowed"
        ));
    }
    for rule in &raw.rules {
        let name = rule.name.trim();
        if name.is_empty() || rule.name.len() > MAX_REDACTION_NAME_LEN || has_control(&rule.name) {
            problems.push(format!(
                "redact rule name must be 1..={MAX_REDACTION_NAME_LEN} bytes without control characters"
            ));
        }
        match (&rule.pattern, &rule.jsonpath) {
            (Some(_), Some(_)) | (None, None) => problems.push(format!(
                "redact rule `{name}` needs exactly one of `pattern` or `jsonpath`"
            )),
            (Some(pattern), None) => {
                if let Err(problem) = validate_regex_pattern(pattern) {
                    problems.push(format!("redact rule `{name}`: {problem}"));
                }
            }
            (None, Some(expr)) => {
                if let Err(problem) = validate_jsonpath(expr) {
                    problems.push(format!("redact rule `{name}`: {problem}"));
                }
            }
        }
    }
    if !allow_allowed && !raw.allow.is_empty() {
        problems.push(
            "[[redact.allow]] entries are not allowed here; use the user config or an approved project config"
                .to_string(),
        );
    } else {
        if raw.allow.len() > MAX_REDACTION_RULES {
            problems.push(format!(
                "at most {MAX_REDACTION_RULES} redact allow entries are allowed"
            ));
        }
        for allow in &raw.allow {
            if let Err(problem) = validate_jsonpath(&allow.jsonpath) {
                problems.push(format!("redact allow: {problem}"));
            }
        }
    }
    problems
}

impl RedactionRules {
    pub fn with_raw(
        &self,
        raw: &RawRedaction,
        allow_allowed: bool,
    ) -> Result<RedactionRules, String> {
        let problems = validate_raw(raw, allow_allowed);
        if let Some(problem) = problems.into_iter().next() {
            return Err(problem);
        }
        let mut rules = self.clone();
        if rules.regex_rules.len() + rules.jsonpath_rules.len() + raw.rules.len()
            > MAX_REDACTION_RULES
        {
            return Err(format!(
                "at most {MAX_REDACTION_RULES} redact rules are allowed"
            ));
        }
        if rules.keys.len() + raw.keys.len() > MAX_REDACTION_GLOBS {
            return Err(format!(
                "at most {MAX_REDACTION_GLOBS} redact keys patterns are allowed"
            ));
        }
        if rules.headers.len() + raw.headers.len() > MAX_REDACTION_GLOBS {
            return Err(format!(
                "at most {MAX_REDACTION_GLOBS} redact headers patterns are allowed"
            ));
        }
        if rules.variables.len() + raw.variables.len() > MAX_REDACTION_GLOBS {
            return Err(format!(
                "at most {MAX_REDACTION_GLOBS} redact variables are allowed"
            ));
        }
        if rules.allow_paths.len() + raw.allow.len() > MAX_REDACTION_RULES {
            return Err(format!(
                "at most {MAX_REDACTION_RULES} redact allow entries are allowed"
            ));
        }
        for pattern in &raw.keys {
            let pattern = pattern.trim();
            if !rules.keys.iter().any(|existing| existing == pattern) {
                rules.keys.push(pattern.to_string());
            }
        }
        for pattern in &raw.headers {
            let pattern = pattern.trim();
            if !rules.headers.iter().any(|existing| existing == pattern) {
                rules.headers.push(pattern.to_string());
            }
        }
        for name in &raw.variables {
            rules.variables.insert(name.clone());
        }
        for pack in &raw.packs {
            rules.packs.insert(pack.to_ascii_lowercase());
        }
        for rule in &raw.rules {
            let name = rule.name.trim().to_string();
            if let Some(pattern) = &rule.pattern {
                let regex = compile_regex(pattern)?;
                rules.regex_rules.push(RegexRule { name, regex });
            } else if let Some(expr) = &rule.jsonpath {
                rules.jsonpath_rules.push(JsonPathRule {
                    name,
                    expr: expr.clone(),
                });
            }
        }
        for allow in &raw.allow {
            if !rules
                .allow_paths
                .iter()
                .any(|existing| existing == &allow.jsonpath)
            {
                rules.allow_paths.push(allow.jsonpath.clone());
            }
        }
        Ok(rules)
    }

    pub fn with_directives(
        &self,
        directives: &[crate::parser::RedactDirective],
    ) -> Result<RedactionRules, String> {
        if directives.is_empty() {
            return Ok(self.clone());
        }
        let mut raw = RawRedaction::default();
        for directive in directives {
            match directive {
                crate::parser::RedactDirective::Header(name) => {
                    raw.headers.push(name.clone());
                }
                crate::parser::RedactDirective::JsonPath(expr) => {
                    raw.rules.push(RawRule {
                        name: format!("jsonpath:{expr}"),
                        pattern: None,
                        jsonpath: Some(expr.clone()),
                    });
                }
                crate::parser::RedactDirective::Regex(pattern) => {
                    raw.rules.push(RawRule {
                        name: format!("regex:{pattern}"),
                        pattern: Some(pattern.clone()),
                        jsonpath: None,
                    });
                }
            }
        }
        self.with_raw(&raw, false)
    }

    pub fn describe(&self) -> Value {
        let rules: Vec<Value> = self
            .regex_rules
            .iter()
            .map(|rule| {
                serde_json::json!({
                    "name": rule.name,
                    "pattern": rule.regex.as_str(),
                })
            })
            .chain(self.jsonpath_rules.iter().map(|rule| {
                serde_json::json!({
                    "name": rule.name,
                    "jsonpath": rule.expr,
                })
            }))
            .collect();
        serde_json::json!({
            "keys": self.keys,
            "headers": self.headers,
            "variables": self.variables.iter().cloned().collect::<Vec<_>>(),
            "packs": self.packs.iter().cloned().collect::<Vec<_>>(),
            "rules": rules,
            "allow": self.allow_paths,
        })
    }

    pub fn has_pack(&self, pack: &str) -> bool {
        self.packs.contains(pack)
    }

    pub fn has_allow_paths(&self) -> bool {
        !self.allow_paths.is_empty()
    }

    pub fn has_jsonpath_rules(&self) -> bool {
        !self.jsonpath_rules.is_empty()
    }

    pub fn has_named_text_rules(&self) -> bool {
        !self.regex_rules.is_empty() || self.packs.contains("pii")
    }

    pub fn key_matches(&self, key: &str) -> bool {
        self.keys.iter().any(|pattern| glob_match(pattern, key))
    }

    pub fn header_matches(&self, name: &str) -> bool {
        self.headers.iter().any(|pattern| glob_match(pattern, name))
    }

    pub fn is_sensitive_key(&self, key: &str, parent_sensitive: bool) -> bool {
        is_sensitive_key_under(key, parent_sensitive) || self.key_matches(key)
    }

    pub fn is_sensitive_header(&self, name: &str) -> bool {
        is_sensitive_key(name) || self.header_matches(name)
    }

    pub fn redacts_variable(&self, name: &str) -> bool {
        self.variables.contains(name)
    }

    /// Find allowed path locations in a parsed JSON document.
    pub fn allowed_paths_in(&self, value: &Value) -> BTreeSet<Vec<PathStep>> {
        let mut allowed = BTreeSet::new();
        for expr in &self.allow_paths {
            if let Ok(refs) = value.query_with_path(expr) {
                for item in refs {
                    if let Some(steps) = parse_query_path(&item.path) {
                        allowed.insert(steps);
                    }
                }
            }
        }
        allowed
    }

    /// Collect matching values for custom JSONPath rules and apply allow paths.
    pub fn scan_json_rules(
        &self,
        value: &Value,
        allowed: &BTreeSet<Vec<PathStep>>,
        contextual: bool,
        known: &mut Findings,
    ) -> bool {
        let mut matched = false;
        for rule in &self.jsonpath_rules {
            let Ok(refs) = value.query_with_path(&rule.expr) else {
                continue;
            };
            for item in refs {
                let Some(mut steps) = parse_query_path(&item.path) else {
                    continue;
                };
                matched |= add_jsonpath_value(
                    item.val, &mut steps, allowed, contextual, &rule.name, known,
                );
            }
        }
        matched
    }

    /// Scan text for custom regex rules and the enabled PII packs.
    pub fn scan_named_text(&self, text: &str, known: &mut Findings) -> bool {
        let mut matched = false;
        if self.packs.contains("pii") {
            for email in EMAIL.find_iter(text) {
                let value = email.as_str();
                if value != "***" {
                    matched |= known.add_certain(value.to_string(), "pii:email");
                }
            }
            for candidate in CARD.find_iter(text) {
                let value = candidate.as_str();
                if luhn_valid(value) {
                    matched |= known.add_certain(value.to_string(), "pii:card");
                }
            }
            for candidate in IBAN.find_iter(text) {
                let tokens: Vec<&str> = candidate.as_str().split(' ').collect();
                let mut start = 0usize;
                while start < tokens.len() {
                    let token = tokens[start];
                    let starts_iban = token.len() >= 4
                        && token.as_bytes()[..2].iter().all(u8::is_ascii_alphabetic)
                        && token.as_bytes()[2..4].iter().all(u8::is_ascii_digit);
                    if !starts_iban {
                        start += 1;
                        continue;
                    }
                    let mut accepted_end = None;
                    for end in start..tokens.len() {
                        let compact = tokens[start..=end].concat().to_ascii_uppercase();
                        if compact.len() > 34 {
                            break;
                        }
                        if compact.len() >= 15 && iban_valid(&compact) {
                            let raw = tokens[start..=end].join(" ");
                            matched |= known.add_certain(raw, "pii:iban");
                            matched |= known.add_certain(compact, "pii:iban");
                            accepted_end = Some(end + 1);
                            break;
                        }
                    }
                    start = accepted_end.unwrap_or(start + 1);
                }
            }
        }
        for rule in &self.regex_rules {
            for found in rule.regex.find_iter(text) {
                let value = found.as_str();
                if value != "***" {
                    matched |= known.add_certain(value.to_string(), rule.name.clone());
                }
            }
        }
        matched
    }
}

fn glob_match(pattern: &str, value: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().map(|ch| ch.to_ascii_lowercase()).collect();
    let value: Vec<char> = value.chars().map(|ch| ch.to_ascii_lowercase()).collect();
    let mut pi = 0usize;
    let mut vi = 0usize;
    let mut star: Option<usize> = None;
    let mut star_value = 0usize;
    while vi < value.len() {
        if pi < pattern.len() && (pattern[pi] == '?' || pattern[pi] == value[vi]) {
            pi += 1;
            vi += 1;
        } else if pi < pattern.len() && pattern[pi] == '*' {
            star = Some(pi);
            pi += 1;
            star_value = vi;
        } else if let Some(index) = star {
            pi = index + 1;
            star_value += 1;
            vi = star_value;
        } else {
            return false;
        }
    }
    while pi < pattern.len() && pattern[pi] == '*' {
        pi += 1;
    }
    pi == pattern.len()
}

pub(crate) fn parse_query_path(path: &str) -> Option<Vec<PathStep>> {
    let mut rest = path.strip_prefix('$')?;
    let mut steps = Vec::new();
    while !rest.is_empty() {
        let after = rest.strip_prefix('[')?;
        if let Some(quoted) = after.strip_prefix('\'') {
            let mut key = String::new();
            let mut chars = quoted.char_indices();
            let mut end = None;
            while let Some((index, ch)) = chars.next() {
                match ch {
                    '\'' => {
                        end = Some(index + 1);
                        break;
                    }
                    '\\' => {
                        let (_, escaped) = chars.next()?;
                        key.push(match escaped {
                            'b' => '\u{0008}',
                            'f' => '\u{000c}',
                            'n' => '\n',
                            'r' => '\r',
                            't' => '\t',
                            '\'' => '\'',
                            '\\' => '\\',
                            'u' => {
                                let start = chars.next()?;
                                let mut hex = String::from(start.1);
                                for _ in 0..3 {
                                    hex.push(chars.next()?.1);
                                }
                                char::from_u32(u32::from_str_radix(&hex, 16).ok()?)
                                    .unwrap_or('\u{FFFD}')
                            }
                            other => other,
                        });
                    }
                    other => key.push(other),
                }
            }
            let end = end?;
            rest = quoted[end..].strip_prefix(']')?;
            steps.push(PathStep::Key(key));
        } else {
            let end = after.find(']')?;
            let index = after[..end].parse().ok()?;
            rest = &after[end + 1..];
            steps.push(PathStep::Index(index));
        }
    }
    Some(steps)
}

fn path_is_allowed(allowed: &BTreeSet<Vec<PathStep>>, path: &[PathStep]) -> bool {
    allowed.iter().any(|allow| path.starts_with(allow))
}

pub(crate) fn json_path_allowed(allowed: &BTreeSet<Vec<PathStep>>, path: &[PathStep]) -> bool {
    !allowed.is_empty() && path_is_allowed(allowed, path)
}

fn add_jsonpath_scalar(
    text: &str,
    path: &[PathStep],
    is_string: bool,
    contextual: bool,
    rule: &str,
    known: &mut Findings,
) -> bool {
    if text.trim().is_empty() || text == "***" {
        return false;
    }
    if contextual && field_strength(text) == crate::redact::Strength::Contextual {
        known.add_contextual_typed(
            text.to_string(),
            rule,
            Location::Json(path.to_vec()),
            is_string,
        );
        true
    } else {
        known.add_certain(text.to_string(), rule)
    }
}

fn add_jsonpath_value(
    value: &Value,
    path: &mut Vec<PathStep>,
    allowed: &BTreeSet<Vec<PathStep>>,
    contextual: bool,
    rule: &str,
    known: &mut Findings,
) -> bool {
    if path_is_allowed(allowed, path) {
        return false;
    }
    let mut matched = false;
    match value {
        Value::String(text) => {
            matched |= add_jsonpath_scalar(text, path, true, contextual, rule, known);
        }
        Value::Number(number) => {
            matched |=
                add_jsonpath_scalar(&number.to_string(), path, false, contextual, rule, known);
        }
        Value::Bool(value) => {
            matched |=
                add_jsonpath_scalar(&value.to_string(), path, false, contextual, rule, known);
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                path.push(PathStep::Index(index));
                matched |= add_jsonpath_value(item, path, allowed, contextual, rule, known);
                path.pop();
            }
        }
        Value::Object(map) => {
            for (key, item) in map {
                path.push(PathStep::Key(key.clone()));
                matched |= add_jsonpath_value(item, path, allowed, contextual, rule, known);
                path.pop();
            }
        }
        Value::Null => {}
    }
    matched
}

static EMAIL: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
    Regex::new(r"(?i)\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b").unwrap()
});
static CARD: std::sync::LazyLock<Regex> =
    std::sync::LazyLock::new(|| Regex::new(r"\b[0-9](?:[0-9 -]{10,22})[0-9]\b").unwrap());
static IBAN: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}|[A-Z]{2}[0-9]{2}(?: [A-Z0-9]{2,4}){1,16})\b",
    )
    .unwrap()
});

fn luhn_valid(candidate: &str) -> bool {
    let digits: Vec<u32> = candidate
        .bytes()
        .filter(u8::is_ascii_digit)
        .map(|byte| u32::from(byte - b'0'))
        .collect();
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(index, &digit)| {
            if index % 2 == 1 {
                let doubled = digit * 2;
                if doubled > 9 { doubled - 9 } else { doubled }
            } else {
                digit
            }
        })
        .sum();
    sum.is_multiple_of(10)
}

fn iban_valid(candidate: &str) -> bool {
    let upper: String = candidate
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .collect::<String>()
        .to_ascii_uppercase();
    let bytes = upper.as_bytes();
    if !(15..=34).contains(&bytes.len())
        || !bytes[0].is_ascii_uppercase()
        || !bytes[1].is_ascii_uppercase()
        || !bytes[2].is_ascii_digit()
        || !bytes[3].is_ascii_digit()
        || !bytes[4..].iter().all(|byte| byte.is_ascii_alphanumeric())
    {
        return false;
    }
    let rearranged = [&bytes[4..], &bytes[..4]].concat();
    let mut remainder = 0u32;
    for &byte in &rearranged {
        if byte.is_ascii_digit() {
            remainder = (remainder * 10 + u32::from(byte - b'0')) % 97;
        } else if byte.is_ascii_uppercase() {
            let value = u32::from(byte - b'A') + 10;
            remainder = (remainder * 100 + value) % 97;
        } else {
            return false;
        }
    }
    remainder == 1
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redact::{
        Findings, Redactor, collect_request_credentials, collect_response_credentials,
        redact_contextual_text,
    };
    use std::collections::BTreeMap;
    use std::sync::Arc;

    fn rules(raw: RawRedaction) -> Arc<RedactionRules> {
        Arc::new(RedactionRules::default().with_raw(&raw, false).unwrap())
    }

    #[test]
    fn pii_pack_checks_card_and_iban_check_digits() {
        let raw = RawRedaction {
            packs: vec!["pii".to_string()],
            ..RawRedaction::default()
        };
        let mut known = Findings::with_rules(rules(raw));
        let body = "mail ops@example.test card 4111 1111 1111 1111 \n\
            iban GB82WEST12345698765432 spaced GB82 WEST 1234 5698 7654 32 adjacent GB82 WEST 1234 5698 7654 32 DE89 3704 0044 0532 0130 00 \n\
            order 1234567890123456 badcard 4111111111111112 badiban GB83WEST12345698765432 badspaced GB83 WEST 1234 5698 7654 32";
        collect_response_credentials(body, &BTreeMap::new(), &mut known);
        let redactor = Redactor::new(known.iter().cloned());
        let rendered = redactor.redact(body);
        assert!(
            !rendered.contains("ops@example.test"),
            "email was not hidden"
        );
        assert!(
            !rendered.contains("4111 1111 1111 1111"),
            "card was not hidden"
        );
        assert!(
            !rendered.contains("GB82WEST12345698765432"),
            "iban was not hidden"
        );
        assert!(
            !rendered.contains("GB82 WEST 1234 5698 7654 32"),
            "spaced iban was not hidden"
        );
        assert!(
            !rendered.contains("DE89 3704 0044 0532 0130 00"),
            "adjacent spaced iban was not hidden"
        );
        assert!(rendered.contains("1234567890123456"), "order was hidden");
        assert!(rendered.contains("4111111111111112"), "bad card was hidden");
        assert!(
            rendered.contains("GB83WEST12345698765432"),
            "bad iban was hidden"
        );
        assert!(
            rendered.contains("GB83 WEST 1234 5698 7654 32"),
            "bad spaced iban was hidden"
        );
        let rules: Vec<String> = known.findings().map(|finding| finding.rule).collect();
        for expected in ["pii:email", "pii:card", "pii:iban"] {
            assert!(
                rules.iter().any(|rule| rule == expected),
                "missing {expected}"
            );
        }
    }

    #[test]
    fn custom_keys_headers_regex_and_jsonpath_rules_hide_values() {
        let secret = "acme_abcdefghijklmnopqrstuvwxyz012345";
        let raw = RawRedaction {
            keys: vec!["pin".to_string(), "*_passcode".to_string()],
            headers: vec!["X-Acme-*".to_string()],
            rules: vec![
                RawRule {
                    name: "acme-key".to_string(),
                    pattern: Some("acme_[a-z0-9]{32}".to_string()),
                    jsonpath: None,
                },
                RawRule {
                    name: "national-id".to_string(),
                    pattern: None,
                    jsonpath: Some("$.customer.national_id".to_string()),
                },
            ],
            ..RawRedaction::default()
        };
        let mut known = Findings::with_rules(rules(raw));
        let body =
            r#"{"pin":1234,"user_passcode":"p-42","customer":{"national_id":"NID-77"},"other":"acme_acme"}"#.to_string();
        collect_response_credentials(&body, &BTreeMap::new(), &mut known);
        let headers = BTreeMap::from([(
            "x-acme-session".to_string(),
            "session-value-123".to_string(),
        )]);
        collect_response_credentials("", &headers, &mut known);
        let redactor = Redactor::new(known.iter().cloned());
        let contextual = redact_contextual_text(&body, known.contextual());
        let rendered = redactor.redact(&contextual);
        for hidden in ["1234", "p-42", "NID-77"] {
            assert!(
                !rendered.contains(hidden),
                "configured key value was not hidden"
            );
        }
        assert!(
            rendered.contains("acme_acme"),
            "regex should not match this"
        );
        assert!(
            known
                .findings()
                .any(|finding| finding.value == "session-value-123"
                    && finding.rule == "header:x-acme-session")
        );

        let body = format!(r#"{{"customer":{{"national_id":"NID-88"}},"value":"{secret}"}}"#);
        collect_response_credentials(&body, &BTreeMap::new(), &mut known);
        assert!(
            known
                .contextual()
                .iter()
                .any(|finding| finding.value == "NID-88" && finding.rule == "national-id")
        );
        assert!(
            known
                .findings()
                .any(|finding| finding.value == secret && finding.rule == "acme-key")
        );
    }

    #[test]
    fn user_allow_path_skips_automatic_findings_but_not_known_secrets() {
        let raw = RawRedaction {
            keys: vec!["*".to_string()],
            allow: vec![RawAllow {
                jsonpath: "$.page.cursor".to_string(),
            }],
            ..RawRedaction::default()
        };
        let mut known = Findings::with_rules(Arc::new(
            RedactionRules::default().with_raw(&raw, true).unwrap(),
        ));
        let body = r#"{"page":{"cursor":"cursor-shown-123","pin":"1234"},"other":{"pin":"9999"}}"#;
        known.add_certain("resolved-secret-55", "known");
        collect_response_credentials(body, &BTreeMap::new(), &mut known);
        assert!(
            !known.contains("cursor-shown-123"),
            "allow path added a finding"
        );
        let contextual_values: Vec<&str> = known
            .contextual()
            .iter()
            .map(|finding| finding.value.as_str())
            .collect();
        assert!(
            contextual_values.contains(&"1234"),
            "non-allowed key was not found"
        );
        assert!(
            contextual_values.contains(&"9999"),
            "non-allowed key was not found"
        );
        assert!(known.contains("resolved-secret-55"));
        let redactor = Redactor::new(known.iter().cloned());
        let contextual = redact_contextual_text(body, known.contextual());
        let rendered = redactor.redact(&contextual);
        assert!(
            rendered.contains("cursor-shown-123"),
            "allow path was still hidden"
        );
        assert!(!rendered.contains("1234"));
        assert!(!rendered.contains("9999"));
    }

    #[test]
    fn jsonpath_rule_short_and_numeric_values_are_field_scoped() {
        let raw = RawRedaction {
            rules: vec![RawRule {
                name: "count".to_string(),
                pattern: None,
                jsonpath: Some("$.count".to_string()),
            }],
            ..RawRedaction::default()
        };
        let mut known = Findings::with_rules(rules(raw));
        let body = r#"{"count":0,"status":200}"#;
        collect_response_credentials(body, &BTreeMap::new(), &mut known);
        assert!(!known.contains("0"), "numeric JSONPath match was global");
        let redactor = Redactor::new(known.iter().cloned());
        let contextual = redact_contextual_text(body, known.contextual());
        let rendered = redactor.redact(&contextual);
        assert!(
            !rendered.contains(r#""count":0"#),
            "count field was not hidden"
        );
        assert!(
            rendered.contains(r#""status":200"#),
            "field-scoped rule corrupted other values: {rendered}"
        );
    }

    #[test]
    fn allow_path_skips_token_shaped_values_but_not_known_secrets() {
        let raw = RawRedaction {
            allow: vec![RawAllow {
                jsonpath: "$.page.next".to_string(),
            }],
            ..RawRedaction::default()
        };
        let token = "AKIAIOSFODNN7EXAMPLE";
        let rules = Arc::new(RedactionRules::default().with_raw(&raw, true).unwrap());
        let mut known = Findings::with_rules(Arc::clone(&rules));
        let body = format!(r#"{{"page":{{"next":"{token}"}}}}"#);
        collect_response_credentials(&body, &BTreeMap::new(), &mut known);
        assert!(!known.contains(token), "allowed token was recorded");
        let redactor = Redactor::new(known.iter().cloned());
        assert!(redactor.redact(&body).contains(token));

        let mut known = Findings::with_rules(rules);
        known.add_certain("resolved-secret-55", "known");
        let secret_body = r#"{"page":{"next":"resolved-secret-55"}}"#;
        collect_response_credentials(secret_body, &BTreeMap::new(), &mut known);
        let redactor = Redactor::new(known.iter().cloned());
        assert!(!redactor.redact(secret_body).contains("resolved-secret-55"));
    }

    #[test]
    fn request_urls_scan_named_regex_and_pii_rules() {
        let raw = RawRedaction {
            packs: vec!["pii".to_string()],
            rules: vec![RawRule {
                name: "ticket".to_string(),
                pattern: Some("ticket-[0-9]{8}".to_string()),
                jsonpath: None,
            }],
            ..RawRedaction::default()
        };
        let mut known = Findings::with_rules(rules(raw));
        let url =
            "https://x.invalid/?email=ops@example.test&card=4111111111111111&q=ticket-12345678";
        collect_request_credentials(url, &[], None, &mut known);
        let redactor = Redactor::new(known.iter().cloned());
        let rendered = redactor.redact(url);
        for hidden in ["ops@example.test", "4111111111111111", "ticket-12345678"] {
            assert!(
                !rendered.contains(hidden),
                "request URL value was not hidden"
            );
        }
    }

    #[test]
    fn allow_path_is_scoped_to_occurrences_not_values() {
        let raw = RawRedaction {
            packs: vec!["pii".to_string()],
            allow: vec![RawAllow {
                jsonpath: "$.page.email".to_string(),
            }],
            ..RawRedaction::default()
        };
        let rules = Arc::new(RedactionRules::default().with_raw(&raw, true).unwrap());
        let mut known = Findings::with_rules(Arc::clone(&rules));
        let allowed_only = r#"{"page":{"email":"ops@example.test"}}"#;
        collect_response_credentials(allowed_only, &BTreeMap::new(), &mut known);
        assert!(
            !known.contains("ops@example.test"),
            "allowed path leaked a finding"
        );
        let redactor = Redactor::new(known.iter().cloned());
        assert!(redactor.redact(allowed_only).contains("ops@example.test"));

        let mut known = Findings::with_rules(rules);
        let body = r#"{"page":{"email":"ops@example.test"},"contact":"ops@example.test","other":"other@example.test"}"#;
        collect_response_credentials(body, &BTreeMap::new(), &mut known);
        assert!(
            known.contains("ops@example.test"),
            "non-allowed occurrence was skipped"
        );
        assert!(
            known.contains("other@example.test"),
            "non-allowed occurrence was skipped"
        );
        let redactor = Redactor::new(known.iter().cloned());
        let rendered = redactor.redact(body);
        assert!(!rendered.contains("ops@example.test"));
        assert!(!rendered.contains("other@example.test"));
    }

    #[test]
    fn validation_rejects_empty_matches_bad_paths_and_project_allow() {
        let raw = RawRedaction {
            rules: vec![RawRule {
                name: "empty".to_string(),
                pattern: Some("a*".to_string()),
                jsonpath: None,
            }],
            allow: vec![RawAllow {
                jsonpath: "$.x".to_string(),
            }],
            ..RawRedaction::default()
        };
        let problems = validate_raw(&raw, false);
        assert!(
            problems
                .iter()
                .any(|problem| problem.contains("matches empty text"))
        );
        assert!(
            problems
                .iter()
                .any(|problem| problem.contains("user config"))
        );
        let bad = RawRedaction {
            rules: vec![RawRule {
                name: "bad".to_string(),
                pattern: None,
                jsonpath: Some("not a path".to_string()),
            }],
            ..RawRedaction::default()
        };
        assert!(
            validate_raw(&bad, true)
                .iter()
                .any(|problem| problem.contains("JSONPath"))
        );
        assert!(validate_header_pattern("X.Acme").is_ok());
        assert!(validate_header_pattern("X-Acme_*").is_ok());
        assert!(validate_header_pattern("X Acme").is_err());
    }
}
