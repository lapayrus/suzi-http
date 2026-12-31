//! Redaction explanations: where each rule hid something, with counts and never values.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::detect::{Findings, Location, PathStep};
use super::matcher::Redactor;

/// A redaction summary grouped by location and rule. The location and rule are redacted
/// again before rendering, so a path or rule name cannot carry a known value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct RedactionLog {
    entries: BTreeMap<(String, String), usize>,
}

impl RedactionLog {
    pub(crate) fn add(
        &mut self,
        location: impl Into<String>,
        rule: impl Into<String>,
        count: usize,
    ) {
        if count > 0 {
            *self
                .entries
                .entry((location.into(), rule.into()))
                .or_default() += count;
        }
    }

    pub(crate) fn add_contextual(&mut self, findings: &Findings) {
        for finding in findings.contextual() {
            self.add(finding.location.to_string(), finding.rule.clone(), 1);
        }
    }

    pub(crate) fn add_matches(&mut self, text: &str, location: &str, redactor: &Redactor) {
        if text.is_empty() || redactor.is_empty() {
            return;
        }
        for (rule, count) in redactor.rule_matches(text) {
            self.add(location, rule, count);
        }
    }

    /// Record global redactions in text, using JSON paths when the text is one JSON document.
    pub(crate) fn add_text(&mut self, text: &str, redactor: &Redactor) {
        if text.is_empty() || redactor.is_empty() {
            return;
        }
        if let Ok(value) = serde_json::from_str::<Value>(text) {
            let mut path = Vec::new();
            self.walk_json(&value, &mut path, redactor);
        } else {
            self.add_matches(text, "$", redactor);
        }
    }

    fn walk_json(&mut self, value: &Value, path: &mut Vec<PathStep>, redactor: &Redactor) {
        match value {
            Value::Object(map) => {
                for (key, nested) in map {
                    path.push(PathStep::Key(key.clone()));
                    let location = Location::Json(path.clone()).to_string();
                    self.add_matches(key, &location, redactor);
                    self.walk_json(nested, path, redactor);
                    path.pop();
                }
            }
            Value::Array(items) => {
                for (index, nested) in items.iter().enumerate() {
                    path.push(PathStep::Index(index));
                    self.walk_json(nested, path, redactor);
                    path.pop();
                }
            }
            Value::String(text) => {
                self.add_matches(text, &Location::Json(path.clone()).to_string(), redactor);
            }
            Value::Number(number) => {
                self.add_matches(
                    &number.to_string(),
                    &Location::Json(path.clone()).to_string(),
                    redactor,
                );
            }
            Value::Bool(value) => {
                self.add_matches(
                    if *value { "true" } else { "false" },
                    &Location::Json(path.clone()).to_string(),
                    redactor,
                );
            }
            Value::Null => {
                self.add_matches("null", &Location::Json(path.clone()).to_string(), redactor);
            }
        }
    }

    pub(crate) fn to_json(&self, report_redactor: &Redactor) -> Value {
        Value::Array(
            self.entries
                .iter()
                .map(|((location, rule), count)| {
                    json!({
                        "where": report_redactor.redact(location),
                        "rule": report_redactor.redact(rule),
                        "count": count,
                    })
                })
                .collect(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_paths_counts_and_redacted_locations() {
        let mut findings = Findings::new();
        findings.add_certain("acme_1234567890", "acme-key");
        findings.add_certain("key-secret", "known");
        findings.add_contextual(
            "4930",
            "key:pin",
            Location::Json(vec![
                PathStep::Key("data".into()),
                PathStep::Key("pin".into()),
            ]),
        );
        let redactor = Redactor::from_findings(&findings);
        let report = Redactor::for_report(&findings);
        let mut log = RedactionLog::default();
        log.add_contextual(&findings);
        log.add_text(
            r#"{"data":{"pin":"4930","keys":{"acme_1234567890":"acme_1234567890"},"key-secret":"key-secret"}}"#,
            &redactor,
        );
        assert_eq!(
            log.to_json(&report),
            json!([
                {"where": "$.data.keys.***", "rule": "acme-key", "count": 2},
                {"where": "$.data.pin", "rule": "key:pin", "count": 1},
                {"where": "$.data['***']", "rule": "known", "count": 2},
            ])
        );
    }

    #[test]
    fn json_keys_are_scanned_and_contextual_values_do_not_leak() {
        let mut findings = Findings::new();
        findings.add_certain("ticket-12345678", "ticket");
        let redactor = Redactor::from_findings(&findings);
        let report = Redactor::for_report(&findings);
        let mut log = RedactionLog::default();
        log.add_text(r#"{"ticket-12345678":"ok"}"#, &redactor);
        assert_eq!(
            log.to_json(&report),
            json!([{"where": "$['***']", "rule": "ticket", "count": 1}])
        );

        let mut findings = Findings::new();
        findings.add_contextual(
            "4930",
            "key:pin",
            Location::Json(vec![
                PathStep::Key("4930".into()),
                PathStep::Key("pin".into()),
            ]),
        );
        let report = Redactor::for_report(&findings);
        let mut log = RedactionLog::default();
        log.add_contextual(&findings);
        let rendered = log.to_json(&report);
        assert_eq!(
            rendered,
            json!([{"where": "$['***'].pin", "rule": "key:pin", "count": 1}])
        );
        assert!(!rendered.to_string().contains("4930"));
    }

    #[test]
    fn plain_text_uses_root_and_repeated_matches_count() {
        let findings = Findings::from_values(["secret-one".to_string()]);
        let redactor = Redactor::from_findings(&findings);
        let report = Redactor::for_report(&findings);
        let mut log = RedactionLog::default();
        log.add_text("secret-one and secret-one", &redactor);
        assert_eq!(
            log.to_json(&report),
            json!([{"where": "$", "rule": "known", "count": 2}])
        );
        assert!(!log.to_json(&report).to_string().contains("secret-one"));
    }
}
