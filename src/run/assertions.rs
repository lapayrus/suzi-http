//! Assertion and capture evaluation.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashSet};

use jsonpath_rust::JsonPath;
use serde_json::{Number, Value};

use super::results::{AssertionResult, WebSocketResult};
use crate::parser::{
    AssertSubject, AssertTarget, Assertion, Capture, CaptureSource, CmpOp, Directives, JsonOp,
    JsonType, Request, Step,
};
use crate::redact::{
    ContextualFinding, Findings, Location, PathStep, collect_response_credentials,
};
use crate::vars::Vars;

/// Start of the error for a resolved assertion value that cannot be compared.
pub(crate) const INVALID_ASSERT_VALUE: &str = "invalid @assert value";

/// The request with the templates in its assertion values and WebSocket steps resolved. Expressions stay as written.
/// Errors name the assertion, never the resolved value.
pub(super) fn resolve_assertions<'a>(
    request: &'a Request,
    vars: &Vars<'_>,
    known: &mut Findings,
    sent_secrets: &mut BTreeSet<String>,
) -> Result<Cow<'a, Request>, String> {
    let mut request = Cow::Borrowed(request);
    for index in 0..request.directives.assertions.len() {
        if let Some(resolved) =
            resolve_assertion(&request.directives.assertions[index], vars, known)?
        {
            request.to_mut().directives.assertions[index] = resolved;
        }
    }
    for index in 0..request.steps.as_ref().map_or(0, Vec::len) {
        let resolved = match &request.steps.as_ref().expect("has steps")[index] {
            Step::Send(text) => {
                let resolved = vars.resolve_inner(text, known)?;
                sent_secrets.extend(resolved.secrets);
                Some(Step::Send(resolved.value))
            }
            Step::Expect { name, condition } => {
                resolve_assertion(condition, vars, known)?.map(|condition| Step::Expect {
                    name: name.clone(),
                    condition,
                })
            }
            Step::Wait | Step::ExpectClose(_) => None,
        };
        if let Some(resolved) = resolved {
            request.to_mut().steps.as_mut().expect("has steps")[index] = resolved;
        }
    }
    Ok(request)
}

/// `None` when the assertion has no templates.
fn resolve_assertion(
    assertion: &Assertion,
    vars: &Vars<'_>,
    known: &mut Findings,
) -> Result<Option<Assertion>, String> {
    let AssertTarget::Template { subject, value } = &assertion.target else {
        return Ok(None);
    };
    let resolved = vars.resolve_inner(value, known)?;
    let sensitive = resolved.is_sensitive();
    let value = resolved.value;
    let target = match subject.needs() {
        None => subject.target(&value),
        Some(needs) => {
            let target = subject.target(value.trim()).ok_or_else(|| {
                format!(
                    "{INVALID_ASSERT_VALUE}: `{}` needs {needs}, but its variables give something else",
                    assertion.expr
                )
            })?;
            if sensitive {
                for spelling in number_spellings(&target) {
                    known.add_certain(spelling, "assertion");
                }
            }
            Some(target)
        }
    };
    Ok(Some(Assertion {
        target: target.expect("text subjects accept any value"),
        expected: shown_expected(subject, &value),
        ..assertion.clone()
    }))
}

/// The resolved value as a failure shows it. Secrets and captures in it are known values by now.
/// `None` for a plain variable that would count as a credential if the response had it there.
fn shown_expected(subject: &AssertSubject, value: &str) -> Option<String> {
    let place = match subject {
        AssertSubject::Jsonpath { expr, .. } => expr
            .rsplit(|ch: char| !ch.is_alphanumeric() && !matches!(ch, '_' | '-'))
            .find(|part| !part.is_empty() && !part.bytes().all(|byte| byte.is_ascii_digit()))
            .unwrap_or_default(),
        AssertSubject::Header { name, .. } => name,
        _ => "",
    };
    let mut found = Findings::new();
    let body = Value::from_iter([(place, value)]).to_string();
    let headers = BTreeMap::from([(place.to_string(), value.to_string())]);
    collect_response_credentials(&body, &headers, &mut found);
    (found.is_empty() && found.contextual().is_empty()).then(|| value.to_string())
}

/// How `actual` could spell the number an assertion compares with, which can differ from how a
/// secret spells it: ` 0200`, `5e3`.
fn number_spellings(target: &AssertTarget) -> Vec<String> {
    match target {
        AssertTarget::Status { code, .. } => vec![code.to_string()],
        AssertTarget::JsonpathLength { length: number, .. }
        | AssertTarget::Duration { ms: number, .. } => vec![number.to_string()],
        AssertTarget::JsonpathNumber { number, .. } => {
            let mut spellings = vec![number.to_string()];
            if let Some(number) = number.as_f64() {
                spellings.push(Value::from(number).to_string());
                // Without an exponent or `.0`, as JSON integers are written.
                spellings.push(number.to_string());
            }
            spellings
        }
        _ => Vec::new(),
    }
}

/// Hide `actual` when an assertion reads a field whose value is contextual.
pub(super) fn hide_contextual_actuals(
    assertions: &mut [AssertionResult],
    assertion_specs: &[Assertion],
    json: Option<&Value>,
    contextual: &[ContextualFinding],
) {
    let contextual_targets: Vec<*const Value> = json
        .map(|json| {
            contextual
                .iter()
                .filter_map(|finding| match &finding.location {
                    Location::Json(path) => value_at_path(json, path).map(std::ptr::from_ref),
                    Location::Header(_) => None,
                })
                .collect()
        })
        .unwrap_or_default();
    for (assertion, result) in assertion_specs.iter().zip(assertions.iter_mut()) {
        let hidden = match &assertion.target {
            AssertTarget::Jsonpath { expr, .. }
            | AssertTarget::JsonpathMatches { expr, .. }
            | AssertTarget::JsonpathNumber { expr, .. }
            | AssertTarget::JsonpathLength { expr, .. }
            | AssertTarget::JsonpathExists { expr }
            | AssertTarget::JsonpathType { expr, .. } => {
                let (Some(_), Some(selected)) =
                    (json, json.and_then(|json| query_first(json, expr)))
                else {
                    continue;
                };
                if contextual_targets.is_empty() {
                    false
                } else {
                    let mut nodes = HashSet::new();
                    collect_node_pointers(selected, &mut nodes);
                    contextual_targets
                        .iter()
                        .any(|target| nodes.contains(target))
                }
            }
            AssertTarget::Header { name, .. } | AssertTarget::HeaderMatches { name, .. } => {
                contextual.iter().any(|finding| match &finding.location {
                    Location::Header(header) => {
                        header.eq_ignore_ascii_case(name)
                            && (finding.value.trim() == result.actual.trim()
                                || result.actual.contains(&finding.value))
                    }
                    Location::Json(_) => false,
                })
            }
            _ => false,
        };
        if hidden {
            result.actual = "***".to_string();
        }
    }
}

fn value_at_path<'a>(value: &'a Value, path: &[PathStep]) -> Option<&'a Value> {
    let mut current = value;
    for step in path {
        current = match (current, step) {
            (Value::Object(fields), PathStep::Key(key)) => fields.get(key)?,
            (Value::Array(items), PathStep::Index(index)) => items.get(*index)?,
            _ => return None,
        };
    }
    Some(current)
}

fn collect_node_pointers(value: &Value, nodes: &mut HashSet<*const Value>) {
    nodes.insert(std::ptr::from_ref(value));
    match value {
        Value::Object(fields) => {
            for value in fields.values() {
                collect_node_pointers(value, nodes);
            }
        }
        Value::Array(items) => {
            for value in items {
                collect_node_pointers(value, nodes);
            }
        }
        _ => {}
    }
}

/// Evaluate assertions in order, then captures regardless of assertion outcomes.
/// Returns assertion results and the first capture error (stops further captures).
pub fn evaluate_response(
    status: u16,
    body: &str,
    headers: &BTreeMap<String, String>,
    duration_ms: u64,
    directives: &Directives,
    captures: &mut BTreeMap<String, String>,
    known_values: &mut Findings,
) -> (Vec<AssertionResult>, Option<String>) {
    let (assertions, error, _) = evaluate_response_with_findings(
        status,
        body,
        headers,
        duration_ms,
        directives,
        captures,
        known_values,
    );
    (assertions, error)
}

/// Like [`evaluate_response`], also returning the contextual findings of this response.
pub(super) fn evaluate_response_with_findings(
    status: u16,
    body: &str,
    headers: &BTreeMap<String, String>,
    duration_ms: u64,
    directives: &Directives,
    captures: &mut BTreeMap<String, String>,
    known_values: &mut Findings,
) -> (Vec<AssertionResult>, Option<String>, Vec<ContextualFinding>) {
    let mut local = known_values.same_rules();
    if let Some((_, content_type)) = super::stream::stream_format(headers) {
        collect_response_credentials("", headers, &mut local);
        super::stream::collect_stream_credentials(body, content_type, &mut local);
    } else {
        collect_response_credentials(body, headers, &mut local);
    }
    let contextual = local.contextual().to_vec();
    known_values.merge(&local);
    // A parsed body takes many times the memory of its text.
    let reads_json = directives.assertions.iter().any(Assertion::reads_json)
        || (directives.captures.iter()).any(|c| matches!(c.source, CaptureSource::Jsonpath(_)));
    let json: Result<Value, _> = if reads_json {
        serde_json::from_str(body)
    } else {
        Ok(Value::Null)
    };
    let mut assertions = evaluate_assertions(
        status,
        body,
        json.as_ref().ok(),
        headers,
        duration_ms,
        &directives.assertions,
    );
    hide_contextual_actuals(
        &mut assertions,
        &directives.assertions,
        json.as_ref().ok(),
        &contextual,
    );

    let capture_error = store_captures(directives, captures, known_values, |capture| {
        evaluate_capture(status, body, &json, headers, capture)
    });
    (assertions, capture_error, contextual)
}

/// Evaluate captures in order, stopping at the first error, which is returned.
fn store_captures(
    directives: &Directives,
    captures: &mut BTreeMap<String, String>,
    known_values: &mut Findings,
    evaluate: impl Fn(&Capture) -> Result<String, String>,
) -> Option<String> {
    for capture in &directives.captures {
        match evaluate(capture) {
            Ok(value) => {
                if !value.is_empty() {
                    known_values.add_certain(value.clone(), format!("capture:{}", capture.name));
                }
                captures.insert(capture.name.clone(), value);
            }
            Err(err) => return Some(format!("capture `{}` failed: {err}", capture.name)),
        }
    }
    None
}

/// Like [`evaluate_response`], for a WebSocket exchange whose steps all succeeded: each assertion
/// and capture reads the message it names.
#[allow(clippy::too_many_arguments)]
pub(super) fn evaluate_exchange(
    status: u16,
    headers: &BTreeMap<String, String>,
    duration_ms: u64,
    directives: &Directives,
    exchange: &WebSocketResult,
    header_contextual: &[ContextualFinding],
    message_contextual: &BTreeMap<usize, Vec<ContextualFinding>>,
    captures: &mut BTreeMap<String, String>,
    known_values: &mut Findings,
) -> (Vec<AssertionResult>, Option<String>) {
    // The parser made sure that a step names every message, and all steps succeeded.
    let text = |message: &Option<String>| {
        let name = message.as_deref();
        name.and_then(|name| exchange.text(name))
            .unwrap_or_default()
    };
    let mut assertions = Vec::new();
    for assertion in &directives.assertions {
        let body = text(&assertion.message);
        let json: Option<Value> = serde_json::from_str(body).ok();
        let one = std::slice::from_ref(assertion);
        let mut results =
            evaluate_assertions(status, body, json.as_ref(), headers, duration_ms, one);
        let contextual = if matches!(
            assertion.target,
            AssertTarget::Header { .. } | AssertTarget::HeaderMatches { .. }
        ) || assertion.message.is_none()
        {
            header_contextual
        } else {
            assertion
                .message
                .as_deref()
                .and_then(|name| {
                    exchange
                        .messages
                        .iter()
                        .find(|message| message.name.as_deref() == Some(name))
                })
                .and_then(|message| message_contextual.get(&message.index))
                .map_or(&[][..], Vec::as_slice)
        };
        hide_contextual_actuals(&mut results, one, json.as_ref(), contextual);
        assertions.extend(results);
    }
    let capture_error = store_captures(directives, captures, known_values, |capture| {
        let body = text(&capture.message);
        evaluate_capture(status, body, &serde_json::from_str(body), headers, capture)
    });
    (assertions, capture_error)
}

pub fn evaluate_assertions(
    status: u16,
    body: &str,
    json: Option<&Value>,
    headers: &BTreeMap<String, String>,
    duration_ms: u64,
    assertions: &[Assertion],
) -> Vec<AssertionResult> {
    let match_actual = |passed: bool| if passed { "match" } else { "no match" }.to_string();
    assertions
        .iter()
        .map(|assertion| {
            let (passed, actual) = match &assertion.target {
                AssertTarget::Status { op, code } => {
                    (op.accepts(status.cmp(code)), status.to_string())
                }
                AssertTarget::StatusClass { op, class } => {
                    (op.accepts((status / 100).cmp(class)), status.to_string())
                }
                AssertTarget::Jsonpath { expr, op, literal } => {
                    let Some(json) = json else {
                        return AssertionResult {
                            expr: assertion.expr.clone(),
                            passed: false,
                            actual: "not JSON".to_string(),
                            expected: None,
                        };
                    };
                    let Some(value) = query_first(json, expr) else {
                        return AssertionResult {
                            expr: assertion.expr.clone(),
                            passed: false,
                            actual: "<missing>".to_string(),
                            expected: None,
                        };
                    };
                    let actual = render_json_value(value);
                    let passed = match op {
                        JsonOp::Eq => actual == *literal,
                        JsonOp::Ne => actual != *literal,
                        JsonOp::Contains => actual.contains(literal),
                    };
                    (passed, actual)
                }
                AssertTarget::JsonpathMatches { expr, regex } => {
                    let Some(json) = json else {
                        return AssertionResult {
                            expr: assertion.expr.clone(),
                            passed: false,
                            actual: "not JSON".to_string(),
                            expected: None,
                        };
                    };
                    let Some(value) = query_first(json, expr) else {
                        return AssertionResult {
                            expr: assertion.expr.clone(),
                            passed: false,
                            actual: "<missing>".to_string(),
                            expected: None,
                        };
                    };
                    let passed = regex.is_match(&render_json_value(value));
                    (passed, match_actual(passed))
                }
                AssertTarget::JsonpathNumber { expr, op, number } => {
                    compare_number(json.map(|json| query_first(json, expr)), *op, number)
                }
                AssertTarget::JsonpathLength { expr, op, length } => {
                    compare_length(json.map(|json| query_first(json, expr)), *op, *length)
                }
                AssertTarget::JsonpathExists { expr } => {
                    let Some(json) = json else {
                        return AssertionResult {
                            expr: assertion.expr.clone(),
                            passed: false,
                            actual: "not JSON".to_string(),
                            expected: None,
                        };
                    };
                    match query_first(json, expr) {
                        Some(_) => (true, "present".to_string()),
                        None => (false, "<missing>".to_string()),
                    }
                }
                AssertTarget::JsonpathType { expr, expected } => {
                    let Some(json) = json else {
                        return AssertionResult {
                            expr: assertion.expr.clone(),
                            passed: false,
                            actual: "not JSON".to_string(),
                            expected: None,
                        };
                    };
                    let Some(value) = query_first(json, expr) else {
                        return AssertionResult {
                            expr: assertion.expr.clone(),
                            passed: false,
                            actual: "<missing>".to_string(),
                            expected: None,
                        };
                    };
                    let actual_type = JsonType::of(value);
                    (actual_type == *expected, actual_type.as_str().to_string())
                }
                AssertTarget::Schema { schema } => {
                    let Some(json) = json else {
                        return AssertionResult {
                            expr: assertion.expr.clone(),
                            passed: false,
                            actual: "not JSON".to_string(),
                            expected: None,
                        };
                    };
                    let errors = crate::jsonschema::validate(schema, json);
                    if errors.is_empty() {
                        (true, "valid".to_string())
                    } else {
                        (false, errors.join("; "))
                    }
                }
                AssertTarget::Header { name, op, literal } => {
                    let Some(actual) = header_value(headers, name) else {
                        return AssertionResult {
                            expr: assertion.expr.clone(),
                            passed: false,
                            actual: "<missing>".to_string(),
                            expected: None,
                        };
                    };
                    let passed = match op {
                        JsonOp::Eq => actual == *literal,
                        JsonOp::Ne => actual != *literal,
                        JsonOp::Contains => actual.contains(literal),
                    };
                    (passed, actual)
                }
                AssertTarget::HeaderMatches { name, regex } => {
                    let Some(value) = header_value(headers, name) else {
                        return AssertionResult {
                            expr: assertion.expr.clone(),
                            passed: false,
                            actual: "<missing>".to_string(),
                            expected: None,
                        };
                    };
                    let passed = regex.is_match(&value);
                    (passed, match_actual(passed))
                }
                AssertTarget::BodyContains { literal } => {
                    let passed = body.contains(literal);
                    (passed, match_actual(passed))
                }
                AssertTarget::BodyMatches { regex } => {
                    let passed = regex.is_match(body);
                    (passed, match_actual(passed))
                }
                AssertTarget::Duration { op, ms } => {
                    (op.accepts(duration_ms.cmp(ms)), format!("{duration_ms}ms"))
                }
                // `resolve_assertions` replaces these before anything is sent.
                AssertTarget::Template { .. } => (false, "not resolved".to_string()),
            };
            AssertionResult {
                expr: assertion.expr.clone(),
                passed,
                actual,
                expected: None,
            }
        })
        .zip(assertions)
        .map(|(mut result, assertion)| {
            if !result.passed {
                result.expected.clone_from(&assertion.expected);
            }
            result
        })
        .collect()
}

/// `found` is `None` for a non-JSON body and `Some(None)` for a path that matched nothing.
fn compare_number(found: Option<Option<&Value>>, op: CmpOp, expected: &Number) -> (bool, String) {
    match found {
        None => (false, "not JSON".to_string()),
        Some(None) => (false, "<missing>".to_string()),
        Some(Some(Value::Number(actual))) => {
            // Integers compare exactly; anything else as doubles.
            let ordering = match (actual.as_i128(), expected.as_i128()) {
                (Some(actual), Some(expected)) => Some(actual.cmp(&expected)),
                _ => actual
                    .as_f64()
                    .zip(expected.as_f64())
                    .and_then(|(actual, expected)| actual.partial_cmp(&expected)),
            };
            (
                ordering.is_some_and(|ordering| op.accepts(ordering)),
                actual.to_string(),
            )
        }
        Some(Some(other)) => (
            false,
            format!("not a number ({})", JsonType::of(other).as_str()),
        ),
    }
}

fn compare_length(found: Option<Option<&Value>>, op: CmpOp, expected: u64) -> (bool, String) {
    let length = match found {
        None => return (false, "not JSON".to_string()),
        Some(None) => return (false, "<missing>".to_string()),
        Some(Some(Value::Array(items))) => items.len(),
        Some(Some(Value::Object(fields))) => fields.len(),
        Some(Some(Value::String(text))) => text.chars().count(),
        Some(Some(other)) => {
            return (
                false,
                format!("no length ({})", JsonType::of(other).as_str()),
            );
        }
    };
    (
        op.accepts((length as u64).cmp(&expected)),
        length.to_string(),
    )
}

fn evaluate_capture(
    status: u16,
    body: &str,
    json: &Result<Value, serde_json::Error>,
    headers: &BTreeMap<String, String>,
    capture: &Capture,
) -> Result<String, String> {
    match &capture.source {
        CaptureSource::Status => Ok(status.to_string()),
        CaptureSource::BodyRegex(regex) => {
            let caps = regex
                .regex()
                .captures(body)
                .ok_or_else(|| format!("body regex `{}` matched nothing", regex.pattern()))?;
            if regex.regex().captures_len() > 1 {
                caps.get(1).map(|m| m.as_str().to_string()).ok_or_else(|| {
                    format!(
                        "body regex `{}` capture group 1 did not participate",
                        regex.pattern()
                    )
                })
            } else {
                Ok(caps[0].to_string())
            }
        }
        CaptureSource::Jsonpath(expr) => {
            let json = json
                .as_ref()
                .map_err(|_| "response body is not JSON".to_string())?;
            let value = query_first(json, expr)
                .ok_or_else(|| format!("jsonpath `{expr}` matched nothing"))?;
            Ok(render_json_value(value))
        }
        CaptureSource::Header(name) => {
            header_value(headers, name).ok_or_else(|| format!("header `{name}` not found"))
        }
    }
}

fn header_value(headers: &BTreeMap<String, String>, name: &str) -> Option<String> {
    let mut values = headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str());
    let first = values.next()?;
    let mut joined = first.to_string();
    for value in values {
        joined.push_str(", ");
        joined.push_str(value);
    }
    Some(joined)
}

pub fn render_json_value(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => serde_json::to_string(other).unwrap_or_else(|_| other.to_string()),
    }
}

fn query_first<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    value.query(path).ok()?.into_iter().next()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_str;

    #[test]
    fn status_assertions_and_actual() {
        let src = "\
# @assert status == 200
# @assert status != 404
# @assert status == 404
GET https://x/ping
";
        let file = parse_str("t.http", src).unwrap();
        let d = &file.requests[0].directives;
        let results = evaluate_assertions(200, "", None, &BTreeMap::new(), 0, &d.assertions);
        assert_eq!(results.len(), 3);
        assert!(results[0].passed);
        assert_eq!(results[0].actual, "200");
        assert!(results[1].passed);
        assert!(!results[2].passed);
        assert_eq!(results[2].expr, "status == 404");
        assert_eq!(results[2].actual, "200");
    }

    /// Evaluate one assertion against `body`, returning `(passed, actual)`.
    fn check(expr: &str, status: u16, body: &str) -> (bool, String) {
        let src = format!("# @assert {expr}\nGET https://x/x\n");
        let file = parse_str("t.http", &src).unwrap_or_else(|err| panic!("{expr}: {err}"));
        let json: Option<Value> = serde_json::from_str(body).ok();
        let result = evaluate_assertions(
            status,
            body,
            json.as_ref(),
            &BTreeMap::new(),
            0,
            &file.requests[0].directives.assertions,
        )
        .remove(0);
        (result.passed, result.actual)
    }

    #[test]
    fn status_ranges_and_classes_evaluate() {
        for (expr, status, passed) in [
            ("status < 300", 299, true),
            ("status < 300", 300, false),
            ("status <= 300", 300, true),
            ("status <= 300", 301, false),
            ("status > 300", 301, true),
            ("status > 300", 300, false),
            ("status >= 300", 300, true),
            ("status >= 300", 299, false),
            ("status == 2xx", 200, true),
            ("status == 2xx", 299, true),
            ("status == 2xx", 199, false),
            ("status == 2xx", 300, false),
            ("status != 5xx", 499, true),
            ("status != 5xx", 500, false),
            ("status != 5xx", 599, false),
        ] {
            assert_eq!(
                check(expr, status, ""),
                (passed, status.to_string()),
                "{expr} with {status}"
            );
        }
    }

    #[test]
    fn jsonpath_numbers_compare_numerically() {
        let body = r#"{"n":10,"f":2.5,"neg":-3,"max":18446744073709551615,"big":9007199254740993}"#;
        for (expr, passed, actual) in [
            // As text, "10" sorts before "9".
            ("$.n > 9", true, "10"),
            ("$.n < 9", false, "10"),
            ("$.n < 10", false, "10"),
            ("$.n <= 10", true, "10"),
            ("$.n > 10", false, "10"),
            ("$.n >= 10", true, "10"),
            ("$.n >= 10.0", true, "10"),
            ("$.n < 1e2", true, "10"),
            ("$.f > 2", true, "2.5"),
            ("$.f < 2.49", false, "2.5"),
            ("$.neg < -2", true, "-3"),
            ("$.neg > 0", false, "-3"),
            // Exact above 2^53, where doubles would call these equal.
            ("$.big > 9007199254740992", true, "9007199254740993"),
            ("$.max > -1", true, "18446744073709551615"),
            ("$.max > 18446744073709551614", true, "18446744073709551615"),
        ] {
            assert_eq!(
                check(&format!("jsonpath {expr}"), 200, body),
                (passed, actual.to_string()),
                "{expr}"
            );
        }
    }

    #[test]
    fn jsonpath_length_counts_items_characters_and_keys() {
        let body = r#"{"arr":[1,2,3],"none":[],"str":"h\u00e9llo","obj":{"a":1,"b":2}}"#;
        for (expr, passed, actual) in [
            ("$.arr length == 3", true, "3"),
            ("$.arr length != 3", false, "3"),
            ("$.arr length > 2", true, "3"),
            ("$.arr length > 3", false, "3"),
            ("$.arr length >= 3", true, "3"),
            ("$.arr length < 3", false, "3"),
            ("$.arr length <= 3", true, "3"),
            ("$.none length == 0", true, "0"),
            ("$.none length > 0", false, "0"),
            ("$.str length == 5", true, "5"),
            ("$.obj length == 2", true, "2"),
        ] {
            assert_eq!(
                check(&format!("jsonpath {expr}"), 200, body),
                (passed, actual.to_string()),
                "{expr}"
            );
        }
    }

    #[test]
    fn numeric_assertions_never_pass_without_a_usable_value() {
        let body = r#"{"str":"10","flag":true,"nil":null,"arr":[10],"obj":{"n":10},"n":10}"#;
        for op in ["<", "<=", ">", ">="] {
            for (path, actual) in [
                ("$.str", "not a number (string)"),
                ("$.flag", "not a number (boolean)"),
                ("$.nil", "not a number (null)"),
                ("$.arr", "not a number (array)"),
                ("$.obj", "not a number (object)"),
                ("$.missing", "<missing>"),
            ] {
                assert_eq!(
                    check(&format!("jsonpath {path} {op} 10"), 200, body),
                    (false, actual.to_string()),
                    "{path} {op}"
                );
            }
            assert_eq!(
                check(&format!("jsonpath $.n {op} 10"), 200, "<html>"),
                (false, "not JSON".to_string())
            );
        }
        for op in ["==", "!=", "<", "<=", ">", ">="] {
            for (path, actual) in [
                ("$.n", "no length (number)"),
                ("$.flag", "no length (boolean)"),
                ("$.nil", "no length (null)"),
                ("$.missing", "<missing>"),
            ] {
                assert_eq!(
                    check(&format!("jsonpath {path} length {op} 1"), 200, body),
                    (false, actual.to_string()),
                    "{path} {op}"
                );
            }
            assert_eq!(
                check(&format!("jsonpath $.arr length {op} 1"), 200, ""),
                (false, "not JSON".to_string())
            );
        }
    }

    #[test]
    fn filters_containing_operators_evaluate() {
        let body = r#"{"items":[{"n":2,"name":"a > b"},{"n":7,"name":"x ] y"}],"k > 1":[1,2]}"#;
        for (expr, passed, actual) in [
            ("$.items[?(@.n > 3)].n > 6", true, "7"),
            ("$.items[?(@.n < 3)].n >= 3", false, "2"),
            ("$.items[?(@.name == 'a > b')].n == 2", true, "2"),
            ("$.items[?(@.name == 'x ] y')].n != 7", false, "7"),
            ("$['k > 1'] length == 2", true, "2"),
        ] {
            assert_eq!(
                check(&format!("jsonpath {expr}"), 200, body),
                (passed, actual.to_string()),
                "{expr}"
            );
        }
    }

    #[test]
    fn jsonpath_assertions_and_rendering() {
        let src = "\
# @assert jsonpath $.data[0].id == u1
# @assert jsonpath $.data[0].id != u2
# @assert jsonpath $.data[0].id contains u
# @assert jsonpath $.data[0].id contains z
# @assert jsonpath $.data[0].n == 5
# @assert jsonpath $.data[0].b == true
# @assert jsonpath $.data[0].arr == [1,2]
# @assert jsonpath $.data[0].obj == {\"k\":\"v\"}
# @assert jsonpath $.data[0].missing == x
# @assert jsonpath $.data[0].missing != x
GET https://x/x
";
        let file = parse_str("t.http", src).unwrap();
        let d = &file.requests[0].directives;
        let json: Value = serde_json::from_str(
            r#"{"data":[{"id":"u1","n":5,"b":true,"arr":[1,2],"obj":{"k":"v"}}]}"#,
        )
        .unwrap();
        let results = evaluate_assertions(200, "", Some(&json), &BTreeMap::new(), 0, &d.assertions);
        let checks: Vec<bool> = results.iter().map(|r| r.passed).collect();
        assert_eq!(
            checks,
            vec![
                true, true, true, false, true, true, true, true, false, false
            ]
        );
        assert_eq!(results[0].actual, "u1");
        assert_eq!(results[2].actual, "u1");
        assert_eq!(results[4].actual, "5");
        assert_eq!(results[5].actual, "true");
        assert_eq!(results[6].actual, "[1,2]");
        assert_eq!(results[7].actual, "{\"k\":\"v\"}");
        assert_eq!(results[8].actual, "<missing>");
        assert_eq!(results[9].actual, "<missing>");
    }

    #[test]
    fn exists_type_and_schema_assertions_evaluate() {
        let src = r#"# @assert jsonpath $.nil exists
# @assert jsonpath $.str type string
# @assert jsonpath $.num type number
# @assert jsonpath $.flag type boolean
# @assert jsonpath $.arr type array
# @assert jsonpath $.obj type object
# @assert jsonpath $.nil type null
# @assert jsonpath $.missing exists
# @assert jsonpath $.str type number
# @assert jsonpath $.missing type string
# @assert schema {"type":"object","required":["missing"],"properties":{"str":{"type":"number"}}}
GET https://x/x
"#;
        let file = parse_str("t.http", src).unwrap();
        let d = &file.requests[0].directives;
        let json: Value = serde_json::from_str(
            r#"{"str":"top-secret","num":5,"flag":true,"arr":[1],"obj":{"id":"u1"},"nil":null}"#,
        )
        .unwrap();
        let results = evaluate_assertions(200, "", Some(&json), &BTreeMap::new(), 0, &d.assertions);
        let checks: Vec<bool> = results.iter().map(|r| r.passed).collect();
        assert_eq!(
            checks,
            vec![
                true, true, true, true, true, true, true, false, false, false, false
            ]
        );
        assert_eq!(results[0].actual, "present");
        assert_eq!(results[1].actual, "string");
        assert_eq!(results[6].actual, "null");
        assert_eq!(results[7].actual, "<missing>");
        assert_eq!(results[8].actual, "string");
        assert_eq!(results[9].actual, "<missing>");
        assert!(
            results[10]
                .actual
                .contains("$.str: expected number, got string")
        );
        assert!(
            results[10]
                .actual
                .contains("$.missing: required property is missing")
        );
        assert!(!results[10].actual.contains("top-secret"));
        let missing_json =
            evaluate_assertions(200, "", None, &BTreeMap::new(), 0, &d.assertions[..1]);
        assert!(!missing_json[0].passed);
        assert_eq!(missing_json[0].actual, "not JSON");
    }

    #[test]
    fn non_json_body_status_still_works_jsonpath_fails() {
        let src = "\
# @assert status == 200
# @assert jsonpath $.x != y
# @assert jsonpath $.x contains nothing
GET https://x/x
";
        let file = parse_str("t.http", src).unwrap();
        let d = &file.requests[0].directives;
        let results = evaluate_assertions(200, "", None, &BTreeMap::new(), 0, &d.assertions);
        assert!(results[0].passed);
        assert!(!results[1].passed);
        assert_eq!(results[1].actual, "not JSON");
        assert!(!results[2].passed);
        assert_eq!(results[2].actual, "not JSON");
    }

    #[test]
    fn captures_render_scalars_and_composites() {
        let src = "\
# @capture token = jsonpath $.token
# @capture num = jsonpath $.num
# @capture flag = jsonpath $.flag
# @capture arr = jsonpath $.arr
# @capture obj = jsonpath $.obj
# @capture nested = jsonpath $.nested.x
GET https://x/x
";
        let file = parse_str("t.http", src).unwrap();
        let d = &file.requests[0].directives;
        let mut captures = BTreeMap::new();
        let mut known = Findings::new();
        let body = r#"{"token":"abc","num":42,"flag":false,"arr":[1,2],"obj":{"k":"v"},"nested":{"x":"y"}}"#;
        let (assertions, err) =
            evaluate_response(200, body, &BTreeMap::new(), 0, d, &mut captures, &mut known);
        assert!(assertions.is_empty());
        assert_eq!(err, None);
        assert_eq!(captures.get("token").unwrap(), "abc");
        assert_eq!(captures.get("num").unwrap(), "42");
        assert_eq!(captures.get("flag").unwrap(), "false");
        assert_eq!(captures.get("arr").unwrap(), "[1,2]");
        assert_eq!(captures.get("obj").unwrap(), "{\"k\":\"v\"}");
        assert_eq!(captures.get("nested").unwrap(), "y");
        assert!(known.contains("abc"));
        assert!(known.contains("[1,2]"));
    }

    #[test]
    fn contextual_actual_hiding_is_linear_on_large_parent_assertion() {
        let mut body = String::from("{\"big\":[");
        for index in 0..15_000 {
            if index > 0 {
                body.push(',');
            }
            body.push_str("{\"a\":1}");
        }
        body.push_str("],\"items\":[");
        for index in 0..15_000 {
            if index > 0 {
                body.push(',');
            }
            body.push_str("{\"password\":1}");
        }
        body.push_str("]}");
        let src = "# @assert jsonpath $.big == nope\nGET https://x/x\n";
        let file = parse_str("t.http", src).unwrap();
        let d = &file.requests[0].directives;
        let start = std::time::Instant::now();
        let mut captures = BTreeMap::new();
        let mut known = Findings::new();
        let (assertions, error) = evaluate_response(
            200,
            &body,
            &BTreeMap::new(),
            0,
            d,
            &mut captures,
            &mut known,
        );
        assert_eq!(error, None);
        assert!(!assertions[0].passed);
        assert_ne!(assertions[0].actual, "***");
        assert!(
            start.elapsed() < std::time::Duration::from_secs(10),
            "actual hiding took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn capture_after_failed_assert_still_runs() {
        let src = "\
# @assert status == 500
# @capture token = jsonpath $.token
GET https://x/x
";
        let file = parse_str("t.http", src).unwrap();
        let d = &file.requests[0].directives;
        let mut captures = BTreeMap::new();
        let mut known = Findings::new();
        let (assertions, err) = evaluate_response(
            200,
            r#"{"token":"abc"}"#,
            &BTreeMap::new(),
            0,
            d,
            &mut captures,
            &mut known,
        );
        assert!(!assertions[0].passed);
        assert_eq!(err, None);
        assert_eq!(captures.get("token").unwrap(), "abc");
    }

    #[test]
    fn capture_failure_stops_later_captures_keeps_earlier() {
        let src = "\
# @capture first = jsonpath $.a
# @capture second = jsonpath $.missing
# @capture third = jsonpath $.b
GET https://x/x
";
        let file = parse_str("t.http", src).unwrap();
        let d = &file.requests[0].directives;
        let mut captures = BTreeMap::new();
        let mut known = Findings::new();
        let (_, err) = evaluate_response(
            200,
            r#"{"a":"one","b":"two"}"#,
            &BTreeMap::new(),
            0,
            d,
            &mut captures,
            &mut known,
        );
        let err = err.unwrap();
        assert!(err.contains("capture `second` failed"));
        assert!(err.contains("matched nothing"));
        assert_eq!(captures.get("first").unwrap(), "one");
        assert!(!captures.contains_key("second"));
        assert!(!captures.contains_key("third"));

        // Non-JSON body fails capture too.
        let mut captures = BTreeMap::new();
        let mut known = Findings::new();
        let (_, err) = evaluate_response(
            200,
            "not json",
            &BTreeMap::new(),
            0,
            d,
            &mut captures,
            &mut known,
        );
        assert!(err.unwrap().contains("response body is not JSON"));
    }

    #[test]
    fn header_assertions_case_insensitive_and_duplicate_join() {
        let src = "\
# @assert header X-Dup == \"one, two\"
# @assert header x-token != other
# @assert header X-Token contains hdr
# @assert header X-Missing == x
# @assert header X-Missing != x
GET https://x/x
";
        let file = parse_str("t.http", src).unwrap();
        let d = &file.requests[0].directives;
        let headers = BTreeMap::from([
            ("x-dup".to_string(), "one, two".to_string()),
            ("x-token".to_string(), "hdr-abc".to_string()),
        ]);
        let results = evaluate_assertions(200, "", None, &headers, 0, &d.assertions);
        let checks: Vec<bool> = results.iter().map(|r| r.passed).collect();
        assert_eq!(checks, vec![true, true, true, false, false]);
        assert_eq!(results[0].actual, "one, two");
        assert_eq!(results[3].actual, "<missing>");
        assert_eq!(results[4].actual, "<missing>");

        let duplicate_keys = BTreeMap::from([
            ("X-Dup".to_string(), "one".to_string()),
            ("x-dup".to_string(), "two".to_string()),
        ]);
        let results = evaluate_assertions(
            200,
            "",
            None,
            &duplicate_keys,
            0,
            &[d.assertions[0].clone()],
        );
        assert!(results[0].passed);
        assert_eq!(results[0].actual, "one, two");
    }

    #[test]
    fn header_captures_work_without_json_and_failure_stops_later() {
        let src = "\
# @assert header X-Token contains hdr
# @capture first = header X-Token
# @capture second = header X-Missing
# @capture third = header X-Dup
GET https://x/x
";
        let file = parse_str("t.http", src).unwrap();
        let d = &file.requests[0].directives;
        let headers = BTreeMap::from([
            ("x-token".to_string(), "hdr-abc".to_string()),
            ("x-dup".to_string(), "one, two".to_string()),
        ]);
        let mut captures = BTreeMap::new();
        let mut known = Findings::new();
        let (assertions, err) =
            evaluate_response(200, "not json", &headers, 0, d, &mut captures, &mut known);
        assert!(assertions[0].passed);
        let err = err.unwrap();
        assert!(err.contains("capture `second` failed"), "{err}");
        assert!(err.contains("header `X-Missing` not found"), "{err}");
        assert_eq!(captures.get("first").unwrap(), "hdr-abc");
        assert!(!captures.contains_key("second"));
        assert!(!captures.contains_key("third"));
        assert!(known.contains("hdr-abc"));
    }

    #[test]
    fn status_and_body_regex_captures_work_without_json() {
        let src = "\
# @capture code = status
# @capture full = body regex token=[^;]+
# @capture group = body regex token=([^;]+)
# @capture first = body regex (token)=([^;]+)
GET https://x/x
";
        let file = parse_str("t.http", src).unwrap();
        let d = &file.requests[0].directives;
        let mut captures = BTreeMap::new();
        let mut known = Findings::new();
        let (assertions, err) = evaluate_response(
            201,
            "token=abc-123; other=zzz",
            &BTreeMap::new(),
            0,
            d,
            &mut captures,
            &mut known,
        );
        assert!(assertions.is_empty());
        assert_eq!(err, None);
        assert_eq!(captures.get("code").unwrap(), "201");
        assert_eq!(captures.get("full").unwrap(), "token=abc-123");
        assert_eq!(captures.get("group").unwrap(), "abc-123");
        assert_eq!(captures.get("first").unwrap(), "token");
        for value in ["201", "token=abc-123", "abc-123", "token"] {
            assert!(known.contains(value), "missing known value {value}");
        }
    }

    #[test]
    fn body_regex_capture_errors_stop_later_captures_without_body_leak() {
        let src = "\
# @capture first = status
# @capture second = body regex ^absent$
# @capture third = status
GET https://x/x
";
        let file = parse_str("t.http", src).unwrap();
        let d = &file.requests[0].directives;
        let mut captures = BTreeMap::new();
        let mut known = Findings::new();
        let body = "other=SECRET_BODY_1234";
        let (_, err) =
            evaluate_response(200, body, &BTreeMap::new(), 0, d, &mut captures, &mut known);
        let err = err.unwrap();
        assert!(err.contains("capture `second` failed"), "{err}");
        assert!(err.contains("matched nothing"), "{err}");
        assert!(!err.contains("SECRET_BODY_1234"), "{err}");
        assert_eq!(captures.get("first").unwrap(), "200");
        assert!(!captures.contains_key("second"));
        assert!(!captures.contains_key("third"));

        let src = "\
# @capture first = status
# @capture second = body regex (never)|line
# @capture third = status
GET https://x/x
";
        let file = parse_str("t.http", src).unwrap();
        let d = &file.requests[0].directives;
        let mut captures = BTreeMap::new();
        let mut known = Findings::new();
        let body = "line=SECRET_BODY_5678";
        let (_, err) =
            evaluate_response(200, body, &BTreeMap::new(), 0, d, &mut captures, &mut known);
        let err = err.unwrap();
        assert!(err.contains("capture `second` failed"), "{err}");
        assert!(err.contains("capture group 1 did not participate"), "{err}");
        assert!(!err.contains("SECRET_BODY_5678"), "{err}");
        assert_eq!(captures.get("first").unwrap(), "200");
        assert!(!captures.contains_key("second"));
        assert!(!captures.contains_key("third"));
    }

    #[test]
    fn body_and_matches_assertions_render_match_actuals() {
        let src = r#"
# @assert body contains "id":"u1"
# @assert body contains absent
# @assert body matches ^\{"data":\[\{"id":"u[0-9]"\}\]\}$
# @assert body matches ^nope
# @assert jsonpath $.data[0].id matches ^u[0-9]$
# @assert jsonpath $.data[0].id matches ^x
# @assert jsonpath $.data[0].id matches ^u1-ish$
# @assert header X-Dup matches ^one, two$
# @assert header X-Dup matches ^one$
# @assert header X-Missing matches .
GET https://x/x
"#;
        let file = parse_str("t.http", src).unwrap();
        let d = &file.requests[0].directives;
        let json: Value = serde_json::from_str(r#"{"data":[{"id":"u1"}]}"#).unwrap();
        let body = r#"{"data":[{"id":"u1"}]}"#;
        let headers = BTreeMap::from([("x-dup".to_string(), "one, two".to_string())]);
        let results = evaluate_assertions(200, body, Some(&json), &headers, 0, &d.assertions);
        let checks: Vec<bool> = results.iter().map(|r| r.passed).collect();
        assert_eq!(
            checks,
            vec![
                true, false, true, false, true, false, false, true, false, false
            ]
        );
        for index in [0, 2, 4, 7] {
            assert_eq!(results[index].actual, "match", "assertion {index}");
        }
        for index in [1, 3, 5, 6, 8] {
            assert_eq!(results[index].actual, "no match", "assertion {index}");
        }
        assert_eq!(results[9].actual, "<missing>");

        let results = evaluate_assertions(
            200,
            "not json",
            None,
            &BTreeMap::new(),
            0,
            &[d.assertions[4].clone(), d.assertions[5].clone()],
        );
        assert!(!results[0].passed);
        assert_eq!(results[0].actual, "not JSON");
        assert_eq!(results[1].actual, "not JSON");
    }

    #[test]
    fn jsonpath_matches_uses_scalar_rendering_and_missing_actual() {
        let src = "\
# @assert jsonpath $.n matches ^5$
# @assert jsonpath $.b matches ^true$
# @assert jsonpath $.arr matches ^\\[1,2\\]$
# @assert jsonpath $.missing matches .
GET https://x/x
";
        let file = parse_str("t.http", src).unwrap();
        let d = &file.requests[0].directives;
        let json: Value = serde_json::from_str(r#"{"n":5,"b":true,"arr":[1,2]}"#).unwrap();
        let results = evaluate_assertions(200, "", Some(&json), &BTreeMap::new(), 0, &d.assertions);
        assert!(results[0].passed);
        assert!(results[1].passed);
        assert!(results[2].passed);
        assert!(!results[3].passed);
        assert_eq!(results[3].actual, "<missing>");
    }

    #[test]
    fn duration_assertions_compare_all_operators_and_report_ms() {
        let src = "\
# @assert duration < 43
# @assert duration < 42
# @assert duration <= 42
# @assert duration <= 41
# @assert duration > 41
# @assert duration > 42
# @assert duration >= 42
# @assert duration >= 43
GET https://x/x
";
        let file = parse_str("t.http", src).unwrap();
        let d = &file.requests[0].directives;
        let results = evaluate_assertions(200, "", None, &BTreeMap::new(), 42, &d.assertions);
        let checks: Vec<bool> = results.iter().map(|r| r.passed).collect();
        assert_eq!(
            checks,
            vec![true, false, true, false, true, false, true, false]
        );
        assert!(results.iter().all(|r| r.actual == "42ms"));

        let mut captures = BTreeMap::new();
        let mut known = Findings::new();
        let (results, err) = evaluate_response(
            200,
            "ok",
            &BTreeMap::new(),
            42,
            d,
            &mut captures,
            &mut known,
        );
        assert_eq!(err, None);
        assert!(results[2].passed);
        assert_eq!(results[2].actual, "42ms");
    }
}
