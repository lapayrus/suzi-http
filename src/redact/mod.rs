mod detect;
mod formats;
mod issuers;
mod keys;
mod matcher;
mod report;
mod rules;

pub use detect::{
    ContextualFinding, Finding, Findings, Location, PathStep, Strength, field_strength,
    redact_contextual_header, redact_contextual_text,
};
pub(crate) use detect::{
    partial_json_contextual, replace_contextual_json_with,
    replace_contextual_json_with_preserving_lines,
};
pub(crate) use formats::{Format, detect_format};
pub(crate) use keys::is_sensitive_key;
pub use matcher::{
    Redactor, collect_error_credentials, collect_lowercased_values, collect_request_credentials,
    collect_response_credentials, insert_cookie_value, register_file_body_bytes,
    register_sensitive_form_field, request_has_credentials,
};
pub(crate) use matcher::{is_canonical_uuid, percent_decode, query_pairs};
pub(crate) use report::RedactionLog;
pub use rules::{
    MAX_REDACTION_RULES, RawRedaction, RawRule, RedactionRules, validate_header_pattern,
    validate_jsonpath, validate_raw, validate_regex_pattern,
};
