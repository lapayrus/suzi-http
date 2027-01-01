//! Field extraction and format detection for non-JSON bodies.
//!
//! Every supported format is reduced to `(path, name, value)` fields so the same key-name
//! scorer applies to all of them. Matchers always run line-pattern fallbacks as well, so a
//! malformed document still gets scanned.

use super::matcher::percent_decode;
use super::rules::RedactionRules;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Field {
    /// Ancestor names (YAML containers, INI sections) from outermost to innermost.
    pub path: Vec<String>,
    pub name: String,
    pub value: String,
}

impl Field {
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn is_sensitive(&self) -> bool {
        self.is_sensitive_with(&RedactionRules::default())
    }

    pub(crate) fn is_sensitive_with(&self, rules: &RedactionRules) -> bool {
        let mut parent_sensitive = false;
        for ancestor in &self.path {
            parent_sensitive |= rules.is_sensitive_key(ancestor, parent_sensitive);
        }
        rules.is_sensitive_key(&self.name, parent_sensitive)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Format {
    Json,
    Ndjson,
    Form,
    Xml,
    Html,
    Yaml,
    Env,
    Ini,
    ConnectionString,
    Text,
}

pub(crate) fn format_from_content_type(value: &str) -> Option<Format> {
    let mime = value.split(';').next()?.trim().to_ascii_lowercase();
    if mime.is_empty() || mime == "text/plain" {
        return None;
    }
    if matches!(
        mime.as_str(),
        "application/x-ndjson"
            | "application/ndjson"
            | "application/jsonl"
            | "application/x-jsonl"
            | "text/ndjson"
            | "text/x-ndjson"
    ) {
        return Some(Format::Ndjson);
    }
    if matches!(mime.as_str(), "application/json" | "text/json") || mime.ends_with("+json") {
        return Some(Format::Json);
    }
    if mime == "application/x-www-form-urlencoded" {
        return Some(Format::Form);
    }
    if matches!(mime.as_str(), "text/html" | "application/xhtml+xml") {
        return Some(Format::Html);
    }
    if matches!(
        mime.as_str(),
        "application/xml" | "text/xml" | "application/x-yaml" | "application/yaml"
    ) {
        return Some(if mime.contains("yaml") {
            Format::Yaml
        } else {
            Format::Xml
        });
    }
    if mime.ends_with("+xml") {
        return Some(Format::Xml);
    }
    if matches!(mime.as_str(), "text/yaml" | "text/x-yaml") {
        return Some(Format::Yaml);
    }
    if matches!(mime.as_str(), "text/ini" | "application/ini") {
        return Some(Format::Ini);
    }
    if matches!(mime.as_str(), "text/x-env" | "application/x-env") {
        return Some(Format::Env);
    }
    None
}

pub(crate) fn detect_format(text: &str, content_type: Option<&str>) -> Format {
    if let Some(format) = content_type.and_then(format_from_content_type) {
        return format;
    }
    sniff_format(text)
}

fn sniff_format(text: &str) -> Format {
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    if trimmed.is_empty() {
        return Format::Text;
    }
    let first = trimmed.chars().next().unwrap_or('\0');
    let lines: Vec<&str> = trimmed.lines().collect();
    let first_content = lines
        .iter()
        .map(|line| strip_ini_comment(line.trim()).trim())
        .find(|line| !line.is_empty() && !line.starts_with('#') && !line.starts_with(';'));
    if first_content.is_some_and(is_ini_section) {
        return Format::Ini;
    }
    if matches!(first, '{' | '[') {
        let lines: Vec<&str> = trimmed
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect();
        if lines.len() > 1
            && lines.iter().all(|line| {
                (line.starts_with('{') && line.ends_with('}'))
                    || (line.starts_with('[') && line.ends_with(']'))
            })
        {
            return Format::Ndjson;
        }
        return Format::Json;
    }
    if first == '<' {
        if starts_ascii_case_insensitive(trimmed, "<!doctype html")
            || starts_ascii_case_insensitive(trimmed, "<html")
            || contains_ascii_case_insensitive(trimmed, "<input")
            || contains_ascii_case_insensitive(trimmed, "<meta")
            || contains_ascii_case_insensitive(trimmed, "<form")
            || contains_ascii_case_insensitive(trimmed, "<textarea")
            || contains_ascii_case_insensitive(trimmed, "<select")
            || contains_ascii_case_insensitive(trimmed, "<body")
        {
            return Format::Html;
        }
        return Format::Xml;
    }
    if looks_like_connection_string(trimmed) {
        return Format::ConnectionString;
    }
    if looks_like_form(trimmed) {
        return Format::Form;
    }
    if looks_like_env(&lines) {
        return Format::Env;
    }
    if lines.iter().any(|line| {
        let content = strip_list_marker(line.trim());
        split_colon_pair(content).is_some()
    }) {
        return Format::Yaml;
    }
    Format::Text
}

fn starts_ascii_case_insensitive(text: &str, prefix: &str) -> bool {
    text.len() >= prefix.len()
        && text.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

fn contains_ascii_case_insensitive(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let needle = needle.as_bytes();
    haystack
        .as_bytes()
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

/// Strip an INI comment (`;` or `#`) when it starts a line or follows whitespace.
fn strip_ini_comment(raw: &str) -> &str {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut previous_whitespace = true;
    for (index, ch) in raw.char_indices() {
        if let Some(current) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' && current == '"' {
                escaped = true;
            } else if ch == current {
                quote = None;
            }
            previous_whitespace = false;
            continue;
        }
        match ch {
            '"' | '\'' => {
                quote = Some(ch);
                previous_whitespace = false;
            }
            ';' | '#' if previous_whitespace => return &raw[..index],
            ch => previous_whitespace = ch.is_whitespace(),
        }
    }
    raw
}

fn is_ini_section(line: &str) -> bool {
    if line.len() <= 2 || !line.starts_with('[') || !line.ends_with(']') {
        return false;
    }
    let inner = line[1..line.len() - 1].trim();
    !inner.is_empty()
        && inner
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | ' ' | '/' | ':'))
}

fn looks_like_connection_string(text: &str) -> bool {
    if !text.contains(';') {
        return false;
    }
    let segments: Vec<&str> = split_quoted(text, ';')
        .into_iter()
        .map(str::trim)
        .filter(|segment| !segment.is_empty())
        .collect();
    segments.len() >= 2
        && segments.iter().all(|segment| {
            segment
                .split_once('=')
                .is_some_and(|(key, value)| valid_plain_key(key.trim()) && !value.trim().is_empty())
        })
}

fn looks_like_form(text: &str) -> bool {
    let trimmed = text.trim();
    let trimmed = trimmed.strip_prefix('?').unwrap_or(trimmed);
    if text.contains('&') {
        let pairs = trimmed
            .split('&')
            .filter(|pair| !pair.trim().is_empty())
            .collect::<Vec<_>>();
        return pairs.len() >= 2
            && pairs
                .iter()
                .all(|pair| pair.split_once('=').is_some_and(|(key, _)| !key.is_empty()));
    }
    false
}

fn looks_like_env(lines: &[&str]) -> bool {
    let mut assignments = 0usize;
    for line in lines.iter().map(|line| line.trim()) {
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line).trim_start();
        if line
            .split_once('=')
            .is_some_and(|(key, value)| valid_env_key(key.trim()) && !value.trim().is_empty())
        {
            assignments += 1;
        } else if split_colon_pair(strip_list_marker(line)).is_some() {
            return false;
        }
    }
    assignments > 0
}

fn valid_env_key(key: &str) -> bool {
    !key.is_empty()
        && key
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '-'))
}

fn valid_plain_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 128
        && key.chars().any(|ch| ch.is_ascii_alphanumeric())
        && key
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | ' '))
}

fn strip_list_marker(line: &str) -> &str {
    if let Some(rest) = line.strip_prefix('-')
        && (rest.is_empty() || rest.starts_with(char::is_whitespace))
    {
        return rest.trim_start();
    }
    line
}

fn split_quoted(text: &str, separator: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (index, ch) in text.char_indices() {
        if let Some(current) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' && current == '"' {
                escaped = true;
            } else if ch == current {
                quote = None;
            }
        } else if ch == '"' || ch == '\'' {
            quote = Some(ch);
        } else if ch == separator {
            parts.push(&text[start..index]);
            start = index + ch.len_utf8();
        }
    }
    parts.push(&text[start..]);
    parts
}

pub(crate) fn parse_fields(format: Format, text: &str) -> Vec<Field> {
    match format {
        Format::Form => parse_form(text),
        Format::Html => parse_html(text),
        Format::Yaml => parse_yaml(text),
        Format::Env => parse_env(text),
        Format::Ini => parse_ini(text),
        Format::ConnectionString => parse_connection_string(text),
        Format::Text | Format::Json | Format::Ndjson | Format::Xml => Vec::new(),
    }
}

/// Line patterns used whenever a structured parser is missing or fails.
pub(crate) fn parse_line_fields(text: &str) -> Vec<Field> {
    let mut fields = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with(';')
            || line.starts_with("//")
        {
            continue;
        }
        let line = strip_list_marker(line);
        let line = line.strip_prefix("export ").unwrap_or(line).trim_start();
        let Some((key, raw_value)) = split_plain_pair(line) else {
            continue;
        };
        let key = unquote_value(key.trim());
        if key.is_empty() {
            continue;
        }
        let raw_value = strip_inline_comment(raw_value.trim()).trim();
        if raw_value.is_empty() {
            continue;
        }
        let raw_value = if raw_value.starts_with(['"', '\'']) {
            raw_value
        } else {
            let last_equals = raw_value.rfind('=');
            let mut end = raw_value.len();
            for (index, ch) in raw_value.char_indices() {
                if ch == '&' || (ch == ';' && last_equals.is_some_and(|position| position > index))
                {
                    end = index;
                    break;
                }
            }
            raw_value[..end].trim()
        };
        if raw_value.is_empty() {
            continue;
        }
        let value = unquote_value(raw_value);
        if value.is_empty() {
            continue;
        }
        fields.push(Field {
            path: Vec::new(),
            name: key,
            value,
        });
    }
    fields
}

fn unquote_value(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 {
        if let Some(inner) = trimmed.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
            return serde_json::from_str::<String>(&format!("\"{inner}\"")).unwrap_or_else(|_| {
                inner
                    .replace("\\n", "\n")
                    .replace("\\r", "\r")
                    .replace("\\t", "\t")
                    .replace("\\\"", "\"")
                    .replace("\\\\", "\\")
            });
        }
        if let Some(inner) = trimmed
            .strip_prefix('\'')
            .and_then(|v| v.strip_suffix('\''))
        {
            return inner.replace("''", "'");
        }
    }
    trimmed.to_string()
}

fn strip_inline_comment(raw: &str) -> &str {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut previous_whitespace = true;
    for (index, ch) in raw.char_indices() {
        if let Some(current) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' && current == '"' {
                escaped = true;
            } else if ch == current {
                quote = None;
            }
            previous_whitespace = false;
            continue;
        }
        match ch {
            '"' | '\'' => {
                quote = Some(ch);
                previous_whitespace = false;
            }
            '#' if previous_whitespace => return &raw[..index],
            ch => previous_whitespace = ch.is_whitespace(),
        }
    }
    raw
}

/// Split `key=value` or `key: value` at the first delimiter outside quotes.
fn split_plain_pair(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    for (index, &byte) in bytes.iter().enumerate() {
        if let Some(current) = quote {
            if escaped {
                escaped = false;
            } else if byte == b'\\' && current == b'"' {
                escaped = true;
            } else if byte == current {
                quote = None;
            }
            continue;
        }
        match byte {
            b'"' | b'\'' => quote = Some(byte),
            b'=' | b':' => {
                let key = line[..index].trim();
                if valid_plain_key(key) {
                    return Some((key, &line[index + 1..]));
                }
                if let Some(last) = key.rsplit(char::is_whitespace).next()
                    && valid_plain_key(last)
                {
                    return Some((last, &line[index + 1..]));
                }
                return None;
            }
            _ => {}
        }
    }
    None
}

/// Split a YAML-style `key: value` line. Returns an owned key after unquoting.
pub(super) fn split_colon_pair(line: &str) -> Option<(String, &str)> {
    let bytes = line.as_bytes();
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    for (index, &byte) in bytes.iter().enumerate() {
        if let Some(current) = quote {
            if escaped {
                escaped = false;
            } else if byte == b'\\' && current == b'"' {
                escaped = true;
            } else if byte == current {
                quote = None;
            }
            continue;
        }
        match byte {
            b'"' | b'\'' if index == 0 => quote = Some(byte),
            b':' => {
                let raw_key = line[..index].trim();
                if raw_key.is_empty() {
                    return None;
                }
                let key = unquote_value(raw_key);
                if key.is_empty() || !valid_plain_key(&key) {
                    return None;
                }
                let value = &line[index + 1..];
                if value.is_empty() || value.starts_with(char::is_whitespace) {
                    return Some((key, value));
                }
                return None;
            }
            _ => {}
        }
    }
    None
}

fn parse_form(text: &str) -> Vec<Field> {
    let trimmed = text.trim();
    let trimmed = trimmed.strip_prefix('?').unwrap_or(trimmed);
    let mut fields = Vec::new();
    for pair in trimmed.split(['&', ';', '\n', '\r']) {
        let pair = pair.trim();
        if pair.is_empty() {
            continue;
        }
        let Some((raw_key, raw_value)) = pair.split_once('=') else {
            continue;
        };
        let key = percent_decode(raw_key).unwrap_or_else(|| raw_key.to_string());
        let value = percent_decode(raw_value).unwrap_or_else(|| raw_value.to_string());
        if key.trim().is_empty() || value.trim().is_empty() {
            continue;
        }
        fields.push(Field {
            path: Vec::new(),
            name: key.trim().to_string(),
            value: unquote_value(&value),
        });
    }
    fields
}

fn parse_env(text: &str) -> Vec<Field> {
    let mut fields = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line).trim_start();
        let Some((key, raw_value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if !valid_env_key(key) {
            continue;
        }
        let raw_value = raw_value.trim();
        let value = if raw_value.starts_with('"') {
            let mut end = None;
            let mut escaped = false;
            for (index, ch) in raw_value.char_indices().skip(1) {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    end = Some(index);
                    break;
                }
            }
            end.map(|end| unquote_value(&raw_value[..=end]))
                .unwrap_or_else(|| unquote_value(raw_value))
        } else if let Some(rest) = raw_value.strip_prefix('\'') {
            rest.find('\'')
                .map(|end| unquote_value(&raw_value[..end + 2]))
                .unwrap_or_else(|| unquote_value(raw_value))
        } else {
            unquote_value(strip_inline_comment(raw_value).trim())
        };
        if value.is_empty() {
            continue;
        }
        fields.push(Field {
            path: Vec::new(),
            name: key.to_string(),
            value,
        });
    }
    fields
}

fn parse_ini(text: &str) -> Vec<Field> {
    let mut fields = Vec::new();
    let mut section: Vec<String> = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        let line = strip_ini_comment(line).trim();
        if line.is_empty() {
            continue;
        }
        if is_ini_section(line) {
            section = vec![line[1..line.len() - 1].trim().to_string()];
            continue;
        }
        let Some((key, raw_value)) = split_plain_pair(line) else {
            continue;
        };
        let key = unquote_value(key.trim());
        let raw_value = strip_ini_comment(raw_value.trim()).trim();
        if key.is_empty() || raw_value.is_empty() {
            continue;
        }
        let value = unquote_value(raw_value);
        if value.is_empty() {
            continue;
        }
        fields.push(Field {
            path: section.clone(),
            name: key,
            value,
        });
    }
    fields
}

fn parse_connection_string(text: &str) -> Vec<Field> {
    let mut fields = Vec::new();
    for segment in split_quoted(text.trim(), ';') {
        let segment = segment.trim();
        if segment.is_empty() {
            continue;
        }
        let Some((key, raw_value)) = segment.split_once('=') else {
            continue;
        };
        let key = unquote_value(key.trim());
        let value = unquote_value(raw_value.trim());
        if key.is_empty() || value.is_empty() {
            continue;
        }
        fields.push(Field {
            path: Vec::new(),
            name: key,
            value,
        });
    }
    fields
}

fn is_block_scalar_header(text: &str) -> bool {
    let mut chars = text.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !matches!(first, '|' | '>') {
        return false;
    }
    let mut saw_chomping = false;
    let mut saw_indent = false;
    for ch in chars {
        match ch {
            '+' | '-' if !saw_chomping => saw_chomping = true,
            '1'..='9' if !saw_indent => saw_indent = true,
            _ => return false,
        }
    }
    true
}

struct DeferredValue {
    content_indent: usize,
    path: Vec<String>,
    value: String,
}

fn flush_deferred(
    deferred: &mut Option<DeferredValue>,
    fields: &mut Vec<Field>,
    name_override: Option<&str>,
) {
    if let Some(item) = deferred.take() {
        fields.push(Field {
            path: item.path,
            name: name_override
                .map(str::to_string)
                .unwrap_or_else(|| "value".to_string()),
            value: item.value,
        });
    }
}

fn parse_yaml(text: &str) -> Vec<Field> {
    let mut fields = Vec::new();
    let mut stack: Vec<(usize, String)> = Vec::new();
    let mut pending_name: Option<String> = None;
    let mut deferred: Option<DeferredValue> = None;
    let lines: Vec<&str> = text.lines().collect();
    let mut index = 0usize;
    while index < lines.len() {
        let raw = lines[index].trim_end_matches('\r');
        index += 1;
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed == "---" || trimmed == "..." {
            flush_deferred(&mut deferred, &mut fields, None);
            stack.clear();
            pending_name = None;
            continue;
        }
        if trimmed.starts_with('%') {
            continue;
        }
        let indent = raw.chars().take_while(|ch| *ch == ' ').count();
        let trimmed_start = raw.trim_start_matches(' ');
        let mut content = trimmed_start;
        let mut content_indent = indent;
        let is_list_marker = trimmed_start.starts_with('-')
            && (trimmed_start.len() == 1 || trimmed_start[1..].starts_with(char::is_whitespace));
        if is_list_marker {
            flush_deferred(&mut deferred, &mut fields, None);
            pending_name = None;
        }
        if let Some(rest) = trimmed_start.strip_prefix("- ")
            && split_colon_pair(rest.trim_start()).is_some()
        {
            content = rest.trim_start();
            content_indent = indent + 2;
        } else if let Some(rest) = trimmed_start.strip_prefix('-')
            && (rest.is_empty() || rest.starts_with(char::is_whitespace))
        {
            let rest = rest.trim();
            if !rest.is_empty() && split_colon_pair(rest).is_none() {
                if let Some((parent_indent, parent)) = stack.last()
                    && *parent_indent <= indent
                {
                    let path: Vec<String> = stack[..stack.len() - 1]
                        .iter()
                        .map(|(_, key)| key.clone())
                        .collect();
                    fields.push(Field {
                        path,
                        name: parent.clone(),
                        value: unquote_value(strip_inline_comment(rest).trim()),
                    });
                }
                continue;
            }
            if rest.is_empty() {
                continue;
            }
        }
        while stack
            .last()
            .is_some_and(|(entry_indent, _)| *entry_indent >= content_indent)
        {
            stack.pop();
        }
        let Some((key, raw_value)) = split_colon_pair(content) else {
            let value_text = strip_inline_comment(content.trim()).trim();
            if !value_text.is_empty() {
                flush_deferred(&mut deferred, &mut fields, None);
                if let Some((_, parent)) = stack.last() {
                    let path: Vec<String> = stack[..stack.len() - 1]
                        .iter()
                        .map(|(_, key)| key.clone())
                        .collect();
                    fields.push(Field {
                        path,
                        name: parent.clone(),
                        value: unquote_value(value_text),
                    });
                }
            }
            continue;
        };
        let value_text = strip_inline_comment(raw_value.trim()).trim();
        if value_text.is_empty() {
            flush_deferred(&mut deferred, &mut fields, None);
            if key.eq_ignore_ascii_case("value")
                && let Some(field_name) = pending_name.take()
            {
                stack.push((content_indent, field_name));
                continue;
            }
            pending_name = None;
            stack.push((content_indent, key));
            continue;
        }
        let value = if is_block_scalar_header(value_text) {
            let mut block_lines: Vec<&str> = Vec::new();
            while index < lines.len() {
                let next = lines[index].trim_end_matches('\r');
                if next.trim().is_empty() {
                    block_lines.push("");
                    index += 1;
                    continue;
                }
                let next_indent = next.chars().take_while(|ch| *ch == ' ').count();
                if next_indent <= content_indent {
                    break;
                }
                block_lines.push(next);
                index += 1;
            }
            block_lines.join("\n").trim().to_string()
        } else {
            unquote_value(value_text)
        };
        if value.is_empty() {
            continue;
        }
        let path: Vec<String> = stack.iter().map(|(_, key)| key.clone()).collect();
        if key.eq_ignore_ascii_case("name") {
            let matches_deferred = deferred
                .as_ref()
                .is_some_and(|item| item.content_indent == content_indent && item.path == path);
            if matches_deferred {
                flush_deferred(&mut deferred, &mut fields, Some(&value));
            } else {
                flush_deferred(&mut deferred, &mut fields, None);
            }
            pending_name = Some(value.clone());
            fields.push(Field {
                path,
                name: key,
                value,
            });
        } else if key.eq_ignore_ascii_case("value") {
            flush_deferred(&mut deferred, &mut fields, None);
            if let Some(field_name) = pending_name.take() {
                fields.push(Field {
                    path,
                    name: field_name,
                    value,
                });
            } else {
                deferred = Some(DeferredValue {
                    content_indent,
                    path,
                    value,
                });
            }
        } else {
            flush_deferred(&mut deferred, &mut fields, None);
            pending_name = None;
            fields.push(Field {
                path,
                name: key,
                value,
            });
        }
    }
    flush_deferred(&mut deferred, &mut fields, None);
    fields
}

fn parse_html(text: &str) -> Vec<Field> {
    let mut fields = Vec::new();
    let mut index = 0usize;
    while let Some(relative) = text[index..].find('<') {
        let start = index + relative;
        if text[start..].starts_with("<!--") {
            index = text[start + 4..]
                .find("-->")
                .map(|end| start + 4 + end + 3)
                .unwrap_or(text.len());
            continue;
        }
        let mut cursor = start + 1;
        let Some(first) = text[cursor..].chars().next() else {
            break;
        };
        if matches!(first, '/' | '!' | '?') {
            let Some(end) = find_tag_end(text, cursor) else {
                break;
            };
            index = end + 1;
            continue;
        }
        let name_start = cursor;
        while let Some(ch) = text[cursor..].chars().next() {
            if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | ':') {
                cursor += ch.len_utf8();
            } else {
                break;
            }
        }
        let tag_name = text[name_start..cursor].to_ascii_lowercase();
        let tag_end = find_tag_end(text, cursor).unwrap_or(text.len());
        if tag_name == "input" || tag_name == "meta" {
            let attributes_end = if tag_end > 0 && text.as_bytes()[tag_end - 1] == b'/' {
                tag_end - 1
            } else {
                tag_end
            };
            if cursor < attributes_end {
                let attrs = parse_attributes(&text[cursor..attributes_end]);
                let attr = |name: &str| {
                    attrs
                        .iter()
                        .find(|(key, _)| key == name)
                        .map(|(_, value)| value.as_str())
                };
                let field = if tag_name == "input" {
                    let key = attr("name").or_else(|| attr("id"));
                    let value = attr("value");
                    key.zip(value)
                        .map(|(key, value)| (key.to_string(), value.to_string()))
                } else {
                    let key = attr("name")
                        .or_else(|| attr("property"))
                        .or_else(|| attr("http-equiv"));
                    let value = attr("content");
                    key.zip(value)
                        .map(|(key, value)| (key.to_string(), value.to_string()))
                };
                if let Some((key, value)) = field
                    && !key.trim().is_empty()
                    && !value.trim().is_empty()
                {
                    fields.push(Field {
                        path: Vec::new(),
                        name: key,
                        value,
                    });
                }
            }
        }
        if tag_end >= text.len() {
            break;
        }
        index = tag_end + 1;
    }
    fields
}

pub(crate) fn find_tag_end(text: &str, start: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut quote: Option<u8> = None;
    let mut index = start;
    while index < bytes.len() {
        let byte = bytes[index];
        if let Some(current) = quote {
            if byte == current {
                quote = None;
            }
        } else {
            match byte {
                b'"' | b'\'' => quote = Some(byte),
                b'>' => return Some(index),
                _ => {}
            }
        }
        index += 1;
    }
    None
}

fn parse_attributes(raw: &str) -> Vec<(String, String)> {
    let mut attrs = Vec::new();
    let bytes = raw.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        let name_start = index;
        while index < bytes.len() {
            let byte = bytes[index];
            if byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b':' | b'.') {
                index += 1;
            } else if byte >= 0x80 {
                let ch = raw[index..].chars().next().unwrap();
                index += ch.len_utf8();
            } else {
                break;
            }
        }
        let name = raw[name_start..index].to_ascii_lowercase();
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        if name.is_empty() {
            if index < bytes.len() {
                let ch = raw[index..].chars().next().unwrap();
                index += ch.len_utf8();
            }
            continue;
        }
        if index >= bytes.len() || bytes[index] != b'=' {
            continue;
        }
        index += 1;
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        if index >= bytes.len() {
            attrs.push((name, String::new()));
            break;
        }
        let value = if bytes[index] == b'"' || bytes[index] == b'\'' {
            let quote = bytes[index];
            let start = index + 1;
            let end = raw[start..]
                .find(quote as char)
                .map(|relative| start + relative)
                .unwrap_or(bytes.len());
            let value = decode_entities(&raw[start..end]);
            index = if end < bytes.len() { end + 1 } else { end };
            value
        } else {
            let start = index;
            while index < bytes.len() && !bytes[index].is_ascii_whitespace() && bytes[index] != b'>'
            {
                index += 1;
            }
            decode_entities(&raw[start..index])
        };
        attrs.push((name, value));
    }
    attrs
}

pub(crate) fn decode_entities(text: &str) -> String {
    const MAX_ENTITY_LEN: usize = 16;
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + 1..];
        let end = after
            .as_bytes()
            .iter()
            .take(MAX_ENTITY_LEN + 1)
            .position(|&byte| byte == b';');
        let Some(end) = end else {
            out.push('&');
            rest = after;
            continue;
        };
        let entity = &after[..end];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            value if value.starts_with("#x") || value.starts_with("#X") => {
                u32::from_str_radix(&value[2..], 16)
                    .ok()
                    .and_then(char::from_u32)
            }
            value if value.starts_with('#') => {
                value[1..].parse::<u32>().ok().and_then(char::from_u32)
            }
            _ => None,
        };
        if let Some(ch) = decoded {
            out.push(ch);
            rest = &after[end + 1..];
        } else {
            out.push('&');
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(format: Format, body: &str) -> Vec<(String, String)> {
        parse_fields(format, body)
            .into_iter()
            .filter(Field::is_sensitive)
            .map(|field| (field.name.to_ascii_lowercase(), field.value))
            .collect()
    }

    #[test]
    fn detects_formats_by_content_type_then_content() {
        assert_eq!(
            detect_format("anything", Some("application/x-ndjson; charset=utf-8")),
            Format::Ndjson
        );
        assert_eq!(
            detect_format("anything", Some("application/vnd.api+json")),
            Format::Json
        );
        assert_eq!(detect_format("anything", Some("text/html")), Format::Html);
        assert_eq!(
            detect_format("password: x", Some("application/yaml")),
            Format::Yaml
        );
        assert_eq!(detect_format("{\"a\":1}\n{\"b\":2}", None), Format::Ndjson);
        assert_eq!(
            detect_format("<html><body></body></html>", None),
            Format::Html
        );
        assert_eq!(detect_format("<a/>", None), Format::Xml);
        assert_eq!(detect_format("[db]\npassword = x", None), Format::Ini);
        assert_eq!(
            detect_format("# config\n[credentials]\nkey = x\n", None),
            Format::Ini
        );
        assert_eq!(
            detect_format("; config\n[credentials] ; note\nkey = x\n", None),
            Format::Ini
        );
        let long_html = format!(
            "<style>{}</style><form><input name=\"password\" value=\"late-secret\"></form>",
            "x".repeat(5000)
        );
        assert_eq!(detect_format(&long_html, None), Format::Html);
        assert!(
            parse_fields(Format::Html, &long_html)
                .iter()
                .any(|field| field.value == "late-secret")
        );
        assert_eq!(
            detect_format("Server=db;Password=x;", None),
            Format::ConnectionString
        );
        assert_eq!(detect_format("a=1&password=x", None), Format::Form);
        assert_eq!(detect_format("APP=x\nDB_PASSWORD=y\n", None), Format::Env);
        assert_eq!(detect_format("Password: x\n", None), Format::Yaml);
        assert_eq!(detect_format("normal words", None), Format::Text);
    }

    #[test]
    fn yaml_nesting_lists_and_block_scalars_keep_paths() {
        let body = "database:\n  password: yaml-secret\ncredentials:\n  key: nested-key-secret\ntokens:\n  - first-list-secret\n  - second-list-secret\ntoken: |\n  block-secret\nplain\n";
        let parsed = fields(Format::Yaml, body);
        for expected in [
            "yaml-secret",
            "nested-key-secret",
            "first-list-secret",
            "second-list-secret",
            "block-secret",
        ] {
            assert!(
                parsed.iter().any(|(_, value)| value == expected),
                "{expected}: {parsed:?}"
            );
        }
        assert!(!parsed.iter().any(|(_, value)| value == "|"));
        let pairs = "env:\n  - name: DB_PASSWORD\n    value: pair-yaml-secret\n  - name: APP_NAME\n    value: fake-app\n";
        let pair_fields = fields(Format::Yaml, pairs);
        assert!(pair_fields.contains(&("db_password".to_string(), "pair-yaml-secret".to_string())));
        assert!(!pair_fields.iter().any(|(_, value)| value == "fake-app"));

        for body in [
            "password: |2-\n  longsecret123456\n",
            "password: >2-\n  longsecret123456\n",
            "password: |-2\n  longsecret123456\n",
            "password: |+\n  longsecret123456\n",
        ] {
            let parsed = fields(Format::Yaml, body);
            assert!(
                parsed
                    .iter()
                    .any(|(name, value)| name == "password" && value.contains("longsecret123456")),
                "{body}: {parsed:?}"
            );
        }
        let short_block = "password: |\n  abc\n  def\n";
        let short_fields = parse_fields(Format::Yaml, short_block)
            .into_iter()
            .filter(Field::is_sensitive)
            .collect::<Vec<_>>();
        assert!(
            short_fields
                .iter()
                .any(|field| field.value.contains("abc") && field.value.contains("def")),
            "{short_fields:?}"
        );
        let nested =
            "items:\n  - name: DB_PASSWORD\n    other:\n      value: ShouldNotBeSecret123\n";
        let nested_fields = fields(Format::Yaml, nested);
        assert!(
            !nested_fields
                .iter()
                .any(|(_, value)| value == "ShouldNotBeSecret123"),
            "{nested_fields:?}"
        );
        let next_line = "password:\n  yaml-nextline-secret-123\n";
        let next_line_fields = fields(Format::Yaml, next_line);
        assert!(
            next_line_fields
                .iter()
                .any(|(_, value)| value == "yaml-nextline-secret-123"),
            "{next_line_fields:?}"
        );
        let reversed = "items:\n  - value: yaml-rev-secret-123\n    name: DB_PASSWORD\n";
        let reversed_fields = fields(Format::Yaml, reversed);
        assert!(
            reversed_fields
                .iter()
                .any(|(name, value)| name == "db_password" && value == "yaml-rev-secret-123"),
            "{reversed_fields:?}"
        );
        let nested_pair =
            "items:\n  - name: DB_PASSWORD\n    value:\n      - yaml-nested-pair-secret-123\n";
        let nested_pair_fields = fields(Format::Yaml, nested_pair);
        assert!(
            nested_pair_fields
                .iter()
                .any(|(_, value)| value == "yaml-nested-pair-secret-123"),
            "{nested_pair_fields:?}"
        );
    }

    #[test]
    fn parses_html_inputs_meta_env_ini_and_connection_strings() {
        let html = r#"<form><input type="password" name="password" value="html-secret-1"><input name="username" value="fake-user"><meta name="csrf-token" content="meta-secret-2"></form>"#;
        let html_fields = fields(Format::Html, html);
        assert!(html_fields.contains(&("password".to_string(), "html-secret-1".to_string())));
        assert!(html_fields.contains(&("csrf-token".to_string(), "meta-secret-2".to_string())));
        assert!(!html_fields.iter().any(|(_, value)| value == "fake-user"));
        let boolean_html = r#"<input type="password" disabled name="password" value="html-bool-1"><input name="password" required value="html-bool-2">"#;
        let boolean_fields = fields(Format::Html, boolean_html);
        assert!(boolean_fields.contains(&("password".to_string(), "html-bool-1".to_string())));
        assert!(boolean_fields.contains(&("password".to_string(), "html-bool-2".to_string())));

        let env =
            "export DB_PASSWORD='env secret 1'\nAPP_NAME=fake-app\n# DB_PASSWORD=comment-secret\n";
        assert_eq!(
            fields(Format::Env, env),
            vec![("db_password".to_string(), "env secret 1".to_string())]
        );

        let ini = "[database]\npassword = ini-secret-1\n[credentials]\nkey = ini-key-secret\n";
        let ini_fields = fields(Format::Ini, ini);
        assert!(ini_fields.contains(&("password".to_string(), "ini-secret-1".to_string())));
        assert!(ini_fields.contains(&("key".to_string(), "ini-key-secret".to_string())));
        let commented_ini = "; config\n[credentials] ; note\nkey = commented-ini-secret\n";
        let commented_fields = fields(Format::Ini, commented_ini);
        assert!(
            commented_fields.contains(&("key".to_string(), "commented-ini-secret".to_string())),
            "{commented_fields:?}"
        );

        let connection =
            "Server=db.example.invalid;User Id=app;AccountKey=azure-fake-key;Password=conn-secret;";
        let conn_fields = fields(Format::ConnectionString, connection);
        assert!(conn_fields.contains(&("accountkey".to_string(), "azure-fake-key".to_string())));
        assert!(conn_fields.contains(&("password".to_string(), "conn-secret".to_string())));
        assert!(!conn_fields.iter().any(|(name, _)| name == "server"));

        let plain = "Password: plain-secret-1\nName: fake-user\n";
        let line_fields = parse_line_fields(plain);
        let sensitive: Vec<_> = line_fields
            .into_iter()
            .filter(Field::is_sensitive)
            .map(|field| field.value)
            .collect();
        assert_eq!(sensitive, vec!["plain-secret-1".to_string()]);

        let semicolon_comment = parse_line_fields("; password = example\nname = bob\n");
        assert!(
            !semicolon_comment
                .iter()
                .any(|field| field.is_sensitive() && field.value == "example"),
            "{semicolon_comment:?}"
        );
    }

    #[test]
    fn large_plain_lines_and_entities_stay_linear() {
        let mut text = String::from("note: ");
        text.push_str(&";".repeat(200_000));
        let start = std::time::Instant::now();
        let fields = parse_line_fields(&text);
        assert!(fields.is_empty() || fields.iter().all(|field| !field.is_sensitive()));
        assert!(
            start.elapsed() < std::time::Duration::from_secs(1),
            "semicolon lookahead took {:?}",
            start.elapsed()
        );

        let amps = "&".repeat(200_000);
        let start = std::time::Instant::now();
        let decoded = decode_entities(&amps);
        assert_eq!(decoded.len(), amps.len());
        assert!(
            start.elapsed() < std::time::Duration::from_secs(1),
            "entity decoding took {:?}",
            start.elapsed()
        );
    }
}
