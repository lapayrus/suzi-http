use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fmt::Write as _;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use crate::parser::{template_ranges, template_ranges_checked};
use crate::redact::Findings;
use crate::secrets;

const TRANSFORMS: [&str; 3] = ["base64", "urlencode", "json"];

fn transform_parts(inner: &str) -> Option<(&str, &str)> {
    let (name, operand) = inner.split_once(':')?;
    let name = name.trim();
    (!name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'))
    .then_some((name, operand.trim()))
}

pub(crate) fn transform_inner(inner: &str) -> Result<Option<(&str, &str)>, String> {
    if let Some((name, operand)) = transform_parts(inner) {
        if TRANSFORMS.contains(&name) {
            return Ok(Some((name, operand)));
        }
        return Err(format!(
            "unknown template transform `{name}` in `{}`",
            template_expr(inner)
        ));
    }
    if TRANSFORMS.contains(&inner.trim()) {
        return Err(format!(
            "malformed template transform `{}`: expected `name:value`",
            template_expr(inner)
        ));
    }
    Ok(None)
}

fn has_secret_ref(inner: &str) -> bool {
    if inner.starts_with("secret:") {
        return true;
    }
    if let Some((_, operand)) = transform_parts(inner) {
        return template_ranges(operand)
            .into_iter()
            .any(|(start, end)| has_secret_ref(operand[start + 2..end - 2].trim()));
    }
    false
}

/// Replace secret-bearing `{{...}}` placeholders with `***`, leaving other placeholders literal.
pub fn mask_secret_refs(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut last = 0;
    for (start, end) in template_ranges(input) {
        out.push_str(&input[last..start]);
        let inner = input[start + 2..end - 2].trim();
        if has_secret_ref(inner) {
            out.push_str("***");
        } else {
            out.push_str(&input[start..end]);
        }
        last = end;
    }
    out.push_str(&input[last..]);
    out
}

struct TemplateRef {
    name: String,
    secret: bool,
    has_default: bool,
}

fn collect_template_refs(inner: &str, out: &mut Vec<TemplateRef>) {
    if let Some(rest) = inner.strip_prefix("secret:") {
        if inner.contains("??") {
            return;
        }
        let name = rest.trim();
        if !name.is_empty() {
            out.push(TemplateRef {
                name: name.to_string(),
                secret: true,
                has_default: false,
            });
        }
        return;
    }
    if inner.is_empty() || inner.starts_with('$') {
        return;
    }
    if let Some((_, operand)) = transform_parts(inner) {
        collect_refs(operand, out);
        return;
    }
    let (name, has_default) = match inner.split_once("??") {
        Some((name, _)) => (name.trim(), true),
        None => (inner, false),
    };
    if !name.is_empty() {
        out.push(TemplateRef {
            name: name.to_string(),
            secret: false,
            has_default,
        });
    }
}

fn collect_refs(input: &str, out: &mut Vec<TemplateRef>) {
    for (start, end) in template_ranges(input) {
        collect_template_refs(input[start + 2..end - 2].trim(), out);
    }
}

/// Collect `(name, is_secret)` references from `{{...}}` placeholders in `input`.
/// Built-in `$` variables and empty names are skipped; a plain variable with a `??` fallback
/// reports the variable name. Transform operands are scanned recursively.
pub fn template_refs(input: &str) -> Vec<(String, bool)> {
    let mut refs = Vec::new();
    collect_refs(input, &mut refs);
    refs.into_iter()
        .map(|item| (item.name, item.secret))
        .collect()
}

/// Plain variables that `input` cannot be resolved without: no secrets, built-ins, or variables
/// with a `??` fallback.
pub(crate) fn required_plain_refs(input: &str) -> Vec<String> {
    let mut refs = Vec::new();
    collect_refs(input, &mut refs);
    refs.into_iter()
        .filter(|item| !item.secret && !item.has_default)
        .map(|item| item.name)
        .collect()
}

/// Parse a dotenv-style file into a key/value map. Errors are formatted as `path:line: message`.
/// Supports blank lines, full-line `#` comments, optional leading `export `, single-quoted literal
/// values, double-quoted values with `\n`, `\r`, `\t`, `\"`, `\\` escapes, and trimmed unquoted
/// values. Duplicate keys: last wins.
pub fn parse_env_file(path: &str, content: &str) -> Result<BTreeMap<String, String>, String> {
    let mut vars = BTreeMap::new();
    for (idx, raw_line) in content.lines().enumerate() {
        let line = idx + 1;
        let err = |msg: &str| format!("{path}:{line}: {msg}");
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let rest = match trimmed.strip_prefix("export") {
            Some(rest) if rest.chars().next().is_some_and(|c| c.is_whitespace()) => {
                rest.trim_start()
            }
            _ => trimmed,
        };
        let Some((key_part, value_part)) = rest.split_once('=') else {
            return Err(err("expected `KEY=VALUE`"));
        };
        let key = key_part.trim();
        if key.is_empty() {
            return Err(err("expected a key before `=`"));
        }
        if !crate::parser::is_valid_ident(key) {
            return Err(err("invalid key (must match [A-Za-z_][A-Za-z0-9_]*)"));
        }
        let raw = value_part.trim();
        let value = if let Some(inner) = raw.strip_prefix('\'') {
            let Some(end) = inner.find('\'') else {
                return Err(err("unterminated single-quoted value"));
            };
            if !inner[end + 1..].trim().is_empty() {
                return Err(err("unexpected characters after closing single quote"));
            }
            inner[..end].to_string()
        } else if let Some(inner) = raw.strip_prefix('"') {
            let mut parsed = String::new();
            let mut chars = inner.chars();
            let mut closed = false;
            while let Some(c) = chars.next() {
                match c {
                    '"' => {
                        closed = true;
                        break;
                    }
                    '\\' => match chars.next() {
                        Some('n') => parsed.push('\n'),
                        Some('r') => parsed.push('\r'),
                        Some('t') => parsed.push('\t'),
                        Some('"') => parsed.push('"'),
                        Some('\\') => parsed.push('\\'),
                        Some(_) => {
                            return Err(err(
                                "unknown escape sequence (supported: \\n, \\r, \\t, \\\", \\\\)",
                            ));
                        }
                        None => return Err(err("unterminated double-quoted value")),
                    },
                    other => parsed.push(other),
                }
            }
            if !closed {
                return Err(err("unterminated double-quoted value"));
            }
            if !chars.collect::<String>().trim().is_empty() {
                return Err(err("unexpected characters after closing double quote"));
            }
            parsed
        } else {
            raw.to_string()
        };
        vars.insert(key.to_string(), value);
    }
    Ok(vars)
}

/// A resolved template value, with the secrets it used and whether it carries a non-secret
/// sensitive value (a capture or a redacted plain variable).
pub(crate) struct ResolvedValue {
    pub(crate) value: String,
    pub(crate) secrets: BTreeSet<String>,
    pub(crate) other_sensitive: bool,
}

impl ResolvedValue {
    pub(crate) fn is_sensitive(&self) -> bool {
        self.other_sensitive || !self.secrets.is_empty()
    }
}

/// True when `input` has a transform whose operand contains literal or non-secret template content.
pub(crate) fn has_literal_transform(input: &str) -> bool {
    crate::parser::template_ranges(input)
        .into_iter()
        .any(|(start, end)| {
            let inner = input[start + 2..end - 2].trim();
            let Ok(Some((_, operand))) = transform_inner(inner) else {
                return false;
            };
            template_has_literal_content(operand)
        })
}

/// True when a template combines a secret reference with non-whitespace literal text inside a
/// transform, where masking would otherwise hide the literal operand.
pub(crate) fn has_mixed_secret_transform(input: &str) -> bool {
    template_refs(input).into_iter().any(|(_, secret)| secret) && has_literal_transform(input)
}

/// True when `input` contains literal text or a non-secret template whose operand may carry
/// literal text.
fn template_has_literal_content(input: &str) -> bool {
    let mut last = 0;
    for (start, end) in crate::parser::template_ranges(input) {
        if input[last..start].chars().any(|ch| !ch.is_whitespace()) {
            return true;
        }
        let inner = input[start + 2..end - 2].trim();
        if inner.starts_with("secret:") || inner.starts_with('$') {
            // Covered by a host binding or harmless built-in.
        } else if let Ok(Some((_, operand))) = transform_inner(inner) {
            if template_has_literal_content(operand) {
                return true;
            }
        } else if !inner.is_empty() {
            return true;
        }
        last = end;
    }
    input[last..].chars().any(|ch| !ch.is_whitespace())
}

/// Run-scoped variable resolver: captured values > file variables > process env > selected
/// environment variables > env-file.
pub struct Vars<'a> {
    pub captures: &'a BTreeMap<String, String>,
    pub file_vars: &'a BTreeMap<String, String>,
    pub store: &'a BTreeMap<String, String>,
    pub config_vars: Option<&'a BTreeMap<String, String>>,
    pub env_file: Option<&'a BTreeMap<String, String>>,
    pub keyring_root: Option<&'a Path>,
    pub secret_commands: Option<secrets::CommandBackend<'a>>,
    builtins: RefCell<BTreeMap<String, String>>,
    fatal_error: RefCell<Option<String>>,
}

impl<'a> Vars<'a> {
    pub fn new(
        captures: &'a BTreeMap<String, String>,
        file_vars: &'a BTreeMap<String, String>,
        store: &'a BTreeMap<String, String>,
    ) -> Self {
        Self {
            captures,
            file_vars,
            store,
            config_vars: None,
            env_file: None,
            keyring_root: None,
            secret_commands: None,
            builtins: RefCell::new(BTreeMap::new()),
            fatal_error: RefCell::new(None),
        }
    }

    pub fn with_config_vars(mut self, config_vars: &'a BTreeMap<String, String>) -> Self {
        self.config_vars = Some(config_vars);
        self
    }

    pub fn with_env_file(mut self, env_file: &'a BTreeMap<String, String>) -> Self {
        self.env_file = Some(env_file);
        self
    }

    /// Select the keyring backend scoped to `root` instead of the file store map.
    pub fn with_keyring_root(mut self, root: &'a Path) -> Self {
        self.keyring_root = Some(root);
        self
    }

    /// Select the command backend with its run-scoped cache.
    pub fn with_command_backend(mut self, backend: secrets::CommandBackend<'a>) -> Self {
        self.secret_commands = Some(backend);
        self
    }

    /// Keyring backend failures are config errors (exit 2), not per-request failures.
    pub fn fatal_error(&self) -> Option<String> {
        self.fatal_error.borrow().clone()
    }

    /// Resolve every `{{...}}` placeholder in `input`. Records resolved secret values in `known`.
    pub fn resolve(&self, input: &str, known: &mut Findings) -> Result<String, String> {
        self.resolve_inner(input, known)
            .map(|resolved| resolved.value)
    }

    /// Like [`Self::resolve`]; also returns the secret names used and whether any non-secret
    /// sensitive value (a capture or a redacted plain variable) went into the value.
    pub(crate) fn resolve_inner(
        &self,
        input: &str,
        known: &mut Findings,
    ) -> Result<ResolvedValue, String> {
        let ranges = template_ranges_checked(input)?;
        if ranges.is_empty() {
            return Ok(ResolvedValue {
                value: input.to_string(),
                secrets: BTreeSet::new(),
                other_sensitive: false,
            });
        }
        let mut out = String::with_capacity(input.len());
        let mut secrets = BTreeSet::new();
        let mut other_sensitive = false;
        let mut last = 0;
        for (start, end) in ranges {
            out.push_str(&input[last..start]);
            let inner = input[start + 2..end - 2].trim();
            let resolved = self.resolve_template(inner, known)?;
            secrets.extend(resolved.secrets);
            other_sensitive |= resolved.other_sensitive;
            out.push_str(&resolved.value);
            last = end;
        }
        out.push_str(&input[last..]);
        Ok(ResolvedValue {
            value: out,
            secrets,
            other_sensitive,
        })
    }

    /// Resolve templates like [`Self::resolve`], but replace secret-bearing placeholders with an
    /// empty string so literal credentials beside them can still be detected.
    pub(crate) fn resolve_without_secrets(
        &self,
        input: &str,
        known: &mut Findings,
    ) -> Result<String, String> {
        let ranges = template_ranges_checked(input)?;
        if ranges.is_empty() {
            return Ok(input.to_string());
        }
        let mut out = String::with_capacity(input.len());
        let mut last = 0;
        for (start, end) in ranges {
            out.push_str(&input[last..start]);
            let inner = input[start + 2..end - 2].trim();
            if inner.starts_with("secret:") {
                // Secret reference: leave empty.
            } else if let Some((name, operand)) = transform_inner(inner)? {
                if has_secret_ref(inner) {
                    let masked = self.resolve_without_secrets(operand, known)?;
                    out.push_str(&apply_transform(name, &masked));
                } else {
                    out.push_str(&self.resolve_template(inner, known)?.value);
                }
            } else if !has_secret_ref(inner) {
                out.push_str(&self.resolve_template(inner, known)?.value);
            }
            last = end;
        }
        out.push_str(&input[last..]);
        Ok(out)
    }

    fn resolve_template(&self, inner: &str, known: &mut Findings) -> Result<ResolvedValue, String> {
        if let Some(secret_rest) = inner.strip_prefix("secret:") {
            if inner.contains("??") {
                return Err(format!(
                    "unsupported secret template `{}`: defaults (`??`) are not allowed for `{{{{secret:NAME}}}}`",
                    template_expr(inner)
                ));
            }
            let name = secret_rest.trim();
            let value = match secrets::resolve_secret_with_backends(
                name,
                self.store,
                self.env_file,
                self.keyring_root,
                self.secret_commands,
                known,
            ) {
                Ok(value) => value,
                Err(err) => {
                    if err.is_config() {
                        let message = err.into_message();
                        self.fatal_error.borrow_mut().replace(message.clone());
                        return Err(message);
                    }
                    let message = err.into_message();
                    if message.starts_with("missing secret") {
                        return Err(format!(
                            "{message}; available captures: {}",
                            self.capture_names()
                        ));
                    }
                    return Err(message);
                }
            };
            return Ok(ResolvedValue {
                value,
                secrets: BTreeSet::from([name.to_string()]),
                other_sensitive: false,
            });
        }
        if inner.is_empty() {
            return Err("empty variable reference `{{}}`".to_string());
        }
        if inner.starts_with('$') {
            let cached = self.builtins.borrow().get(inner).cloned();
            let value = match cached {
                Some(value) => value,
                None => {
                    let value = resolve_builtin(inner)?;
                    self.builtins
                        .borrow_mut()
                        .insert(inner.to_string(), value.clone());
                    value
                }
            };
            return Ok(ResolvedValue {
                value,
                secrets: BTreeSet::new(),
                other_sensitive: false,
            });
        }
        if let Some((name, operand)) = transform_inner(inner)? {
            let operand = self.resolve_inner(operand, known)?;
            let value = apply_transform(name, &operand.value);
            if operand.is_sensitive() && !value.is_empty() {
                known.insert(value.clone());
            }
            return Ok(ResolvedValue {
                value,
                secrets: operand.secrets,
                other_sensitive: operand.other_sensitive,
            });
        }
        if let Some((name_part, fallback_part)) = inner.split_once("??") {
            let name = name_part.trim();
            let fallback = fallback_part.trim();
            if name.is_empty() {
                return Err(format!(
                    "empty variable name in template `{}`",
                    template_expr(inner)
                ));
            }
            if fallback.contains("{{") || fallback.contains("}}") {
                return Err(format!(
                    "nested templates are not allowed in fallback for `{}`",
                    template_expr(inner)
                ));
            }
            let redacted = known.rules().redacts_variable(name);
            if let Some(value) = self.lookup_plain(name) {
                let value = value.into_owned();
                if redacted {
                    if !value.is_empty() {
                        known.add_certain(value.clone(), format!("variable:{name}"));
                    }
                    return Ok(ResolvedValue {
                        value,
                        secrets: BTreeSet::new(),
                        other_sensitive: true,
                    });
                }
                return Ok(ResolvedValue {
                    value,
                    secrets: BTreeSet::new(),
                    other_sensitive: self.captures.contains_key(name),
                });
            }
            if redacted {
                let fallback = fallback.to_string();
                if !fallback.is_empty() {
                    known.add_certain(fallback.clone(), format!("variable:{name}"));
                }
                return Ok(ResolvedValue {
                    value: fallback,
                    secrets: BTreeSet::new(),
                    other_sensitive: true,
                });
            }
            return Ok(ResolvedValue {
                value: fallback.to_string(),
                secrets: BTreeSet::new(),
                other_sensitive: false,
            });
        }
        let redacted = known.rules().redacts_variable(inner);
        match self.lookup_plain(inner) {
            Some(value) => {
                let value = value.into_owned();
                if redacted {
                    if !value.is_empty() {
                        known.add_certain(value.clone(), format!("variable:{inner}"));
                    }
                    Ok(ResolvedValue {
                        value,
                        secrets: BTreeSet::new(),
                        other_sensitive: true,
                    })
                } else {
                    Ok(ResolvedValue {
                        value,
                        secrets: BTreeSet::new(),
                        other_sensitive: self.captures.contains_key(inner),
                    })
                }
            }
            None => Err(missing_var_message(inner, &self.capture_names())),
        }
    }

    fn lookup_plain(&self, name: &str) -> Option<Cow<'a, str>> {
        if let Some(v) = self.captures.get(name) {
            return Some(Cow::Borrowed(v));
        }
        if let Some(v) = self.file_vars.get(name) {
            return Some(Cow::Borrowed(v));
        }
        if let Ok(v) = env::var(name) {
            return Some(Cow::Owned(v));
        }
        if let Some(v) = self.config_vars.and_then(|vars| vars.get(name)) {
            return Some(Cow::Borrowed(v));
        }
        if let Some(v) = self.env_file.and_then(|env| env.get(name)) {
            return Some(Cow::Borrowed(v));
        }
        None
    }

    fn capture_names(&self) -> String {
        if self.captures.is_empty() {
            NO_CAPTURES.to_string()
        } else {
            self.captures.keys().cloned().collect::<Vec<_>>().join(", ")
        }
    }
}

const NO_CAPTURES: &str = "none";

fn missing_var_message(name: &str, captures: &str) -> String {
    format!(
        "missing variable `{name}` (set environment variable `{name}` or provide it in --env-file or suzi.toml; available captures: {captures})"
    )
}

/// In the error of a dry run, which captures nothing, say that `producer` captures variable `name`
/// in a live run. Errors about other variables stay as they are.
pub(crate) fn explain_dry_run_capture(error: &str, name: &str, producer: &str) -> String {
    error.replace(
        &missing_var_message(name, NO_CAPTURES),
        &format!(
            "missing variable `{name}` in this dry run: request `{producer}` captures it, so its value is known only in a live run"
        ),
    )
}

fn template_expr(inner: &str) -> String {
    format!("{{{{{inner}}}}}")
}

pub(crate) fn apply_transform(name: &str, value: &str) -> String {
    match name {
        "base64" => STANDARD.encode(value.as_bytes()),
        "urlencode" => {
            let mut out = String::with_capacity(value.len());
            for byte in value.bytes() {
                if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
                    out.push(byte as char);
                } else {
                    let _ = write!(out, "%{byte:02X}");
                }
            }
            out
        }
        "json" => {
            let quoted = serde_json::to_string(value).expect("serializing a str cannot fail");
            quoted[1..quoted.len() - 1].to_string()
        }
        _ => unreachable!("transform names are validated before applying"),
    }
}

pub(crate) fn resolve_builtin(expr: &str) -> Result<String, String> {
    match expr {
        "$uuid" => generate_uuid_v4(expr),
        "$timestamp" => current_unix_secs(expr).map(|secs| secs.to_string()),
        "$isoTimestamp" => current_unix_secs(expr).map(format_iso_timestamp),
        _ => match expr.strip_prefix("$randomInt") {
            Some(rest)
                if rest.is_empty() || rest.chars().next().is_some_and(|c| c.is_whitespace()) =>
            {
                random_int(expr, rest.trim())
            }
            _ => Err(format!("unknown built-in variable `{expr}`")),
        },
    }
}

fn generate_uuid_v4(expr: &str) -> Result<String, String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|e| format!("failed to generate built-in `{expr}`: {e}"))?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(36);
    for (index, &byte) in bytes.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    Ok(out)
}

fn current_unix_secs(expr: &str) -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| {
            format!("failed to generate built-in `{expr}`: system time is before Unix epoch")
        })
}

fn format_iso_timestamp(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let time = secs % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        time / 3600,
        (time % 3600) / 60,
        time % 60
    )
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = if month <= 2 { y + 1 } else { y };
    (year, month, day)
}

fn random_int(expr: &str, args: &str) -> Result<String, String> {
    let parts: Vec<&str> = args.split_whitespace().collect();
    let decimal = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    if parts.len() != 2 || !parts.iter().all(|part| decimal(part)) {
        return Err(format!(
            "invalid built-in `{expr}`: expected `$randomInt <min> <max>` with non-negative decimal integers"
        ));
    }
    let min = parts[0]
        .parse::<u64>()
        .map_err(|_| format!("invalid built-in `{expr}`: min is out of range"))?;
    let max = parts[1]
        .parse::<u64>()
        .map_err(|_| format!("invalid built-in `{expr}`: max is out of range"))?;
    if min > max {
        return Err(format!("invalid built-in `{expr}`: min must be <= max"));
    }
    let value = random_inclusive(min, max)
        .map_err(|e| format!("failed to generate built-in `{expr}`: {e}"))?;
    Ok(value.to_string())
}

fn random_inclusive(min: u64, max: u64) -> Result<u64, getrandom::Error> {
    let span = (max as u128 - min as u128) + 1;
    let limit = (u128::MAX / span) * span;
    loop {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes)?;
        let value = u128::from_le_bytes(bytes);
        if value < limit {
            return Ok((min as u128 + value % span) as u64);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_trimmed_plain_and_capture_priority() {
        let captures = BTreeMap::from([("base_url".to_string(), "http://cap.example".to_string())]);
        let file_vars = BTreeMap::from([
            ("base_url".to_string(), "http://file.example".to_string()),
            ("file_only".to_string(), "fileval".to_string()),
        ]);
        let store = BTreeMap::from([("api_token".to_string(), "tok123".to_string())]);
        let vars = Vars::new(&captures, &file_vars, &store);
        // SAFETY: unique env var names, sequential within this test.
        unsafe { env::set_var("SUZI_TEST_BASE_URL", "http://env.example") };
        unsafe { env::set_var("SUZI_TEST_PLAIN", "envplain") };
        let mut known = Findings::new();
        let out = vars
            .resolve(
                "{{ base_url }}/x/{{ SUZI_TEST_PLAIN }}/{{token}}",
                &mut known,
            )
            .unwrap_err();
        assert!(out.contains("missing variable `token`"));
        assert!(out.contains("available captures: base_url"));
        let out = vars
            .resolve("{{ base_url }}/x/{{ SUZI_TEST_PLAIN }}", &mut known)
            .unwrap();
        assert_eq!(out, "http://cap.example/x/envplain");

        let mut known = Findings::new();
        let out = vars
            .resolve("Bearer {{ secret: api_token }}", &mut known)
            .unwrap();
        assert_eq!(out, "Bearer tok123");
        assert!(known.contains("tok123"));
        unsafe { env::remove_var("SUZI_TEST_BASE_URL") };
        unsafe { env::remove_var("SUZI_TEST_PLAIN") };
    }

    #[test]
    fn env_wins_for_plain_when_no_capture() {
        let captures = BTreeMap::new();
        let file_vars = BTreeMap::new();
        let store = BTreeMap::new();
        let vars = Vars::new(&captures, &file_vars, &store);
        unsafe { env::set_var("SUZI_TEST_ENV_ONLY", "yes") };
        let mut known = Findings::new();
        assert_eq!(
            vars.resolve("a={{SUZI_TEST_ENV_ONLY}}", &mut known)
                .unwrap(),
            "a=yes"
        );
        unsafe { env::remove_var("SUZI_TEST_ENV_ONLY") };
    }

    #[test]
    fn precedence_capture_over_file_over_env_and_file_values_not_known() {
        let captures = BTreeMap::from([("x".to_string(), "cap".to_string())]);
        let file_vars = BTreeMap::from([
            ("x".to_string(), "file".to_string()),
            ("y".to_string(), "filey".to_string()),
            ("z".to_string(), "filez".to_string()),
        ]);
        let store = BTreeMap::new();
        let vars = Vars::new(&captures, &file_vars, &store);
        unsafe { env::set_var("SUZI_TEST_FILE_Y", "env-y") };
        unsafe { env::set_var("SUZI_TEST_FILE_Z", "env-z") };
        let mut known = Findings::new();
        assert_eq!(
            vars.resolve(
                "{{x}}/{{y}}/{{SUZI_TEST_FILE_Y}}/{{SUZI_TEST_FILE_Z}}",
                &mut known
            )
            .unwrap(),
            "cap/filey/env-y/env-z"
        );
        assert!(known.is_empty());
        unsafe { env::remove_var("SUZI_TEST_FILE_Y") };
        unsafe { env::remove_var("SUZI_TEST_FILE_Z") };
    }

    #[test]
    fn missing_var_message_has_name_env_and_captures() {
        let captures = BTreeMap::from([
            ("a".to_string(), "1".to_string()),
            ("b".to_string(), "2".to_string()),
        ]);
        let file_vars = BTreeMap::new();
        let store = BTreeMap::new();
        let vars = Vars::new(&captures, &file_vars, &store);
        let mut known = Findings::new();
        let err = vars.resolve("{{nocapture_xyz}}", &mut known).unwrap_err();
        assert!(err.contains("`nocapture_xyz`"));
        assert!(err.contains("environment variable `nocapture_xyz`"));
        assert!(err.contains("available captures: a, b"));
        assert!(!err.contains(
            "nocapture_xyz` (set environment variable `nocapture_xyz`; available captures: none"
        ));
    }

    #[test]
    fn missing_secret_message_and_env_precedence() {
        let captures = BTreeMap::from([("tok".to_string(), "c".to_string())]);
        let file_vars = BTreeMap::new();
        let store = BTreeMap::from([("testvars_secret".to_string(), "storeval".to_string())]);
        let vars = Vars::new(&captures, &file_vars, &store);
        let mut known = Findings::new();
        let err = vars
            .resolve("{{secret:not_there_xyz}}", &mut known)
            .unwrap_err();
        assert!(err.contains("missing secret `not_there_xyz`"));
        assert!(err.contains("SUZI_SECRET_NOT_THERE_XYZ"));
        assert!(err.contains("suzi secret set not_there_xyz"));
        assert!(err.contains("available captures: tok"));

        unsafe { env::set_var("SUZI_SECRET_TESTVARS_SECRET", "envval") };
        let out = vars
            .resolve("{{secret:testvars_secret}}", &mut known)
            .unwrap();
        assert_eq!(out, "envval");
        assert!(known.contains("envval"));
        unsafe { env::remove_var("SUZI_SECRET_TESTVARS_SECRET") };
    }

    #[test]
    fn leaves_non_templates_literal() {
        let captures = BTreeMap::new();
        let file_vars = BTreeMap::new();
        let store = BTreeMap::new();
        let vars = Vars::new(&captures, &file_vars, &store);
        let mut known = Findings::new();
        assert_eq!(
            vars.resolve("{foo} {{unclosed", &mut known).unwrap(),
            "{foo} {{unclosed"
        );
    }

    #[test]
    fn unbalanced_nested_template_errors_before_resolving_inner_secret() {
        let captures = BTreeMap::new();
        let file_vars = BTreeMap::new();
        let store = BTreeMap::from([(
            "unclosed_secret".to_string(),
            "raw-unclosed-secret".to_string(),
        )]);
        let vars = Vars::new(&captures, &file_vars, &store);
        let mut known = Findings::new();
        let err = vars
            .resolve("{{base64:{{secret:unclosed_secret}}", &mut known)
            .unwrap_err();
        assert!(err.contains("unclosed `{{`"), "{err}");
        assert!(!err.contains("raw-unclosed-secret"), "{err}");
        assert!(known.is_empty());
    }

    #[test]
    fn mask_secret_refs_replaces_only_secret_placeholders() {
        assert_eq!(
            mask_secret_refs("{{base_url}}/x?t={{secret:api_token}}&p={{ secret: other }}"),
            "{{base_url}}/x?t=***&p=***"
        );
        assert_eq!(mask_secret_refs("no placeholders"), "no placeholders");
    }

    #[test]
    fn empty_template_name_errors() {
        let captures = BTreeMap::new();
        let file_vars = BTreeMap::new();
        let store = BTreeMap::new();
        let vars = Vars::new(&captures, &file_vars, &store);
        let mut known = Findings::new();
        assert!(vars.resolve("{{ }}", &mut known).is_err());
    }

    #[test]
    fn parse_env_file_supports_dotenv_subset() {
        let content = r#"# comment

export PLAIN = value with spaces
SINGLE='keep spaces # and \n literal'
DOUBLE="line\nnext\ttab\r\"quote\"\\slash"
EMPTY=
DUP=first
DUP=second
UNQUOTED=  trimmed  
"#;
        let vars = parse_env_file("vars.env", content).unwrap();
        assert_eq!(vars.get("PLAIN").unwrap(), "value with spaces");
        assert_eq!(vars.get("SINGLE").unwrap(), r"keep spaces # and \n literal");
        assert_eq!(
            vars.get("DOUBLE").unwrap(),
            "line\nnext\ttab\r\"quote\"\\slash"
        );
        assert_eq!(vars.get("EMPTY").unwrap(), "");
        assert_eq!(vars.get("DUP").unwrap(), "second");
        assert_eq!(vars.get("UNQUOTED").unwrap(), "trimmed");
        assert_eq!(vars.len(), 6);
    }

    #[test]
    fn parse_env_file_errors_include_path_line_and_message() {
        let cases = [
            ("NO_EQUALS\n", "env:1: expected `KEY=VALUE`"),
            ("OK=1\n1BAD=x\n", "env:2: invalid key"),
            ("OK=1\nBAD-KEY=x\n", "env:2: invalid key"),
            ("=value\n", "env:1: expected a key"),
            ("A=\"unterminated\n", "env:1: unterminated double-quoted"),
            ("A='unterminated\n", "env:1: unterminated single-quoted"),
            ("A=\"bad\\qescape\"\n", "env:1: unknown escape sequence"),
            (
                "A=\"ok\" trailing\n",
                "env:1: unexpected characters after closing double quote",
            ),
            (
                "A='ok' trailing\n",
                "env:1: unexpected characters after closing single quote",
            ),
            ("\n# c\nexport\n", "env:3: expected `KEY=VALUE`"),
        ];
        for (content, expected) in cases {
            let err = parse_env_file("env", content).unwrap_err();
            assert!(err.starts_with(expected), "{content:?} -> {err}");
        }
    }

    #[test]
    fn env_file_precedence_and_secret_known_values() {
        // SAFETY: unique env var names, sequential within this test.
        unsafe { env::remove_var("ENV_WINS") };
        unsafe { env::remove_var("SUZI_SECRET_ENV_SECRET") };
        let captures = BTreeMap::from([("CAP_ONLY".to_string(), "cap".to_string())]);
        let file_vars = BTreeMap::from([
            ("CAP_ONLY".to_string(), "file".to_string()),
            ("FILE_WINS".to_string(), "fileval".to_string()),
        ]);
        let store = BTreeMap::from([("env_secret".to_string(), "store-secret".to_string())]);
        let env_file = BTreeMap::from([
            ("CAP_ONLY".to_string(), "envfile".to_string()),
            ("FILE_WINS".to_string(), "envfile".to_string()),
            ("ENV_WINS".to_string(), "envfile".to_string()),
            (
                "SUZI_SECRET_ENV_SECRET".to_string(),
                "file-secret-value".to_string(),
            ),
            (
                "PLAIN_NOT_SECRET".to_string(),
                "plain-env-file-value".to_string(),
            ),
        ]);
        let vars = Vars::new(&captures, &file_vars, &store).with_env_file(&env_file);

        unsafe { env::set_var("ENV_WINS", "process") };
        let mut known = Findings::new();
        assert_eq!(
            vars.resolve(
                "{{CAP_ONLY}}/{{FILE_WINS}}/{{ENV_WINS}}/{{PLAIN_NOT_SECRET}}",
                &mut known
            )
            .unwrap(),
            "cap/fileval/process/plain-env-file-value"
        );
        assert!(known.is_empty());
        unsafe { env::remove_var("ENV_WINS") };

        let mut known = Findings::new();
        assert_eq!(vars.resolve("{{ENV_WINS}}", &mut known).unwrap(), "envfile");
        assert!(known.is_empty());

        let mut known = Findings::new();
        assert_eq!(
            vars.resolve("{{secret:env_secret}}", &mut known).unwrap(),
            "file-secret-value"
        );
        assert!(known.contains("file-secret-value"));

        unsafe { env::set_var("SUZI_SECRET_ENV_SECRET", "process-secret-value") };
        let mut known = Findings::new();
        assert_eq!(
            vars.resolve("{{secret:env_secret}}", &mut known).unwrap(),
            "process-secret-value"
        );
        assert!(known.contains("process-secret-value"));
        assert!(!known.contains("file-secret-value"));
        unsafe { env::remove_var("SUZI_SECRET_ENV_SECRET") };

        let no_env_file = Vars::new(&captures, &file_vars, &store);
        let mut known = Findings::new();
        assert_eq!(
            no_env_file
                .resolve("{{secret:env_secret}}", &mut known)
                .unwrap(),
            "store-secret"
        );
    }

    #[test]
    fn config_variables_sit_between_process_env_and_env_file_and_are_plain() {
        // SAFETY: unique env var names, sequential within this test.
        unsafe { env::remove_var("SUZI_TEST_CONFIG_ENV_WINS") };
        unsafe { env::remove_var("SUZI_SECRET_SUZI_TEST_CONFIG_SECRET") };
        let captures = BTreeMap::new();
        let file_vars = BTreeMap::new();
        let store = BTreeMap::new();
        let config_vars = BTreeMap::from([
            (
                "SUZI_TEST_CONFIG_ENV_WINS".to_string(),
                "config".to_string(),
            ),
            (
                "SUZI_TEST_CONFIG_ONLY".to_string(),
                "config-only".to_string(),
            ),
            (
                "SUZI_TEST_CONFIG_OVER_ENVFILE".to_string(),
                "config".to_string(),
            ),
            (
                "SUZI_TEST_CONFIG_SECRET".to_string(),
                "not-a-secret".to_string(),
            ),
        ]);
        let env_file = BTreeMap::from([
            (
                "SUZI_TEST_CONFIG_ENV_WINS".to_string(),
                "envfile".to_string(),
            ),
            (
                "SUZI_TEST_CONFIG_ONLY".to_string(),
                "envfile-only".to_string(),
            ),
            (
                "SUZI_TEST_CONFIG_OVER_ENVFILE".to_string(),
                "envfile".to_string(),
            ),
            (
                "SUZI_TEST_CONFIG_OVER_ENVFILE_ONLY".to_string(),
                "envfile-wins".to_string(),
            ),
        ]);
        let vars = Vars::new(&captures, &file_vars, &store)
            .with_config_vars(&config_vars)
            .with_env_file(&env_file);

        let mut known = Findings::new();
        assert_eq!(
            vars.resolve(
                "{{SUZI_TEST_CONFIG_OVER_ENVFILE}}/{{SUZI_TEST_CONFIG_OVER_ENVFILE_ONLY}}/{{SUZI_TEST_CONFIG_SECRET}}",
                &mut known
            )
            .unwrap(),
            "config/envfile-wins/not-a-secret"
        );
        assert!(known.is_empty());

        unsafe { env::set_var("SUZI_TEST_CONFIG_ENV_WINS", "process") };
        let mut known = Findings::new();
        assert_eq!(
            vars.resolve("{{SUZI_TEST_CONFIG_ENV_WINS}}", &mut known)
                .unwrap(),
            "process"
        );
        assert!(known.is_empty());
        unsafe { env::remove_var("SUZI_TEST_CONFIG_ENV_WINS") };

        let mut known = Findings::new();
        assert_eq!(
            vars.resolve("{{SUZI_TEST_CONFIG_ENV_WINS}}", &mut known)
                .unwrap(),
            "config"
        );
        assert!(known.is_empty());

        let mut known = Findings::new();
        let err = vars
            .resolve("{{secret:SUZI_TEST_CONFIG_SECRET}}", &mut known)
            .unwrap_err();
        assert!(err.contains("SUZI_SECRET_SUZI_TEST_CONFIG_SECRET"), "{err}");
        assert!(known.is_empty());
    }

    fn assert_uuid_v4(value: &str) {
        let bytes = value.as_bytes();
        assert_eq!(bytes.len(), 36, "{value}");
        assert!(
            bytes.iter().enumerate().all(|(index, &byte)| {
                if matches!(index, 8 | 13 | 18 | 23) {
                    byte == b'-'
                } else {
                    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
                }
            }),
            "{value}"
        );
        assert_eq!(bytes[14], b'4', "{value}");
        assert!(matches!(bytes[19], b'8' | b'9' | b'a' | b'b'), "{value}");
    }

    #[test]
    fn builtin_uuid_formats_caches_and_refreshes_per_resolver() {
        let captures = BTreeMap::new();
        let file_vars = BTreeMap::new();
        let store = BTreeMap::new();
        let vars = Vars::new(&captures, &file_vars, &store);
        let mut known = Findings::new();
        let out = vars
            .resolve("{{$uuid}}|{{ $uuid }}|{{$uuid}}", &mut known)
            .unwrap();
        let parts: Vec<&str> = out.split('|').collect();
        assert_uuid_v4(parts[0]);
        assert_eq!(parts[0], parts[1]);
        assert_eq!(parts[0], parts[2]);
        assert!(known.is_empty());

        let next = Vars::new(&captures, &file_vars, &store)
            .resolve("{{$uuid}}", &mut known)
            .unwrap();
        assert_uuid_v4(&next);
        assert_ne!(parts[0], next);
    }

    #[test]
    fn builtin_timestamps_format_and_cache_within_resolver() {
        let captures = BTreeMap::new();
        let file_vars = BTreeMap::new();
        let store = BTreeMap::new();
        let vars = Vars::new(&captures, &file_vars, &store);
        let before = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut known = Findings::new();
        let out = vars
            .resolve(
                "{{$timestamp}}|{{$timestamp}}|{{$isoTimestamp}}",
                &mut known,
            )
            .unwrap();
        let after = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let parts: Vec<&str> = out.split('|').collect();
        assert_eq!(parts[0], parts[1]);
        let timestamp: u64 = parts[0].parse().unwrap();
        assert!(
            (before..=after).contains(&timestamp),
            "{} not in {before}..={after}",
            parts[0]
        );
        assert!(
            regex::Regex::new(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
                .unwrap()
                .is_match(parts[2]),
            "{}",
            parts[2]
        );
        assert!(known.is_empty());

        assert_eq!(format_iso_timestamp(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_iso_timestamp(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(format_iso_timestamp(1_700_000_000), "2023-11-14T22:13:20Z");
    }

    #[test]
    fn builtin_random_int_is_inclusive_cached_and_independent() {
        let captures = BTreeMap::new();
        let file_vars = BTreeMap::new();
        let store = BTreeMap::new();
        let vars = Vars::new(&captures, &file_vars, &store);
        let mut known = Findings::new();
        let out = vars
            .resolve(
                "{{$randomInt 0 0}}|{{$randomInt 7 7}}|{{$randomInt 10 20}}|{{ $randomInt 10 20 }}",
                &mut known,
            )
            .unwrap();
        let parts: Vec<&str> = out.split('|').collect();
        assert_eq!(parts[0], "0");
        assert_eq!(parts[1], "7");
        assert_eq!(parts[2], parts[3]);
        let value: u64 = parts[2].parse().unwrap();
        assert!((10..=20).contains(&value), "{value}");
        assert!(known.is_empty());

        for _ in 0..32 {
            let fresh = Vars::new(&captures, &file_vars, &store)
                .resolve("{{$randomInt 1 3}}", &mut known)
                .unwrap();
            let value: u64 = fresh.parse().unwrap();
            assert!((1..=3).contains(&value), "{value}");
        }
    }

    #[test]
    fn builtin_errors_name_the_expression_and_fail() {
        let captures = BTreeMap::new();
        let file_vars = BTreeMap::new();
        let store = BTreeMap::new();
        let vars = Vars::new(&captures, &file_vars, &store);
        let mut known = Findings::new();
        for expr in [
            "$bogus",
            "$UUID",
            "$uuid extra",
            "$timestamp 1",
            "$isoTimestamp extra",
            "$randomInt",
            "$randomInt 1",
            "$randomInt 1 2 3",
            "$randomInt -1 2",
            "$randomInt 1 -2",
            "$randomInt a b",
            "$randomInt 1.0 2",
            "$randomInt 2 1",
            "$randomInt 18446744073709551616 1",
        ] {
            let template = format!("x{{{{{expr}}}}}");
            let err = vars.resolve(&template, &mut known).unwrap_err();
            assert!(err.contains(expr), "{expr:?}: {err}");
            assert!(!err.contains("missing variable"), "{expr:?}: {err}");
        }
        assert!(known.is_empty());
    }

    #[test]
    fn plain_defaults_use_fallback_only_when_unavailable_with_existing_precedence() {
        // SAFETY: unique env var names, sequential within this test.
        unsafe { env::set_var("SUZI_TEST_DEFAULT_PROCESS", "process") };
        unsafe { env::set_var("SUZI_TEST_DEFAULT_EMPTY_ENV", "") };
        let captures = BTreeMap::from([
            ("CAP".to_string(), "cap".to_string()),
            ("EMPTY_CAP".to_string(), String::new()),
        ]);
        let file_vars = BTreeMap::from([
            ("CAP".to_string(), "filecap".to_string()),
            ("FILE".to_string(), "file".to_string()),
            ("EMPTY_FILE".to_string(), String::new()),
        ]);
        let store = BTreeMap::new();
        let config_vars = BTreeMap::from([
            ("CAP".to_string(), "configcap".to_string()),
            ("FILE".to_string(), "configfile".to_string()),
            ("CONFIG".to_string(), "config".to_string()),
            ("EMPTY_CONFIG".to_string(), String::new()),
        ]);
        let env_file = BTreeMap::from([
            ("CAP".to_string(), "envfilecap".to_string()),
            ("FILE".to_string(), "envfilefile".to_string()),
            ("CONFIG".to_string(), "envfileconfig".to_string()),
            ("ENVFILE".to_string(), "envfile".to_string()),
            ("EMPTY_ENVFILE".to_string(), String::new()),
        ]);
        let vars = Vars::new(&captures, &file_vars, &store)
            .with_config_vars(&config_vars)
            .with_env_file(&env_file);
        let mut known = Findings::new();
        assert_eq!(
            vars.resolve(
                "{{CAP ?? fallback}}/{{FILE ?? fallback}}/{{SUZI_TEST_DEFAULT_PROCESS ?? fallback}}/{{CONFIG ?? fallback}}/{{ENVFILE ?? fallback}}/{{EMPTY_CAP ?? fallback}}/{{EMPTY_FILE ?? fallback}}/{{SUZI_TEST_DEFAULT_EMPTY_ENV ?? fallback}}/{{EMPTY_CONFIG ?? fallback}}/{{EMPTY_ENVFILE ?? fallback}}",
                &mut known
            )
            .unwrap(),
            "cap/file/process/config/envfile/////"
        );
        assert!(known.is_empty());
        assert_eq!(
            vars.resolve("{{MISSING ?? fallback}}", &mut known).unwrap(),
            "fallback"
        );
        assert_eq!(
            vars.resolve("{{MISSING??fallback}}", &mut known).unwrap(),
            "fallback"
        );
        assert_eq!(
            vars.resolve("{{ MISSING ??   padded value   }}", &mut known)
                .unwrap(),
            "padded value"
        );
        assert_eq!(vars.resolve("{{MISSING ??}}", &mut known).unwrap(), "");
        assert_eq!(vars.resolve("{{MISSING ??   }}", &mut known).unwrap(), "");
        assert_eq!(
            vars.resolve("{{MISSING ?? a??b}}", &mut known).unwrap(),
            "a??b"
        );
        assert!(known.is_empty());

        let err = vars
            .resolve("{{MISSING ?? {{OTHER}}}}", &mut known)
            .unwrap_err();
        assert!(err.contains("nested templates"), "{err}");
        assert!(err.contains("MISSING ?? {{OTHER"), "{err}");
        let err = vars.resolve("{{ ?? fallback }}", &mut known).unwrap_err();
        assert!(err.contains("empty variable name"), "{err}");
        let err = vars
            .resolve("{{$uuid ?? fallback}}", &mut known)
            .unwrap_err();
        assert!(err.contains("$uuid ?? fallback"), "{err}");
        unsafe { env::remove_var("SUZI_TEST_DEFAULT_PROCESS") };
        unsafe { env::remove_var("SUZI_TEST_DEFAULT_EMPTY_ENV") };
    }

    #[test]
    fn secret_templates_reject_defaults_and_still_resolve_normally() {
        let captures = BTreeMap::new();
        let file_vars = BTreeMap::new();
        let store = BTreeMap::from([("api_token".to_string(), "tok123".to_string())]);
        let vars = Vars::new(&captures, &file_vars, &store);
        let mut known = Findings::new();
        for template in [
            "{{secret:api_token ?? fallback}}",
            "{{ secret: api_token??fallback }}",
            "{{secret:missing ?? fallback}}",
        ] {
            let err = vars.resolve(template, &mut known).unwrap_err();
            assert!(err.contains("secret"), "{template}: {err}");
            assert!(err.contains("??"), "{template}: {err}");
            assert!(
                err.contains("unsupported secret template"),
                "{template}: {err}"
            );
        }
        assert!(known.is_empty());
        let out = vars
            .resolve("Bearer {{secret:api_token}}", &mut known)
            .unwrap();
        assert_eq!(out, "Bearer tok123");
        assert!(known.contains("tok123"));
    }

    #[test]
    fn transforms_resolve_nested_secrets_captures_builtins_and_edge_values() {
        let captures = BTreeMap::from([
            ("text".to_string(), "a\"b\\c\nü?&= /".to_string()),
            ("empty".to_string(), String::new()),
        ]);
        let file_vars = BTreeMap::new();
        let store = BTreeMap::from([("TRANSFORM_TOKEN".to_string(), "s3cr\"et?ü".to_string())]);
        let vars = Vars::new(&captures, &file_vars, &store);
        let mut known = Findings::new();

        let expected_json = {
            let quoted = serde_json::to_string(&captures["text"]).unwrap();
            quoted[1..quoted.len() - 1].to_string()
        };
        assert_eq!(
            vars.resolve("{{json:{{text}}}}", &mut known).unwrap(),
            expected_json
        );
        assert_eq!(
            vars.resolve("{{urlencode:{{text}}}}", &mut known).unwrap(),
            "a%22b%5Cc%0A%C3%BC%3F%26%3D%20%2F"
        );
        assert_eq!(
            vars.resolve("{{base64:{{text}}}}", &mut known).unwrap(),
            STANDARD.encode(captures["text"].as_bytes())
        );
        assert!(known.contains(&expected_json));

        let nested = vars
            .resolve(
                "{{base64:{{urlencode:{{secret:TRANSFORM_TOKEN}}}}}}",
                &mut known,
            )
            .unwrap();
        let encoded_percent = "s3cr%22et%3F%C3%BC";
        assert_eq!(nested, STANDARD.encode(encoded_percent));
        assert!(known.contains("s3cr\"et?ü"));
        assert!(known.contains(encoded_percent));
        assert!(known.contains(&nested));

        assert_eq!(
            vars.resolve(
                "{{base64:}}|{{urlencode:}}|{{json:}}|{{base64:{{empty}}}}",
                &mut known
            )
            .unwrap(),
            "|||"
        );
        let encoded_uuid = vars.resolve("{{base64:{{$uuid}}}}", &mut known).unwrap();
        let decoded_uuid = String::from_utf8(STANDARD.decode(encoded_uuid).unwrap()).unwrap();
        assert_eq!(decoded_uuid.len(), 36);
        assert_eq!(decoded_uuid.split('-').count(), 5);
        let err = vars
            .resolve("{{bogus:{{secret:TRANSFORM_TOKEN}}}}", &mut known)
            .unwrap_err();
        assert!(err.contains("unknown template transform `bogus`"), "{err}");
        for bad in ["{{base64}}", "{{urlencode}}", "{{json}}"] {
            let err = vars.resolve(bad, &mut known).unwrap_err();
            assert!(err.contains("malformed template transform"), "{bad}: {err}");
        }
        assert_eq!(
            template_refs("{{base64:{{secret:TRANSFORM_TOKEN}}}}/{{urlencode:{{CAP}}}}"),
            vec![
                ("TRANSFORM_TOKEN".to_string(), true),
                ("CAP".to_string(), false)
            ]
        );
        assert_eq!(
            mask_secret_refs(
                "{{base64:{{secret:TRANSFORM_TOKEN}}}}/{{json:{{CAP}}}}/{{secret:OTHER}}"
            ),
            "***/{{json:{{CAP}}}}/***"
        );
    }
}
