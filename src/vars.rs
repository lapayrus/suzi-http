use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::sync::LazyLock;

use regex::Regex;

use crate::secrets;

static TEMPLATE_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\{\{[^}]+\}\}").unwrap());

/// Replace `{{secret:NAME}}` placeholders with `***`, leaving other placeholders literal.
pub fn mask_secret_refs(input: &str) -> String {
    TEMPLATE_RE
        .replace_all(input, |caps: &regex::Captures| {
            let full = caps.get(0).unwrap().as_str();
            let inner = full[2..full.len() - 2].trim();
            if inner.starts_with("secret:") {
                "***".to_string()
            } else {
                full.to_string()
            }
        })
        .into_owned()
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
            Some(rest) if rest.chars().next().is_some_and(|c| c.is_whitespace()) => rest.trim_start(),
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
                            return Err(err("unknown escape sequence (supported: \\n, \\r, \\t, \\\", \\\\)"))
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

/// Run-scoped variable resolver: captured values > file variables > process env > selected
/// environment variables > env-file.
pub struct Vars<'a> {
    pub captures: &'a BTreeMap<String, String>,
    pub file_vars: &'a BTreeMap<String, String>,
    pub store: &'a BTreeMap<String, String>,
    pub config_vars: Option<&'a BTreeMap<String, String>>,
    pub env_file: Option<&'a BTreeMap<String, String>>,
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

    /// Resolve every `{{...}}` placeholder in `input`. Records resolved secret values in `known`.
    pub fn resolve(&self, input: &str, known: &mut BTreeSet<String>) -> Result<String, String> {
        let mut out = String::with_capacity(input.len());
        let mut last = 0;
        for m in TEMPLATE_RE.find_iter(input) {
            out.push_str(&input[last..m.start()]);
            let inner = input[m.start() + 2..m.end() - 2].trim();
            if let Some(secret_rest) = inner.strip_prefix("secret:") {
                let name = secret_rest.trim();
                let value = secrets::resolve_secret_with_env(name, self.store, self.env_file, known).map_err(|e| {
                    if e.starts_with("missing secret") {
                        format!("{e}; available captures: {}", self.capture_names())
                    } else {
                        e
                    }
                })?;
                out.push_str(&value);
            } else if inner.is_empty() {
                return Err("empty variable reference `{{}}`".to_string());
            } else if let Some(v) = self.captures.get(inner) {
                out.push_str(v);
            } else if let Some(v) = self.file_vars.get(inner) {
                out.push_str(v);
            } else if let Ok(v) = env::var(inner) {
                out.push_str(&v);
            } else if let Some(v) = self.config_vars.and_then(|vars| vars.get(inner)) {
                out.push_str(v);
            } else if let Some(v) = self.env_file.and_then(|env| env.get(inner)) {
                out.push_str(v);
            } else {
                return Err(self.missing_var_message(inner));
            }
            last = m.end();
        }
        out.push_str(&input[last..]);
        Ok(out)
    }

    fn missing_var_message(&self, name: &str) -> String {
        format!(
            "missing variable `{name}` (set environment variable `{name}` or provide it in --env-file or suzi.toml; available captures: {})",
            self.capture_names()
        )
    }

    fn capture_names(&self) -> String {
        if self.captures.is_empty() {
            "none".to_string()
        } else {
            self.captures.keys().cloned().collect::<Vec<_>>().join(", ")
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
        let mut known = BTreeSet::new();
        let out = vars
            .resolve("{{ base_url }}/x/{{ SUZI_TEST_PLAIN }}/{{token}}", &mut known)
            .unwrap_err();
        assert!(out.contains("missing variable `token`"));
        assert!(out.contains("available captures: base_url"));
        let out = vars
            .resolve("{{ base_url }}/x/{{ SUZI_TEST_PLAIN }}", &mut known)
            .unwrap();
        assert_eq!(out, "http://cap.example/x/envplain");

        let mut known = BTreeSet::new();
        let out = vars.resolve("Bearer {{ secret: api_token }}", &mut known).unwrap();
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
        let mut known = BTreeSet::new();
        assert_eq!(vars.resolve("a={{SUZI_TEST_ENV_ONLY}}", &mut known).unwrap(), "a=yes");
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
        let mut known = BTreeSet::new();
        assert_eq!(
            vars.resolve("{{x}}/{{y}}/{{SUZI_TEST_FILE_Y}}/{{SUZI_TEST_FILE_Z}}", &mut known)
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
        let mut known = BTreeSet::new();
        let err = vars.resolve("{{nocapture_xyz}}", &mut known).unwrap_err();
        assert!(err.contains("`nocapture_xyz`"));
        assert!(err.contains("environment variable `nocapture_xyz`"));
        assert!(err.contains("available captures: a, b"));
        assert!(!err.contains("nocapture_xyz` (set environment variable `nocapture_xyz`; available captures: none"));
    }

    #[test]
    fn missing_secret_message_and_env_precedence() {
        let captures = BTreeMap::from([("tok".to_string(), "c".to_string())]);
        let file_vars = BTreeMap::new();
        let store = BTreeMap::from([("testvars_secret".to_string(), "storeval".to_string())]);
        let vars = Vars::new(&captures, &file_vars, &store);
        let mut known = BTreeSet::new();
        let err = vars.resolve("{{secret:not_there_xyz}}", &mut known).unwrap_err();
        assert!(err.contains("missing secret `not_there_xyz`"));
        assert!(err.contains("SUZI_SECRET_NOT_THERE_XYZ"));
        assert!(err.contains("suzi secret set not_there_xyz"));
        assert!(err.contains("available captures: tok"));

        unsafe { env::set_var("SUZI_SECRET_TESTVARS_SECRET", "envval") };
        let out = vars.resolve("{{secret:testvars_secret}}", &mut known).unwrap();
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
        let mut known = BTreeSet::new();
        assert_eq!(vars.resolve("{foo} {{unclosed", &mut known).unwrap(), "{foo} {{unclosed");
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
        let mut known = BTreeSet::new();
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
        assert_eq!(vars.get("DOUBLE").unwrap(), "line\nnext\ttab\r\"quote\"\\slash");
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
            ("A=\"ok\" trailing\n", "env:1: unexpected characters after closing double quote"),
            ("A='ok' trailing\n", "env:1: unexpected characters after closing single quote"),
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
            ("SUZI_SECRET_ENV_SECRET".to_string(), "file-secret-value".to_string()),
            ("PLAIN_NOT_SECRET".to_string(), "plain-env-file-value".to_string()),
        ]);
        let vars = Vars::new(&captures, &file_vars, &store).with_env_file(&env_file);

        unsafe { env::set_var("ENV_WINS", "process") };
        let mut known = BTreeSet::new();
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

        let mut known = BTreeSet::new();
        assert_eq!(vars.resolve("{{ENV_WINS}}", &mut known).unwrap(), "envfile");
        assert!(known.is_empty());

        let mut known = BTreeSet::new();
        assert_eq!(
            vars.resolve("{{secret:env_secret}}", &mut known).unwrap(),
            "file-secret-value"
        );
        assert!(known.contains("file-secret-value"));

        unsafe { env::set_var("SUZI_SECRET_ENV_SECRET", "process-secret-value") };
        let mut known = BTreeSet::new();
        assert_eq!(
            vars.resolve("{{secret:env_secret}}", &mut known).unwrap(),
            "process-secret-value"
        );
        assert!(known.contains("process-secret-value"));
        assert!(!known.contains("file-secret-value"));
        unsafe { env::remove_var("SUZI_SECRET_ENV_SECRET") };

        let no_env_file = Vars::new(&captures, &file_vars, &store);
        let mut known = BTreeSet::new();
        assert_eq!(
            no_env_file.resolve("{{secret:env_secret}}", &mut known).unwrap(),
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
            ("SUZI_TEST_CONFIG_ENV_WINS".to_string(), "config".to_string()),
            ("SUZI_TEST_CONFIG_ONLY".to_string(), "config-only".to_string()),
            ("SUZI_TEST_CONFIG_OVER_ENVFILE".to_string(), "config".to_string()),
            ("SUZI_TEST_CONFIG_SECRET".to_string(), "not-a-secret".to_string()),
        ]);
        let env_file = BTreeMap::from([
            ("SUZI_TEST_CONFIG_ENV_WINS".to_string(), "envfile".to_string()),
            ("SUZI_TEST_CONFIG_ONLY".to_string(), "envfile-only".to_string()),
            ("SUZI_TEST_CONFIG_OVER_ENVFILE".to_string(), "envfile".to_string()),
            ("SUZI_TEST_CONFIG_OVER_ENVFILE_ONLY".to_string(), "envfile-wins".to_string()),
        ]);
        let vars = Vars::new(&captures, &file_vars, &store)
            .with_config_vars(&config_vars)
            .with_env_file(&env_file);

        let mut known = BTreeSet::new();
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
        let mut known = BTreeSet::new();
        assert_eq!(
            vars.resolve("{{SUZI_TEST_CONFIG_ENV_WINS}}", &mut known).unwrap(),
            "process"
        );
        assert!(known.is_empty());
        unsafe { env::remove_var("SUZI_TEST_CONFIG_ENV_WINS") };

        let mut known = BTreeSet::new();
        assert_eq!(
            vars.resolve("{{SUZI_TEST_CONFIG_ENV_WINS}}", &mut known).unwrap(),
            "config"
        );
        assert!(known.is_empty());

        let mut known = BTreeSet::new();
        let err = vars
            .resolve("{{secret:SUZI_TEST_CONFIG_SECRET}}", &mut known)
            .unwrap_err();
        assert!(err.contains("SUZI_SECRET_SUZI_TEST_CONFIG_SECRET"), "{err}");
        assert!(known.is_empty());
    }
}
