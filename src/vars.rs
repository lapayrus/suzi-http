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

/// Run-scoped variable resolver: captured values > file variables > process env.
pub struct Vars<'a> {
    pub captures: &'a BTreeMap<String, String>,
    pub file_vars: &'a BTreeMap<String, String>,
    pub store: &'a BTreeMap<String, String>,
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
        }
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
                let value = secrets::resolve_secret(name, self.store, known).map_err(|e| {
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
            "missing variable `{name}` (set environment variable `{name}`; available captures: {})",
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
}
