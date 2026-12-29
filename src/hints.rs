//! Suggestions for error messages: "did you mean" names and expected directive syntax.
//!
//! Hints are built only from the schema and from names the caller can already list. They never
//! repeat what the user typed, which may be a credential.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::LazyLock;

use serde_json::Value;

use crate::parser::directive_keyword;
use crate::redact::Redactor;

/// Most names one hint lists.
const MAX_LISTED: usize = 5;
/// Longer names are never suggested.
const MAX_NAME_CHARS: usize = 80;
const SECRET_ENV_PREFIX: &str = "SUZI_SECRET_";

fn directives() -> &'static [Value] {
    static SCHEMA: LazyLock<Value> = LazyLock::new(crate::schema::schema_value);
    SCHEMA["http"]["directives"]
        .as_array()
        .map_or(&[], Vec::as_slice)
}

/// Syntax for a line rejected because of how it is written, not where it is or what surrounds it.
pub(crate) fn expected_syntax(line: &str, message: &str) -> Option<String> {
    if message.starts_with("malformed request line") {
        return Some("METHOD URL".to_string());
    }
    // Errors about WebSocket steps say what they expect.
    if line.starts_with("===") {
        return None;
    }
    if message.starts_with("malformed header") {
        return Some("Name: value".to_string());
    }
    if !message.starts_with("malformed") && !message.starts_with("invalid") {
        return None;
    }
    let Some(directive) = line.trim().strip_prefix("# @") else {
        return Some("@name = value".to_string());
    };
    let keyword = directive_keyword(directive);
    directives().iter().find(|entry| entry["name"] == keyword)?["syntax"]
        .as_str()
        .map(str::to_string)
}

/// Hint for a rejected `.http` line. Made of schema text only.
pub(crate) fn parse_hint(line: &str, message: &str) -> Option<String> {
    if message.starts_with("unsupported JetBrains file body syntax") {
        return Some("use `# @body-file path` to load the body from a file".to_string());
    }
    if message.starts_with("unsupported JetBrains response handler syntax") {
        return Some(
            "use `# @assert` or `# @capture` for response checks and captures".to_string(),
        );
    }
    if let Some(expected) = expected_syntax(line, message) {
        return Some(format!("expected syntax: {expected}"));
    }
    if !message.starts_with("unknown directive") {
        return None;
    }
    let keyword = directive_keyword(line.trim().strip_prefix("# @")?);
    let names = directives()
        .iter()
        .filter_map(|entry| entry["name"].as_str());
    let close = closest(&[keyword], names);
    if close.is_empty() {
        return Some("`suzi schema` lists the supported directives".to_string());
    }
    let close: Vec<String> = close.iter().map(|name| format!("`# @{name}`")).collect();
    Some(format!("did you mean {}?", close.join(" or ")))
}

/// Hint for `typed` values that match none of `names`: the closest ones, else what exists.
/// `kind` is the singular noun, such as `tag`.
pub(crate) fn suggest(
    kind: &str,
    typed: &[&str],
    names: &BTreeSet<&str>,
    redactor: &Redactor,
) -> Option<String> {
    if names.is_empty() {
        return Some(format!("no {kind}s are defined"));
    }
    // A name that needs redaction is of no use as a suggestion.
    let usable: Vec<&str> = names
        .iter()
        .copied()
        .filter(|name| {
            !name.is_empty()
                && name.chars().count() <= MAX_NAME_CHARS
                && !name.chars().any(char::is_control)
                && redactor.redact(name) == *name
        })
        .collect();
    let quoted = |names: &[&str]| -> Vec<String> {
        names
            .iter()
            .take(MAX_LISTED)
            .map(|name| format!("`{name}`"))
            .collect()
    };
    let close = quoted(&closest(typed, usable.iter().copied()));
    if !close.is_empty() {
        return Some(format!("did you mean {kind} {}?", close.join(" or ")));
    }
    let listed = quoted(&usable);
    if listed.is_empty() {
        return None;
    }
    let more = match names.len() - listed.len() {
        0 => String::new(),
        more => format!(" and {more} more"),
    };
    Some(format!("available {kind}s: {}{more}", listed.join(", ")))
}

/// Redactor for hints about names: `SUZI_SECRET_*` values from the process and `env_file`, and the
/// project's file secret store. `None` when the store cannot be read, so its values are unknown.
pub(crate) fn redactor(root: &Path, env_file: &BTreeMap<String, String>) -> Option<Redactor> {
    let stored = crate::secrets::load_store_readonly(root).ok()?;
    let from_file = env_file
        .iter()
        .filter(|(name, _)| name.starts_with(SECRET_ENV_PREFIX))
        .map(|(_, value)| value.clone());
    Some(Redactor::new(
        process_secret_values()
            .chain(from_file)
            .chain(stored.into_values()),
    ))
}

/// Values of `SUZI_SECRET_*` variables in the process environment.
pub(crate) fn process_secret_values() -> impl Iterator<Item = String> {
    std::env::vars_os().filter_map(|(name, value)| {
        name.to_str()?
            .starts_with(SECRET_ENV_PREFIX)
            .then_some(())?;
        value.into_string().ok()
    })
}

/// Names within a small edit distance of any typed value, closest first.
fn closest<'a>(typed: &[&str], names: impl Iterator<Item = &'a str>) -> Vec<&'a str> {
    let typed: Vec<Vec<char>> = typed
        .iter()
        .map(|value| lowercase(value))
        .filter(|value| value.len() <= MAX_NAME_CHARS)
        .collect();
    let mut close: Vec<(usize, &str)> = names
        .filter_map(|name| {
            let chars = lowercase(name);
            let distance = typed
                .iter()
                .filter_map(|value| {
                    let longest = value.len().max(chars.len());
                    let limit = (longest / 3).max(1);
                    if value.len().abs_diff(chars.len()) > limit {
                        return None;
                    }
                    let distance = edit_distance(value, &chars);
                    // Replacing every character is not a typo, however short the name.
                    (distance <= limit && distance < longest).then_some(distance)
                })
                .min()?;
            Some((distance, name))
        })
        .collect();
    close.sort_unstable();
    close.into_iter().map(|(_, name)| name).collect()
}

fn lowercase(value: &str) -> Vec<char> {
    value.chars().flat_map(char::to_lowercase).collect()
}

/// Insertions, deletions, substitutions, and swaps of neighbours that turn `a` into `b`.
fn edit_distance(a: &[char], b: &[char]) -> usize {
    let mut before_previous = vec![0; b.len() + 1];
    let mut previous: Vec<usize> = (0..=b.len()).collect();
    for i in 1..=a.len() {
        let mut current = vec![i; b.len() + 1];
        for j in 1..=b.len() {
            let substitution = previous[j - 1] + usize::from(a[i - 1] != b[j - 1]);
            current[j] = substitution.min(previous[j] + 1).min(current[j - 1] + 1);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                current[j] = current[j].min(before_previous[j - 2] + 1);
            }
        }
        before_previous = std::mem::replace(&mut previous, current);
    }
    previous[b.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn suggestion(typed: &[&str], names: &[&str]) -> Option<String> {
        let redactor = Redactor::new(["dummy-secret".to_string()]);
        suggest("tag", typed, &names.iter().copied().collect(), &redactor)
    }

    #[test]
    fn distance_counts_edits_and_swaps() {
        for (a, b, expected) in [
            ("", "", 0),
            ("", "ab", 2),
            ("asert", "assert", 1),
            ("prdo", "prod", 1),
            ("kitten", "sitting", 3),
        ] {
            assert_eq!(edit_distance(&lowercase(a), &lowercase(b)), expected);
            assert_eq!(edit_distance(&lowercase(b), &lowercase(a)), expected);
        }
    }

    #[test]
    fn suggests_close_names_else_lists_a_capped_number() {
        for (typed, names, expected) in [
            (&["aa"][..], &["a"][..], "did you mean tag `a`?"),
            (&["SMOKE"], &["smoke", "slow"], "did you mean tag `smoke`?"),
            (
                &["prdo", "dve"],
                &["dev", "prod", "other"],
                "did you mean tag `dev` or `prod`?",
            ),
            (&["b"], &["a"], "available tags: `a`"),
            (
                &["zzz"],
                &["a1", "a2", "a3", "a4", "a5", "a6", "a7"],
                "available tags: `a1`, `a2`, `a3`, `a4`, `a5` and 2 more",
            ),
            (&["zzz"], &[], "no tags are defined"),
        ] {
            assert_eq!(suggestion(typed, names).as_deref(), Some(expected));
        }
        let many: Vec<String> = (0..9).map(|n| format!("login-{n}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        let hint = suggestion(&["login-x"], &many).unwrap();
        assert_eq!(hint.matches("login-").count(), MAX_LISTED, "{hint}");
    }

    #[test]
    fn never_suggests_secrets_control_characters_or_long_names() {
        let long = "x".repeat(MAX_NAME_CHARS + 1);
        let unusable = ["dummy-secret", "a\u{1b}[31m", &long];
        assert_eq!(suggestion(&["dummy-secrets"], &unusable), None);
        let hint = suggestion(&["dummy-secrets"], &["dummy-secret", "ok"]).unwrap();
        assert_eq!(hint, "available tags: `ok` and 1 more");
    }

    #[test]
    fn parse_hints_use_schema_text_only() {
        let unknown = "unknown directive: `# @x`";
        assert_eq!(
            parse_hint("  # @asert dummy-typed", unknown).as_deref(),
            Some("did you mean `# @assert`?")
        );
        assert_eq!(
            parse_hint("# @dummytyped x", unknown).as_deref(),
            Some("`suzi schema` lists the supported directives")
        );
        assert_eq!(
            parse_hint("# @timeout dummy-typed", "malformed @timeout directive").as_deref(),
            Some("expected syntax: # @timeout <secs>")
        );
        assert_eq!(parse_hint("# @stream", "duplicate @stream directive"), None);
    }
}
