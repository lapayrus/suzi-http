//! No supported spelling of a known value survives redaction, and redacting twice changes nothing.
//!
//! Input: line 1 is the first secret and line 2 the second (either may be empty; `\n` stands for
//! a line break), line 3 is a repeat count, and the rest is the body. In the body, `$` and a
//! letter from `spell` insert the first secret in that spelling, `$$` and a letter the second.
#![no_main]

mod codec;

use codec::{spell, survives};
use libfuzzer_sys::fuzz_target;
use suzi_http::redact::Redactor;

const MAX_BODY: usize = 4 * 1024;

fuzz_target!(|input: &str| {
    let mut parts = input.splitn(4, '\n');
    let mut secret = || {
        // The marker is made of `*`, so a value with one can match the marker itself.
        let text = parts.next().unwrap_or("").replace("\\n", "\n");
        text.replace('*', "")
    };
    let secrets = [secret(), secret()];
    let repeat = 1 + parts.next().and_then(|n| n.parse::<u8>().ok()).unwrap_or(0) as usize;
    let template = parts.next().unwrap_or("");
    let redactor = Redactor::new(secrets.iter().cloned());

    // What the body holds without the inserted secrets. Text that already spells a secret by
    // itself, in a mixture of encodings, says nothing about the supported ones.
    let mut body = String::new();
    let mut plain = String::new();
    let mut chars = template.chars();
    while let Some(ch) = chars.next() {
        let mut kind = (ch == '$').then(|| chars.next()).flatten();
        let mut secret = &secrets[0];
        if kind == Some('$') {
            kind = chars.next();
            secret = &secrets[1];
        }
        match kind.and_then(|kind| spell(secret, kind)) {
            Some(spelling) if !secret.is_empty() => {
                assert!(
                    survives(&spelling, secret),
                    "the decoder does not know {spelling:?} for {secret:?}"
                );
                // On its own, the whole spelling goes, not just enough to break it.
                let alone = redactor.redact(&spelling);
                if kind.is_some_and(|kind| !codec::is_embedded(kind)) && secret.trim() == secret {
                    assert_eq!(alone, "***", "{spelling:?} for {secret:?}");
                }
                body.push_str(&spelling);
                plain.push_str("***");
            }
            _ => {
                body.push(ch);
                plain.push(ch);
            }
        }
    }
    if body.is_empty() || body.len() * repeat > MAX_BODY {
        return;
    }
    let body = body.repeat(repeat);
    let plain = plain.repeat(repeat);

    let redacted = redactor.redact(&body);
    for secret in secrets.iter().filter(|secret| !secret.is_empty()) {
        assert!(
            !redacted.contains(secret.as_str()),
            "raw {secret:?} in {redacted:?}"
        );
        assert!(
            survives(&plain, secret) || !survives(&redacted, secret),
            "{secret:?} survives\n--- body\n{body:?}\n--- redacted\n{redacted:?}"
        );
    }
    assert!(std::str::from_utf8(redacted.as_bytes()).is_ok());
    assert_eq!(
        redactor.redact(&redacted),
        redacted,
        "not idempotent for {body:?}"
    );

    // A limited view is the start of the full one.
    let max = redacted.len() * (repeat % 7) / 7;
    let (cut, truncated) = redactor.redact_truncated(&body, max);
    assert_eq!(cut, redacted[..redacted.floor_char_boundary(max)]);
    assert_eq!(truncated, redacted.len() > max);
});
