//! Labelled redaction corpus and accuracy report.
//!
//! Every value in `tests/redaction_corpus/corpus.json` is labelled `hide` or `show`.
//! Values are generated deterministically from the case and value names, so the corpus
//! holds no real secrets. The test prints, per group, how many hidden secrets were
//! found and how many ordinary values were left alone, then compares the numbers
//! with `tests/redaction_corpus/baseline.json`. Update the baseline when accuracy
//! changes on purpose; do not lower a number.

use std::collections::BTreeMap;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde::Deserialize;

const CORPUS: &str = include_str!("redaction_corpus/corpus.json");

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Corpus {
    groups: Vec<Group>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Group {
    name: String,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    name: String,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    body: String,
    values: BTreeMap<String, ValueSpec>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ValueSpec {
    label: Label,
    kind: String,
    #[serde(default)]
    length: Option<usize>,
    #[serde(default)]
    issuer: Option<String>,
    #[serde(default)]
    value: Option<String>,
}

#[derive(Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Label {
    Hide,
    Show,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BaselineScore {
    found: usize,
    left: usize,
    hide_total: usize,
    show_total: usize,
}

#[derive(Default)]
struct GroupScore {
    hide_total: usize,
    hide_found: usize,
    show_total: usize,
    show_kept: usize,
}

const MIXED: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const LOWER_DIGITS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
const DIGITS: &[u8] = b"0123456789";
const HEX_LOWER: &[u8] = b"0123456789abcdef";
const BASE64_URL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-";
const CROCKFORD: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

struct Rng(u64);

impl Rng {
    fn new(seed: &str) -> Self {
        let mut hash = 0xcbf2_9ce4_8422_2325u64;
        for byte in seed.bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x100_0000_01b3);
        }
        Self(hash.max(1))
    }

    fn next(&mut self) -> u64 {
        let mut state = self.0;
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        self.0 = state;
        state.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, limit: usize) -> usize {
        (self.next() % limit as u64) as usize
    }

    fn string(&mut self, alphabet: &[u8], length: usize) -> String {
        (0..length)
            .map(|_| alphabet[self.below(alphabet.len())] as char)
            .collect()
    }

    fn bytes(&mut self, length: usize) -> Vec<u8> {
        (0..length).map(|_| (self.next() >> 24) as u8).collect()
    }

    fn token(&mut self, length: usize) -> String {
        loop {
            let value = self.string(MIXED, length);
            if value.bytes().any(|byte| byte.is_ascii_alphabetic())
                && value.bytes().any(|byte| byte.is_ascii_digit())
            {
                return value;
            }
        }
    }

    fn numeric(&mut self, length: usize) -> String {
        let mut value = String::new();
        value.push(b"123456789"[self.below(9)] as char);
        value.push_str(&self.string(DIGITS, length.saturating_sub(1)));
        value
    }

    fn hex(&mut self, length: usize) -> String {
        self.string(HEX_LOWER, length)
    }

    fn uuid(&mut self) -> String {
        let hex = self.hex(32);
        format!(
            "{}-{}-4{}-8{}-{}",
            &hex[0..8],
            &hex[8..12],
            &hex[13..16],
            &hex[17..20],
            &hex[20..32]
        )
    }

    fn timestamp(&mut self) -> String {
        format!(
            "2026-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            1 + self.below(12),
            1 + self.below(28),
            self.below(24),
            self.below(60),
            self.below(60)
        )
    }

    fn checksum_body(&mut self, prefix: &str) -> String {
        let body = self.token(30);
        format!("{prefix}{body}{}", base62_crc32(&body))
    }

    fn issuer(&mut self, issuer: &str) -> String {
        match issuer {
            "github" => self.checksum_body("ghp_"),
            "github-fine-grained" => format!(
                "github_pat_{}",
                self.string(
                    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_",
                    82
                )
            ),
            "aws" => format!(
                "AKIA{}",
                self.string(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16)
            ),
            "slack" => format!(
                "xoxb-{}",
                self.string(
                    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-",
                    24
                )
            ),
            "slack-app" => format!(
                "xapp-1-{}",
                self.string(
                    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-",
                    24
                )
            ),
            "stripe" => format!("sk_live_{}", self.string(MIXED, 24)),
            "stripe-webhook" => format!("whsec_{}", self.string(MIXED, 32)),
            "openai" => format!("sk-proj-{}", self.string(BASE64_URL, 48)),
            "openai-legacy" => format!("sk-{}", self.string(MIXED, 48)),
            "anthropic" => format!("sk-ant-api03-{}", self.string(BASE64_URL, 60)),
            "google-api-key" => format!("AIza{}", self.string(BASE64_URL, 35)),
            "google-oauth" => format!("GOCSPX-{}", self.string(BASE64_URL, 28)),
            "google-access" => format!("ya29.{}", self.string(BASE64_URL, 40)),
            "gitlab" => format!(
                "glpat-{}",
                self.string(
                    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-",
                    28
                )
            ),
            "npm" => self.checksum_body("npm_"),
            "pypi" => format!("pypi-AgEI{}", self.string(BASE64_URL, 60)),
            "sendgrid" => format!(
                "SG.{}.{}",
                self.string(BASE64_URL, 22),
                self.string(BASE64_URL, 43)
            ),
            "shopify" => format!("shpat_{}", self.hex(32)),
            "digitalocean" => format!("dop_v1_{}", self.hex(64)),
            "huggingface" => format!("hf_{}", self.token(34)),
            "jwt" => format!(
                "eyJ{}.eyJ{}.{}",
                self.string(BASE64_URL, 20),
                self.string(BASE64_URL, 20),
                self.string(BASE64_URL, 32)
            ),
            other => panic!("unknown issuer {other:?}"),
        }
    }
}

fn base62_crc32(body: &str) -> String {
    const BASE62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in body.as_bytes() {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    let mut value = !crc;
    let mut encoded = [b'0'; 6];
    for index in (0..6).rev() {
        encoded[index] = BASE62[(value % 62) as usize];
        value /= 62;
    }
    String::from_utf8(encoded.to_vec()).unwrap()
}

fn generate(kind: &str, spec: &ValueSpec, seed: &str) -> String {
    let mut rng = Rng::new(seed);
    let length = spec.length.unwrap_or(16);
    match kind {
        "token" | "short" => rng.token(length),
        "numeric" => rng.numeric(length),
        "literal" => spec.value.clone().expect("literal value"),
        "uuid" => rng.uuid(),
        "sha256" => rng.hex(64),
        "md5" => rng.hex(32),
        "commit" => rng.hex(7),
        "ulid" => format!("01{}", rng.string(CROCKFORD, 24)),
        "cursor" => loop {
            let value = URL_SAFE_NO_PAD.encode(rng.bytes(30));
            if value.bytes().any(|byte| byte.is_ascii_alphabetic())
                && value.bytes().any(|byte| byte.is_ascii_digit())
            {
                break value;
            }
        },
        "integrity" => {
            let encoded = STANDARD.encode(rng.bytes(64));
            format!("sha512-{encoded}")
        }
        // Keep the entropy above 4 bits/char so this is a false positive for the old
        // entropy-only rule, like the word-like ids it is meant to measure.
        "order_id" => format!("order-2026-12-29-shipping-label-{}", 7 + rng.below(2)),
        "email" => format!("fake.{}@example.invalid", rng.string(LOWER_DIGITS, 10)),
        "timestamp" => rng.timestamp(),
        "base64_key" => STANDARD.encode(rng.bytes(64)),
        "issuer" => rng.issuer(spec.issuer.as_deref().expect("issuer name")),
        other => panic!("unknown kind {other:?}"),
    }
}

fn resolve(template: &str, values: &BTreeMap<String, String>) -> String {
    let mut output = String::new();
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        output.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let end = after.find("}}").expect("closed placeholder");
        let name = &after[..end];
        let value = values
            .get(name)
            .unwrap_or_else(|| panic!("unknown placeholder {{{{{name}}}}}"));
        output.push_str(value);
        rest = &after[end + 2..];
    }
    output.push_str(rest);
    output
}

fn occurrence_context(template: &str, marker: &str) -> (String, String) {
    let start = template.find(marker).expect("placeholder in template");
    assert_eq!(
        template.matches(marker).count(),
        1,
        "placeholder {marker} appears twice in one template"
    );
    let raw_before = &template[..start];
    let before = match raw_before.rfind("}}") {
        Some(end) => &raw_before[end + 2..],
        None => raw_before,
    };
    let raw_after = &template[start + marker.len()..];
    let after = match raw_after.find("{{") {
        Some(next) => &raw_after[..next],
        None => raw_after,
    };
    (before.to_string(), after.to_string())
}

fn percent(part: usize, total: usize) -> f64 {
    if total == 0 {
        0.0
    } else {
        part as f64 * 100.0 / total as f64
    }
}

#[test]
fn redaction_accuracy() {
    let corpus: Corpus = serde_json::from_str(CORPUS).expect("valid corpus JSON");
    let baseline_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/redaction_corpus/baseline.json");
    let baseline: BTreeMap<String, BaselineScore> =
        serde_json::from_str(&std::fs::read_to_string(&baseline_path).expect("read baseline"))
            .expect("valid baseline JSON");

    let mut scores: Vec<(String, GroupScore)> = Vec::new();
    for group in &corpus.groups {
        let mut score = GroupScore::default();
        for case in &group.cases {
            let mut generated = BTreeMap::new();
            for (name, spec) in &case.values {
                let seed = format!("{}/{}/{}", group.name, case.name, name);
                generated.insert(name.clone(), generate(&spec.kind, spec, &seed));
            }
            let body = resolve(&case.body, &generated);
            let headers: BTreeMap<String, String> = case
                .headers
                .iter()
                .map(|(name, value)| (name.clone(), resolve(value, &generated)))
                .collect();

            let mut findings = suzi_http::redact::Findings::new();
            let _ = suzi_http::redact::collect_response_credentials(&body, &headers, &mut findings);
            let redactor = suzi_http::redact::Redactor::new(findings.iter().cloned());
            let contextual_body =
                suzi_http::redact::redact_contextual_text(&body, findings.contextual());
            let redacted_body = redactor.redact(&contextual_body);
            let redacted_headers: BTreeMap<String, String> = headers
                .iter()
                .map(|(name, value)| {
                    let contextual = suzi_http::redact::redact_contextual_header(
                        name,
                        value,
                        findings.contextual(),
                    );
                    (name.clone(), redactor.redact(contextual))
                })
                .collect();

            for (name, spec) in &case.values {
                let marker = format!("{{{{{name}}}}}");
                let occurrences = case.body.matches(&marker).count()
                    + case
                        .headers
                        .values()
                        .map(|value| value.matches(&marker).count())
                        .sum::<usize>();
                assert_eq!(
                    occurrences, 1,
                    "{} / {}: placeholder {name} must appear exactly once",
                    group.name, case.name
                );
                let (template, rendered_template) = if case.body.contains(&marker) {
                    (case.body.as_str(), redacted_body.as_str())
                } else {
                    case.headers
                        .iter()
                        .find_map(|(header_name, header_value)| {
                            header_value.contains(&marker).then(|| {
                                let rendered = redacted_headers
                                    .get(header_name)
                                    .expect("rendered header value");
                                (header_value.as_str(), rendered.as_str())
                            })
                        })
                        .expect("placeholder in a template")
                };
                let (before, after) = occurrence_context(template, &marker);
                let value = &generated[name];
                let satisfied = match spec.label {
                    Label::Hide => [
                        format!("{before}***{after}"),
                        format!("{before}\"***\"{after}"),
                    ]
                    .iter()
                    .any(|expected| rendered_template.contains(expected)),
                    Label::Show => rendered_template.contains(&format!("{before}{value}{after}")),
                };
                match spec.label {
                    Label::Hide => {
                        score.hide_total += 1;
                        if satisfied {
                            score.hide_found += 1;
                        }
                    }
                    Label::Show => {
                        score.show_total += 1;
                        if satisfied {
                            score.show_kept += 1;
                        }
                    }
                }
            }
        }
        scores.push((group.name.clone(), score));
    }

    let mut report = String::new();
    let (mut hide_total, mut hide_found, mut show_total, mut show_kept) = (0, 0, 0, 0);
    for (name, score) in &scores {
        report.push_str(&format!(
            "{name:<22} secrets found {}/{} ({:.1}%)  ordinary left alone {}/{} ({:.1}%)\n",
            score.hide_found,
            score.hide_total,
            percent(score.hide_found, score.hide_total),
            score.show_kept,
            score.show_total,
            percent(score.show_kept, score.show_total),
        ));
        hide_total += score.hide_total;
        hide_found += score.hide_found;
        show_total += score.show_total;
        show_kept += score.show_kept;
    }
    report.push_str(&format!(
        "{:<22} secrets found {}/{} ({:.1}%)  ordinary left alone {}/{} ({:.1}%)\n",
        "overall",
        hide_found,
        hide_total,
        percent(hide_found, hide_total),
        show_kept,
        show_total,
        percent(show_kept, show_total),
    ));
    println!("{report}");

    let mut changed = Vec::new();
    for (name, score) in &scores {
        match baseline.get(name) {
            Some(expected)
                if expected.found == score.hide_found
                    && expected.left == score.show_kept
                    && expected.hide_total == score.hide_total
                    && expected.show_total == score.show_total => {}
            Some(expected) => changed.push(format!(
                "{name}: found {} / {} (baseline {} / {}), left {} / {} (baseline {} / {})",
                score.hide_found,
                score.hide_total,
                expected.found,
                expected.hide_total,
                score.show_kept,
                score.show_total,
                expected.left,
                expected.show_total
            )),
            None => changed.push(format!("{name}: missing from baseline")),
        }
    }
    for name in baseline.keys() {
        if !scores.iter().any(|(existing, _)| existing == name) {
            changed.push(format!("{name}: baseline group no longer in corpus"));
        }
    }
    assert!(
        changed.is_empty(),
        "accuracy changed:\n{}\n\n{report}Update {} when the change is intended; do not lower a number.",
        changed.join("\n"),
        baseline_path.display()
    );
}
