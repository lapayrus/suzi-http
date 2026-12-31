//! Table of issuer token patterns, examples, and checksum verification.

use std::sync::LazyLock;

use regex::Regex;

type Verify = fn(&str) -> bool;

struct Issuer {
    /// Regex capture group name for the whole match.
    id: &'static str,
    /// Rule suffix, reported as `issuer:<rule>`.
    rule: &'static str,
    pattern: &'static str,
    #[cfg_attr(not(test), allow(dead_code))]
    example: &'static str,
    verify: Option<Verify>,
    /// Named capture inside `pattern` when only part of the match is secret.
    secret_group: Option<&'static str>,
}

const ISSUERS: &[Issuer] = &[
    Issuer {
        id: "github_classic",
        rule: "github",
        pattern: r"gh[pousr]_[A-Za-z0-9]{36}",
        example: concat!(
            "ghp_FA", "KEFake", "Fake01", "234567", "89abcd", "efgh3z", "mABh"
        ),
        verify: Some(verify_github_npm_checksum),
        secret_group: None,
    },
    Issuer {
        id: "github_fine",
        rule: "github",
        pattern: r"github_pat_[A-Za-z0-9_]{82}",
        example: concat!(
            "github", "_pat_F", "AKE_fi", "ne_gra", "ined_p", "at_exa", "mple_0", "123456",
            "789FAK", "E_fine", "_grain", "ed_pat", "_examp", "le_012", "345678", "9FA"
        ),
        verify: None,
        secret_group: None,
    },
    Issuer {
        id: "aws_access",
        rule: "aws",
        pattern: r"(?:AKIA|ASIA|ABIA|ACCA|A3T[A-Z0-9])[A-Z2-7]{16}",
        example: concat!("AKIAFA", "KE2345", "FAKE23", "45"),
        verify: None,
        secret_group: None,
    },
    Issuer {
        id: "slack_bot",
        rule: "slack",
        pattern: r"xox[abeprs]-[A-Za-z0-9-]{8,}",
        example: concat!("xoxb-F", "AKE000", "00-FAK", "E00000"),
        verify: None,
        secret_group: None,
    },
    Issuer {
        id: "slack_app",
        rule: "slack",
        pattern: r"xapp-[0-9]-[A-Za-z0-9-]{16,}",
        example: concat!("xapp-1", "-FAKE0", "000-FA", "KE0000", "-FAKE0", "000"),
        verify: None,
        secret_group: None,
    },
    Issuer {
        id: "stripe",
        rule: "stripe",
        pattern: r"[sr]k_(?:live|test|prod)_[A-Za-z0-9]{10,99}",
        example: concat!("sk_liv", "e_FAKE", "000000", "000000", "0000"),
        verify: None,
        secret_group: None,
    },
    Issuer {
        id: "stripe_webhook",
        rule: "stripe",
        pattern: r"whsec_[A-Za-z0-9+/=]{24,}",
        example: concat!(
            "whsec_", "FAKE00", "000000", "000000", "000000", "000000", "00"
        ),
        verify: None,
        secret_group: None,
    },
    Issuer {
        id: "anthropic",
        rule: "anthropic",
        pattern: r"sk-ant-[A-Za-z0-9_-]{20,}",
        example: concat!(
            "sk-ant", "-api03", "-FAKEF", "AKEFAK", "EFAKEF", "AKEFAK", "EFAKEF", "AKEFAK",
            "EFAKEF", "AKEFAK", "EFAKEF", "AKEFAK", "E"
        ),
        verify: None,
        secret_group: None,
    },
    Issuer {
        id: "openai",
        rule: "openai",
        pattern: r"sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{40,}",
        example: concat!(
            "sk-pro", "j-FAKE", "FAKEFA", "KEFAKE", "FAKEFA", "KEFAKE", "FAKEFA", "KEFAKE"
        ),
        verify: None,
        secret_group: None,
    },
    Issuer {
        id: "openrouter",
        rule: "openrouter",
        pattern: r"sk-or-v1-[A-Za-z0-9]{48,}",
        example: concat!(
            "sk-or-", "v1-FAK", "EFAKEF", "AKEFAK", "EFAKEF", "AKEFAK", "EFAKEF", "AKEFAK",
            "EFAKEF", "AKE"
        ),
        verify: None,
        secret_group: None,
    },
    Issuer {
        id: "google_api",
        rule: "google",
        pattern: r"AIza[A-Za-z0-9_-]{35}",
        example: concat!(
            "AIzaFA", "KEFAKE", "FAKEFA", "KEFAKE", "FAKEFA", "KEFAKE", "012"
        ),
        verify: None,
        secret_group: None,
    },
    Issuer {
        id: "google_oauth",
        rule: "google",
        pattern: r"GOCSPX-[A-Za-z0-9_-]{20,}",
        example: concat!("GOCSPX", "-FAKEF", "AKEFAK", "EFAKEF", "AKEFAK", "E"),
        verify: None,
        secret_group: None,
    },
    Issuer {
        id: "google_access",
        rule: "google",
        pattern: r"ya29\.[A-Za-z0-9_-]{20,}",
        example: concat!(
            "ya29.F", "AKEFAK", "EFAKEF", "AKEFAK", "EFAKEF", "AKEFAK", "E"
        ),
        verify: None,
        secret_group: None,
    },
    Issuer {
        id: "gitlab",
        rule: "gitlab",
        pattern: r"glpat-[A-Za-z0-9_.-]{20,}",
        example: concat!("glpat-", "FAKEFA", "KEFAKE", "FAKEFA", "KEFAKE"),
        verify: None,
        secret_group: None,
    },
    Issuer {
        id: "npm",
        rule: "npm",
        pattern: r"npm_[A-Za-z0-9]{36}",
        example: concat!(
            "npm_FA", "KEFake", "Fake01", "234567", "89abcd", "efgh3z", "mABh"
        ),
        verify: Some(verify_github_npm_checksum),
        secret_group: None,
    },
    Issuer {
        id: "pypi",
        rule: "pypi",
        pattern: r"pypi-AgEI[A-Za-z0-9_-]{40,}",
        example: concat!(
            "pypi-A", "gEIFAK", "EFAKEF", "AKEFAK", "EFAKEF", "AKEFAK", "EFAKEF", "AKEFAK",
            "EFAKEF", "AKE"
        ),
        verify: None,
        secret_group: None,
    },
    Issuer {
        id: "sendgrid",
        rule: "sendgrid",
        pattern: r"SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{32,}",
        example: concat!(
            "SG.FAK", "EFAKEF", "AKEFAK", "EFAKEF", "AKE.FA", "KEFAKE", "FAKEFA", "KEFAKE",
            "FAKEFA", "KEFAKE", "FAKEFA", "KE"
        ),
        verify: None,
        secret_group: None,
    },
    Issuer {
        id: "shopify",
        rule: "shopify",
        pattern: r"shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}",
        example: concat!(
            "shpat_", "012345", "6789ab", "cdef01", "234567", "89abcd", "ef"
        ),
        verify: None,
        secret_group: None,
    },
    Issuer {
        id: "digitalocean",
        rule: "digitalocean",
        pattern: r"do[opr]_v1_[a-f0-9]{64}",
        example: concat!(
            "dop_v1", "_01234", "56789a", "bcdef0", "123456", "789abc", "def012", "345678",
            "9abcde", "f01234", "56789a", "bcdef"
        ),
        verify: None,
        secret_group: None,
    },
    Issuer {
        id: "huggingface",
        rule: "huggingface",
        pattern: r"hf_[A-Za-z0-9]{30,}",
        example: concat!("hf_FAK", "EFAKEF", "AKEFAK", "EFAKEF", "AKEFAK", "EFAKE"),
        verify: None,
        secret_group: None,
    },
    Issuer {
        id: "jwt",
        rule: "jwt",
        pattern: r"eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}=*",
        example: concat!(
            "eyJhbG", "ciOiJI", "UzI1Ni", "J9.eyJ", "zdWIiO", "iIxMjM", "ifQ.FA", "KEsign",
            "ature1", "2345"
        ),
        verify: None,
        secret_group: None,
    },
    Issuer {
        id: "discord_webhook",
        rule: "discord-webhook",
        pattern: r"(?:https?://)?(?:ptb\.|canary\.)?discord(?:app)?\.com/api/(?:v[0-9]+/)?webhooks/[0-9]{15,20}/(?P<discord_webhook_secret>[A-Za-z0-9_-]{30,})",
        example: concat!(
            "https:", "//disc", "ord.co", "m/api/", "v10/we", "bhooks", "/12345", "678901",
            "234567", "8/FAKE", "FAKEFA", "KEFAKE", "FAKEFA", "KEFAKE", "FAKEFA", "KEFAKE"
        ),
        verify: None,
        secret_group: Some("discord_webhook_secret"),
    },
    Issuer {
        id: "slack_webhook",
        rule: "slack-webhook",
        pattern: r"(?:https?://)?hooks\.(?:slack|slack-gov)\.com/(?:services|triggers)/(?:[A-Za-z0-9_-]+/){2}(?P<slack_webhook_secret>[A-Za-z0-9_-]{20,})",
        example: concat!(
            "https:", "//hook", "s.slac", "k.com/", "servic", "es/FAK", "E00000", "/FAKE0",
            "0000/F", "AKEFAK", "EFAKEF", "AKEFAK", "EFAKE"
        ),
        verify: None,
        secret_group: Some("slack_webhook_secret"),
    },
    Issuer {
        id: "slack_workflow_webhook",
        rule: "slack-webhook",
        pattern: r"(?:https?://)?hooks\.(?:slack|slack-gov)\.com/workflows/(?:[A-Za-z0-9_-]+/){3}(?P<slack_workflow_webhook_secret>[A-Za-z0-9_-]{20,})",
        example: concat!(
            "https:", "//hook", "s.slac", "k.com/", "workfl", "ows/FA", "KE0000", "0/FAKE",
            "00000/", "123456", "7890/F", "AKEFAK", "EFAKEF", "AKEFAK", "EFAKE"
        ),
        verify: None,
        secret_group: Some("slack_workflow_webhook_secret"),
    },
    Issuer {
        id: "perplexity",
        rule: "perplexity",
        pattern: r"pplx-[A-Za-z0-9]{48}",
        example: concat!(
            "pplx-F", "AKEFAK", "EFAKEF", "AKEFAK", "EFAKEF", "AKEFAK", "EFAKEF", "AKEFAK", "EFAKE"
        ),
        verify: None,
        secret_group: None,
    },
    Issuer {
        id: "vault",
        rule: "vault",
        pattern: r"(?:hvs|hvb)\.[A-Za-z0-9_-]{90,300}",
        example: concat!(
            "hvs.FA", "KEFAKE", "FAKEFA", "KEFAKE", "FAKEFA", "KEFAKE", "FAKEFA", "KEFAKE",
            "FAKEFA", "KEFAKE", "FAKEFA", "KEFAKE", "FAKEFA", "KEFAKE", "FAKEFA", "KEFAKE", "FAKE"
        ),
        verify: None,
        secret_group: None,
    },
    Issuer {
        id: "pulumi",
        rule: "pulumi",
        pattern: r"pul-[a-f0-9]{40}",
        example: concat!(
            "pul-01", "234567", "89abcd", "ef0123", "456789", "abcdef", "012345", "67"
        ),
        verify: None,
        secret_group: None,
    },
    Issuer {
        id: "databricks",
        rule: "databricks",
        pattern: r"dapi[a-f0-9]{32}(?:-[0-9])?",
        example: concat!("dapi01", "234567", "89abcd", "ef0123", "456789", "abcdef"),
        verify: None,
        secret_group: None,
    },
    Issuer {
        id: "postman",
        rule: "postman",
        pattern: r"PMAK-[a-fA-F0-9]{24}-[a-fA-F0-9]{34}",
        example: concat!(
            "PMAK-0", "123456", "789abc", "def012", "34567-", "012345", "6789ab", "cdef01",
            "234567", "89abcd", "ef01"
        ),
        verify: None,
        secret_group: None,
    },
    Issuer {
        id: "notion",
        rule: "notion",
        pattern: r"ntn_[0-9]{11}[A-Za-z0-9]{35}",
        example: concat!(
            "ntn_12", "345678", "901FAK", "EFAKEF", "AKEFAK", "EFAKEF", "AKEFAK", "EABCDE", "FG"
        ),
        verify: None,
        secret_group: None,
    },
    Issuer {
        id: "linear",
        rule: "linear",
        pattern: r"lin_api_[A-Za-z0-9]{40}",
        example: concat!(
            "lin_ap", "i_FAKE", "FAKEFA", "KEFAKE", "FAKEFA", "KEFAKE", "FAKEFA", "KEFAKE"
        ),
        verify: None,
        secret_group: None,
    },
    Issuer {
        id: "sourcegraph",
        rule: "sourcegraph",
        pattern: r"sgp_(?:[a-fA-F0-9]{16}|local)_[a-fA-F0-9]{40}|sgp_[a-fA-F0-9]{40}",
        example: concat!(
            "sgp_01", "234567", "89abcd", "ef0123", "456789", "abcdef", "012345", "67"
        ),
        verify: None,
        secret_group: None,
    },
];

#[cfg(test)]
pub(crate) fn example_for(id: &str) -> Option<&'static str> {
    ISSUERS
        .iter()
        .find(|issuer| issuer.id == id)
        .map(|issuer| issuer.example)
}

static ISSUER_MATCHER: LazyLock<Regex> = LazyLock::new(|| {
    let mut pattern = String::from(r"\b(?:");
    for (index, issuer) in ISSUERS.iter().enumerate() {
        if index > 0 {
            pattern.push('|');
        }
        pattern.push_str(&format!("(?P<{}>{})", issuer.id, issuer.pattern));
    }
    pattern.push(')');
    Regex::new(&pattern).expect("issuer patterns compile")
});

/// Find issuer tokens in `text`, returning `(secret value, rule)` pairs.
pub(crate) fn token_matches(text: &str) -> Vec<(String, String)> {
    let mut matches = Vec::new();
    for captures in ISSUER_MATCHER.captures_iter(text) {
        for issuer in ISSUERS {
            let Some(whole) = captures.name(issuer.id) else {
                continue;
            };
            if issuer.verify.is_some_and(|verify| !verify(whole.as_str())) {
                break;
            }
            let secret = issuer
                .secret_group
                .and_then(|group| captures.name(group))
                .map_or_else(|| whole.as_str(), |matched| matched.as_str());
            if !secret.is_empty() {
                matches.push((secret.to_string(), format!("issuer:{}", issuer.rule)));
            }
            break;
        }
    }
    matches
}

const BASE62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn base62_crc32(body: &str) -> String {
    let mut value = crc32(body.as_bytes());
    let mut encoded = [b'0'; 6];
    for index in (0..6).rev() {
        encoded[index] = BASE62[(value % 62) as usize];
        value /= 62;
    }
    String::from_utf8(encoded.to_vec()).expect("base62 is ASCII")
}

fn verify_github_npm_checksum(token: &str) -> bool {
    let Some(prefix) = ["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "npm_"]
        .iter()
        .find(|prefix| token.starts_with(*prefix))
    else {
        return false;
    };
    let payload = &token[prefix.len()..];
    if payload.len() != 36 {
        return false;
    }
    let body = &payload[..30];
    payload[30..] == base62_crc32(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_and_base62_match_known_vectors() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(base62_crc32("FAKEFakeFake0123456789abcdefgh"), "3zmABh");
    }

    #[test]
    fn examples_match_their_patterns_and_checksums() {
        for issuer in ISSUERS {
            let regex = Regex::new(&format!("^(?:{})$", issuer.pattern)).unwrap();
            assert!(
                regex.is_match(issuer.example),
                "{} example does not match its pattern",
                issuer.id
            );
            if let Some(verify) = issuer.verify {
                assert!(verify(issuer.example), "{} example checksum", issuer.id);
            }
            let matches = token_matches(issuer.example);
            assert!(
                matches
                    .iter()
                    .any(|(_, rule)| rule == &format!("issuer:{}", issuer.rule)),
                "{} did not scan: {matches:?}",
                issuer.id
            );
        }
    }

    #[test]
    fn checksum_rejects_invalid_and_tampered_tokens() {
        let valid = ISSUERS[0].example;
        assert!(verify_github_npm_checksum(valid));
        let mut tampered = valid.to_string();
        tampered.pop();
        tampered.push('X');
        assert!(!verify_github_npm_checksum(&tampered));
        assert!(!verify_github_npm_checksum(&["ghp_", "short"].concat()));
        assert!(
            token_matches(valid)
                .iter()
                .any(|(value, rule)| value == valid && rule == "issuer:github")
        );
        assert!(token_matches(&tampered).is_empty());

        let payload = &valid[4..];
        for prefix in ["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "npm_"] {
            let token = format!("{prefix}{payload}");
            assert!(verify_github_npm_checksum(&token), "{prefix}");
            assert!(!token_matches(&token).is_empty(), "{prefix}");
            let mut tampered = token.clone();
            tampered.pop();
            tampered.push('X');
            assert!(!verify_github_npm_checksum(&tampered), "{prefix}");
            assert!(token_matches(&tampered).is_empty(), "{prefix}");
        }
    }

    #[test]
    fn slack_workflow_gov_and_versioned_discord_webhooks_capture_secret() {
        let slack_gov = [
            "https://hooks.",
            "slack-gov.com/services/",
            "FAKE00000/FAKE00000/",
            "FAKEFA",
            "KEFAKE",
            "FAKEFA",
            "KEFAKE",
        ]
        .concat();
        assert!(
            token_matches(&slack_gov)
                .iter()
                .any(|(value, rule)| value == "FAKEFAKEFAKEFAKEFAKEFAKE"
                    && rule == "issuer:slack-webhook"),
            "{slack_gov}"
        );
        let workflow = example_for("slack_workflow_webhook").expect("workflow example");
        assert!(
            token_matches(workflow)
                .iter()
                .any(|(_, rule)| rule == "issuer:slack-webhook")
        );
        let versioned = example_for("discord_webhook").expect("discord example");
        assert!(versioned.contains("/api/v10/webhooks/"));
        assert!(
            token_matches(versioned)
                .iter()
                .any(|(_, rule)| rule == "issuer:discord-webhook")
        );
    }
}
