//! The curl importer never panics, its output always parses, and a credential in a position it
//! recognizes never reaches the output or the warnings.
//!
//! Every input is imported as it is. It is also read as a recipe: line 1 goes before and line 2
//! into the middle of the credential, line 3 picks the options, and the other lines are the
//! values of unrelated options.
#![no_main]

use std::path::Path;

use libfuzzer_sys::fuzz_target;
use suzi_http::import::{ImportFormat, generate};
use suzi_http::parser::parse_str;

/// The credential contains both, so that a leaked half is noticed too.
const HEAD: &str = "Zq7Xk9Wv3Jp5";
const TAIL: &str = "Rt4Bn8Lm2Gc6";

const KEYS: &[&str] = &[
    "password",
    "token",
    "access_token",
    "client_secret",
    "api-key",
    "X-Api-Key",
    "Authorization",
    "key",
    "jwt",
    "sessionId",
    "PASSWD",
    "aws_secret_access_key",
];

const TYPES: &[&str] = &[
    "application/x-www-form-urlencoded",
    "application/json",
    "text/plain",
    "application/vnd.api+json; charset=utf-8",
];

fuzz_target!(|input: &str| {
    import(input);

    let mut lines = input.split('\n');
    let before = lines.next().unwrap_or("");
    let middle = lines.next().unwrap_or("");
    let recipe = lines.next().unwrap_or("");
    let noise: Vec<&str> = lines.collect();
    let command = build(before, middle, recipe.as_bytes(), &noise);
    if let Some((content, warnings)) = import(&command) {
        for text in std::iter::once(&content).chain(&warnings) {
            let lower = text.to_lowercase();
            for part in [HEAD, TAIL] {
                assert!(
                    !lower.contains(&part.to_lowercase()),
                    "credential survived\n--- command\n{command}\n--- output\n{text}"
                );
            }
        }
    }
});

fn import(text: &str) -> Option<(String, Vec<String>)> {
    let (content, warnings) =
        generate(ImportFormat::Curl, text, Path::new("fuzz.sh"), "fuzz.sh").ok()?;
    if let Err(error) = parse_str("fuzz.http", &content) {
        panic!("output does not parse: {error}\n--- input\n{text}\n--- output\n{content}");
    }
    Some((content, warnings))
}

fn build(before: &str, middle: &str, recipe: &[u8], noise: &[&str]) -> String {
    let pick = |index: usize| recipe.get(index).copied().unwrap_or(0) as usize;
    let noise = |index: usize| noise.get(index).copied().unwrap_or("");
    let key = KEYS[pick(0) % KEYS.len()];
    let secret = format!("{before}{HEAD}{middle}{TAIL}");
    // A line break ends a header, a URL, and a `--form` value.
    let one_line: String = secret.chars().filter(|ch| !ch.is_control()).collect();
    let encoded = percent_encode(&secret);

    let mut args: Vec<String> = Vec::new();
    let mut option = |name: &str, value: String| args.extend([name.to_string(), value]);
    let mut url = "https://api.test/v1".to_string();
    match pick(1) % 20 {
        0 => option("-u", format!("me:{secret}")),
        1 => option("-H", format!("Authorization: Bearer {one_line}")),
        2 => option("-H", format!("Proxy-Authorization: {one_line}")),
        3 => option("-H", format!("{key}: {one_line}")),
        4 => option("-b", format!("sid={one_line}")),
        5 => option("--oauth2-bearer", one_line),
        6 => url = format!("https://me:{encoded}@api.test/v1"),
        7 => url = format!("https://api.test/v1?{}&{key}={encoded}", noise(0)),
        8 => url = format!("https://api.test/v1#{key}={encoded}"),
        9 => option("-e", format!("https://x.test/?{key}={encoded}")),
        10 => {
            option("-d", noise(0).trim_start_matches('@').to_string());
            option("--data-raw", format!("{key}={encoded}"));
        }
        11 => option("--data-urlencode", format!("{key}={secret}")),
        // A leading `@` or `<` would name a file.
        12 => option("-F", format!("{key}={HEAD}{one_line}")),
        13 => option("--proxy-user", format!("me:{secret}")),
        14 => option("--json", json_body(key, &secret, pick(2), noise(1))),
        15 => {
            // As browsers copy a form with a file.
            option(
                "-H",
                "Content-Type: multipart/form-data; boundary=--B".to_string(),
            );
            let part = "Content-Disposition: form-data; name=";
            option(
                "--data-raw",
                format!(
                    "----B\r\n{part}\"a\"\r\n\r\n{}\r\n----B\r\n{part}\"{key}\"\r\n\r\n{secret}\r\n----B--\r\n",
                    noise(1)
                ),
            );
        }
        // Without a password, the user is the credential.
        16 => option("-u", format!("{}:", secret.replace(':', ""))),
        17 => option("--user", secret.replace(':', "")),
        18 => url = format!("https://{encoded}@api.test/v1"),
        _ => option("--data-raw", json_body(key, &secret, pick(2), noise(1))),
    }
    for index in 3..recipe.len().min(8) {
        let value = noise(index - 1).to_string();
        match pick(index) % 9 {
            0 => option("-X", value),
            1 => option("-H", value),
            2 => option(
                "-H",
                format!("Content-Type: {}", TYPES[value.len() % TYPES.len()]),
            ),
            3 => option("-A", value),
            4 => option("-F", format!("note={value}")),
            5 => option("-m", value),
            6 => option("-o", value),
            // Moves the data to the query, where only form pairs are recognized.
            7 if pick(1) % 20 < 14 => option("-G", "-s".to_string()),
            _ => option("-k", "-s".to_string()),
        }
    }
    args.insert(0, url);

    let mut command = "curl".to_string();
    for (index, arg) in args.iter().enumerate() {
        command.push(' ');
        command.push_str(&quote(arg, pick(index % 8) / 16));
    }
    command
}

/// A JSON body with the credential next to, or below, unrelated content.
fn json_body(key: &str, secret: &str, shape: usize, noise: &str) -> String {
    let secret = serde_json::to_string(secret).unwrap();
    let noise = serde_json::to_string(noise).unwrap();
    match shape % 5 {
        0 => format!("{{{noise}:1,\"{key}\":{secret}}}"),
        1 => format!("[{noise},{{\"a\":{{\"{key}\":[{secret}]}}}}]"),
        2 => format!(
            "{{\"url\":\"https://x.test/?{key}={}\"}}",
            percent_encode(&secret)
        ),
        // An unquoted shell variable, and one document per line.
        3 => format!("{{\"n\":{{{{COUNT}}}},\"{key}\":{secret}}}"),
        _ => format!("{{\"a\":{noise}}}\n{{\"{key}\":{secret}}}"),
    }
}

fn percent_encode(text: &str) -> String {
    text.bytes()
        .map(|byte| match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' => char::from(byte).to_string(),
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

fn quote(arg: &str, style: usize) -> String {
    match style % 3 {
        0 => format!("'{}'", arg.replace('\'', "'\\''")),
        1 => {
            let mut out = String::from("\"");
            for ch in arg.chars() {
                if matches!(ch, '"' | '\\' | '$' | '`') {
                    out.push('\\');
                }
                out.push(ch);
            }
            out + "\""
        }
        _ => {
            let mut out = String::from("$'");
            for ch in arg.chars() {
                match ch {
                    '\'' | '\\' => out.extend(['\\', ch]),
                    '\n' => out.push_str("\\n"),
                    ch if ch.is_ascii() => out.push(ch),
                    ch => out.push_str(&format!("\\U{:08x}", ch as u32)),
                }
            }
            out + "'"
        }
    }
}
