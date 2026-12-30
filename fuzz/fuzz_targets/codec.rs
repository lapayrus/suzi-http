//! Encoders for every documented spelling of a known value, and a decoder that looks for one.
//! Written from docs-src/configuration.md, without any code from `src/redact/matcher.rs`.

const STANDARD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL_SAFE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Documented minimum lengths.
const MIN_HEX: usize = 4;
const MIN_INNER_BASE64: usize = 5;

/// Whether `kind` hides the secret inside a larger Base64 text.
pub fn is_embedded(kind: char) -> bool {
    matches!(kind, '0'..='8')
}

/// `secret` in the spelling named by `kind`, or `None` when that spelling is not supported for it.
pub fn spell(secret: &str, kind: char) -> Option<String> {
    let bytes = secret.as_bytes();
    if matches!(kind, 'h' | 'H') && bytes.len() < MIN_HEX
        || is_embedded(kind) && bytes.len() < MIN_INNER_BASE64
    {
        return None;
    }
    let inside = |before: &str, after: &str, alphabet| {
        base64(
            format!("{before}{secret}{after}").as_bytes(),
            alphabet,
            true,
        )
    };
    Some(match kind {
        'r' => secret.to_string(),
        // Percent-encoding: everything, only what needs it, as a form, and each of them twice.
        'p' => percent(secret, |_| true, true),
        'P' => percent(secret, |_| true, false),
        'q' => percent(secret, is_reserved, true),
        'f' => form(secret),
        't' => percent(&percent(secret, is_reserved, true), is_reserved, false),
        'T' => percent(&form(secret), is_reserved, true),
        'F' => form(&form(secret)),
        // JSON: minimal, everything as \u, slashes too, and escaped again.
        'j' => json(secret),
        'J' => json(secret).replace('/', "\\/"),
        'u' => unicode(secret),
        'd' => json(&json(secret)),
        'D' => json(&unicode(secret)),
        'x' => bytes.iter().map(|byte| format!("\\x{byte:02x}")).collect(),
        // HTML references: named, decimal, and hexadecimal.
        'n' => secret
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "&#39;"),
        'N' => secret
            .chars()
            .map(|ch| format!("&#{};", ch as u32))
            .collect(),
        'X' => secret
            .chars()
            .map(|ch| format!("&#x{:x};", ch as u32))
            .collect(),
        'h' => bytes.iter().map(|byte| format!("{byte:02x}")).collect(),
        'H' => bytes.iter().map(|byte| format!("{byte:02X}")).collect(),
        'b' => base64(bytes, STANDARD, true),
        'B' => base64(bytes, STANDARD, false),
        's' => base64(bytes, URL_SAFE, true),
        'S' => base64(bytes, URL_SAFE, false),
        'w' => wrap(&base64(bytes, STANDARD, true), 64, "\n"),
        'W' => wrap(&base64(bytes, STANDARD, true), 5, "\r\n"),
        'l' => wrap(&base64(bytes, URL_SAFE, true), 7, "\\n"),
        'L' => wrap(&base64(bytes, STANDARD, true), 76, "\\r\\n"),
        '0' => inside("", ":user", STANDARD),
        '1' => inside("a", "", STANDARD),
        '2' => inside("me", "z", URL_SAFE),
        '3' => inside("me:", "\u{1f511}", URL_SAFE),
        '4' => inside("user:", "", STANDARD),
        '5' => inside("\u{ff}\u{fe}", "??", STANDARD),
        '6' => wrap(&inside("user:", "~~~", STANDARD), 4, "\n"),
        '7' => wrap(&inside("key=", "", STANDARD), 64, "\r\n"),
        '8' => wrap(&inside("k ", ">>", URL_SAFE), 9, "\\n"),
        _ => return None,
    })
}

/// Whether any supported decoding of `text` contains `secret`.
pub fn survives(text: &str, secret: &str) -> bool {
    let raw = text.as_bytes();
    let secret = secret.as_bytes();
    let mut views = vec![raw.to_vec(), unhtml(text)];
    for plus in [false, true] {
        let once = unpercent(raw, plus);
        // Encoding a form twice also turns `+` into `%2B`.
        views.push(unpercent(&once, plus));
        views.push(once);
    }
    let once = unescape(raw);
    views.push(unescape(&once));
    views.push(once);
    views.iter().any(|view| contains(view, secret))
        || secret.len() >= MIN_HEX && in_hex(raw, secret)
        || in_base64(raw, secret)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn is_reserved(byte: u8) -> bool {
    !byte.is_ascii_alphanumeric() && !b"-._~".contains(&byte)
}

fn percent(text: &str, encoded: fn(u8) -> bool, upper: bool) -> String {
    text.bytes()
        .map(|byte| match (encoded(byte), upper) {
            (false, _) => char::from(byte).to_string(),
            (true, true) => format!("%{byte:02X}"),
            (true, false) => format!("%{byte:02x}"),
        })
        .collect()
}

fn form(text: &str) -> String {
    percent(text, is_reserved, true).replace("%20", "+")
}

fn json(text: &str) -> String {
    let quoted = serde_json::to_string(text).unwrap();
    quoted[1..quoted.len() - 1].to_string()
}

fn unicode(text: &str) -> String {
    text.encode_utf16()
        .map(|unit| format!("\\u{unit:04X}"))
        .collect()
}

fn base64(bytes: &[u8], alphabet: &[u8; 64], padded: bool) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let mut group = [0u8; 3];
        group[..chunk.len()].copy_from_slice(chunk);
        let bits = u32::from_be_bytes([0, group[0], group[1], group[2]]);
        for index in 0..4 {
            if index <= chunk.len() {
                out.push(alphabet[(bits >> (18 - 6 * index)) as usize & 63] as char);
            } else if padded {
                out.push('=');
            }
        }
    }
    out
}

fn wrap(text: &str, width: usize, line_break: &str) -> String {
    let lines: Vec<&str> = text
        .as_bytes()
        .chunks(width)
        .map(|line| std::str::from_utf8(line).unwrap())
        .collect();
    lines.join(line_break)
}

fn hex(digits: &[u8]) -> Option<u32> {
    let text = std::str::from_utf8(digits).ok()?;
    let valid = !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_hexdigit());
    valid.then(|| u32::from_str_radix(text, 16).ok()).flatten()
}

fn unpercent(text: &[u8], plus: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < text.len() {
        if text[pos] == b'%'
            && let Some(byte) = text.get(pos + 1..pos + 3).and_then(hex)
        {
            out.push(byte as u8);
            pos += 3;
        } else {
            out.push(if plus && text[pos] == b'+' {
                b' '
            } else {
                text[pos]
            });
            pos += 1;
        }
    }
    out
}

/// Undo JSON escapes and `\x41`; anything else stays.
fn unescape(text: &[u8]) -> Vec<u8> {
    let unit = |pos: usize| {
        (text.get(pos..pos + 2) == Some(b"\\u"))
            .then(|| text.get(pos + 2..pos + 6).and_then(hex))
            .flatten()
    };
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < text.len() {
        if let Some(first) = unit(pos) {
            let pair = unit(pos + 6).map(|second| [first as u16, second as u16]);
            let units = [first as u16];
            let decoded = match pair.map(|pair| String::from_utf16(&pair)) {
                Some(Ok(text)) if (0xD800..0xDC00).contains(&first) => {
                    pos += 12;
                    text
                }
                _ => {
                    pos += 6;
                    String::from_utf16_lossy(&units)
                }
            };
            out.extend(decoded.bytes());
            continue;
        }
        let next = text.get(pos + 1).copied().unwrap_or(0);
        let short = match next {
            b'"' | b'\\' | b'/' => Some(next),
            b'b' => Some(8),
            b'f' => Some(12),
            b'n' => Some(b'\n'),
            b'r' => Some(b'\r'),
            b't' => Some(b'\t'),
            _ => None,
        };
        if text[pos] != b'\\' {
            out.push(text[pos]);
            pos += 1;
        } else if let Some(byte) = short {
            out.push(byte);
            pos += 2;
        } else if next == b'x'
            && let Some(byte) = text.get(pos + 2..pos + 4).and_then(hex)
        {
            out.push(byte as u8);
            pos += 4;
        } else {
            out.push(b'\\');
            pos += 1;
        }
    }
    out
}

fn unhtml(text: &str) -> Vec<u8> {
    let mut out = String::new();
    let mut rest = text;
    while let Some(start) = rest.find('&') {
        out.push_str(&rest[..start]);
        rest = &rest[start..];
        // The longest reference, `&#x10ffff;`, has 10 bytes.
        let end = rest.bytes().take(10).position(|byte| byte == b';');
        let decoded = end.and_then(|end| match &rest[1..end] {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            name => {
                let code = name.strip_prefix('#')?;
                match code.strip_prefix(['x', 'X']) {
                    Some(digits) => hex(digits.as_bytes()),
                    None => code.parse().ok(),
                }
                .and_then(char::from_u32)
            }
        });
        match decoded.zip(end) {
            Some((ch, end)) => {
                out.push(ch);
                rest = &rest[end + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out.into_bytes()
}

fn in_hex(text: &[u8], secret: &[u8]) -> bool {
    text.split(|byte| !byte.is_ascii_hexdigit()).any(|run| {
        [0, 1].iter().any(|&skip| {
            let digits = run.get(skip..).unwrap_or(&[]);
            let bytes: Vec<u8> = digits
                .chunks_exact(2)
                .filter_map(|pair| hex(pair).map(|byte| byte as u8))
                .collect();
            contains(&bytes, secret)
        })
    })
}

fn in_base64(text: &[u8], secret: &[u8]) -> bool {
    // Join wrapped lines, whether the line break is real or JSON-escaped.
    let mut joined = Vec::new();
    let mut pos = 0;
    while pos < text.len() {
        let skip = [b"\r\n".as_slice(), b"\n", b"\\r\\n", b"\\n"]
            .iter()
            .find(|mark| text[pos..].starts_with(mark))
            .map_or(0, |mark| mark.len());
        pos += skip;
        if let Some(&byte) = text.get(pos) {
            joined.push(byte);
        }
        pos += 1;
    }
    [STANDARD, URL_SAFE].iter().any(|alphabet| {
        let mut values = [None; 256];
        for (value, &byte) in alphabet.iter().enumerate() {
            values[byte as usize] = Some(value as u32);
        }
        joined
            .split(|&byte| values[byte as usize].is_none())
            .any(|run| {
                (0..4.min(run.len())).any(|skip| {
                    let mut bytes = Vec::new();
                    let (mut bits, mut count) = (0u32, 0);
                    for &byte in &run[skip..] {
                        bits = bits << 6 | values[byte as usize].unwrap_or(0);
                        count += 6;
                        if count >= 8 {
                            count -= 8;
                            bytes.push((bits >> count) as u8);
                        }
                    }
                    if secret.len() < MIN_INNER_BASE64 {
                        // Too short to be found inside a larger text. A complete Base64 spelling
                        // also has zero padding bits in its final character.
                        let leftover_zero = count == 0 || bits & ((1u32 << count) - 1) == 0;
                        skip == 0 && bytes == secret && leftover_zero
                    } else {
                        contains(&bytes, secret)
                    }
                })
            })
    })
}
