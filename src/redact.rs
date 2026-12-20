use std::collections::{BTreeSet, HashSet};

/// Known-value redactor: replaces known secrets and captured values with `***`,
/// longest value first, skipping empty values.
#[derive(Debug, Clone, Default)]
pub struct Redactor {
    matchers: Vec<ValueMatcher>,
}

impl Redactor {
    pub fn new(values: impl IntoIterator<Item = String>) -> Self {
        let unique: BTreeSet<String> = values
            .into_iter()
            .filter(|v| !v.is_empty())
            .collect();
        let matchers = unique.iter().map(|value| ValueMatcher::new(value)).collect();
        Self { matchers }
    }

    pub fn redact(&self, input: &str) -> String {
        if self.matchers.is_empty() || input.is_empty() {
            return input.to_string();
        }
        let mut out = String::with_capacity(input.len());
        let mut pos = 0;
        while pos < input.len() {
            let rest = &input[pos..];
            let mut matched = 0;
            for matcher in &self.matchers {
                matched = matched.max(matcher.match_at(rest));
            }
            if matched > 0 {
                out.push_str("***");
                pos += matched;
            } else {
                let ch = rest.chars().next().unwrap();
                out.push(ch);
                pos += ch.len_utf8();
            }
        }
        out
    }
}

#[derive(Debug, Clone)]
struct ValueMatcher {
    chars: Vec<char>,
    suffix_min: Vec<usize>,
    suffix_max: Vec<usize>,
}

impl ValueMatcher {
    fn new(value: &str) -> Self {
        let chars: Vec<char> = value.chars().collect();
        let mut suffix_min = vec![0usize; chars.len() + 1];
        let mut suffix_max = vec![0usize; chars.len() + 1];
        for index in (0..chars.len()).rev() {
            let ch = chars[index];
            suffix_min[index] = suffix_min[index + 1] + ch.len_utf8();
            suffix_max[index] = suffix_max[index + 1] + max_encoded_len(ch);
        }
        Self {
            chars,
            suffix_min,
            suffix_max,
        }
    }

    /// Longest byte length of an encoded form of the known value matching at the
    /// start of `input`; 0 when none matches.
    fn match_at(&self, input: &str) -> usize {
        let bytes = input.as_bytes();
        let Some(&first) = self.chars.first() else {
            return 0;
        };
        if input.len() < self.suffix_min[0] {
            return 0;
        }
        let first_lens = matching_lengths(bytes, 0, first);
        if !first_lens
            .iter()
            .any(|&len| len > 0 && len + self.suffix_min[1] <= input.len())
        {
            return 0;
        }

        let mut best = 0usize;
        let mut stack = vec![(0usize, 0usize)];
        let mut seen = HashSet::new();
        seen.insert((0usize, 0usize));
        let last = self.chars.len();
        while let Some((index, pos)) = stack.pop() {
            if index == last {
                best = best.max(pos);
                continue;
            }
            if pos + self.suffix_min[index] > input.len()
                || pos + self.suffix_max[index] <= best
            {
                continue;
            }
            let mut lens = matching_lengths(bytes, pos, self.chars[index]);
            lens.sort_unstable();
            let next = index + 1;
            let min_rest = self.suffix_min[next];
            for &len in &lens {
                if len == 0 {
                    continue;
                }
                let next_pos = pos + len;
                if next_pos + min_rest > input.len() {
                    continue;
                }
                let state = (next, next_pos);
                if seen.insert(state) {
                    stack.push(state);
                }
            }
        }
        best
    }
}

fn max_encoded_len(ch: char) -> usize {
    let mut buf = [0u16; 2];
    let units = ch.encode_utf16(&mut buf).len();
    (3 * ch.len_utf8()).max(6 * units)
}

fn hex_matches(actual: u8, nibble: u8) -> bool {
    let lower = if nibble < 10 {
        b'0' + nibble
    } else {
        b'a' + nibble - 10
    };
    actual.to_ascii_lowercase() == lower
}

fn matches_percent(bytes: &[u8], pos: usize, raw: &[u8]) -> bool {
    let Some(slice) = bytes.get(pos..pos.saturating_add(3 * raw.len())) else {
        return false;
    };
    for (index, &byte) in raw.iter().enumerate() {
        let offset = index * 3;
        if slice[offset] != b'%'
            || !hex_matches(slice[offset + 1], byte >> 4)
            || !hex_matches(slice[offset + 2], byte & 0x0f)
        {
            return false;
        }
    }
    true
}

fn matches_unicode_escape(bytes: &[u8], pos: usize, units: &[u16]) -> bool {
    let Some(slice) = bytes.get(pos..pos.saturating_add(6 * units.len())) else {
        return false;
    };
    let mut offset = 0;
    for &unit in units {
        if slice[offset] != b'\\' || slice[offset + 1] != b'u' {
            return false;
        }
        for (digit, shift) in [12, 8, 4, 0].iter().enumerate() {
            if !hex_matches(slice[offset + 2 + digit], ((unit >> shift) & 0x0f) as u8) {
                return false;
            }
        }
        offset += 6;
    }
    true
}

fn short_escape_byte(ch: char) -> Option<u8> {
    match ch {
        '"' => Some(b'"'),
        '\\' => Some(b'\\'),
        '/' => Some(b'/'),
        '\u{08}' => Some(b'b'),
        '\u{0c}' => Some(b'f'),
        '\n' => Some(b'n'),
        '\r' => Some(b'r'),
        '\t' => Some(b't'),
        _ => None,
    }
}

fn matching_lengths(bytes: &[u8], pos: usize, ch: char) -> [usize; 5] {
    let mut lengths = [0usize; 5];
    let mut count = 0;
    let mut raw_buf = [0u8; 4];
    let raw = ch.encode_utf8(&mut raw_buf).as_bytes();
    if bytes.get(pos..pos.saturating_add(raw.len())) == Some(raw) {
        lengths[count] = raw.len();
        count += 1;
    }
    if matches_percent(bytes, pos, raw) {
        lengths[count] = 3 * raw.len();
        count += 1;
    }
    if ch == '\\' && bytes.get(pos) == Some(&b'/') {
        lengths[count] = 1;
        count += 1;
    }
    if let Some(code) = short_escape_byte(ch) {
        if bytes.get(pos) == Some(&b'\\') && bytes.get(pos + 1) == Some(&code) {
            lengths[count] = 2;
            count += 1;
        }
    }
    let mut unit_buf = [0u16; 2];
    let units = ch.encode_utf16(&mut unit_buf);
    if matches_unicode_escape(bytes, pos, units) {
        lengths[count] = 6 * units.len();
    }
    lengths
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_longest_first_and_skips_empty() {
        let r = Redactor::new(vec![
            "tok".to_string(),
            "tok123".to_string(),
            String::new(),
            "supersecret".to_string(),
        ]);
        assert_eq!(r.redact("tok123 and tok"), "*** and ***");
        assert_eq!(r.redact("Bearer supersecret and tok123"), "Bearer *** and ***");
        assert_eq!(r.redact("plain"), "plain");
        let empty = Redactor::new(vec![String::new()]);
        assert_eq!(empty.redact("anything"), "anything");
    }

    #[test]
    fn redacts_in_url_header_body_error_strings() {
        let r = Redactor::new(vec!["s3cr3t".to_string(), "cap_val".to_string()]);
        assert_eq!(r.redact("https://x/?token=s3cr3t"), "https://x/?token=***");
        assert_eq!(r.redact("Authorization: Bearer s3cr3t"), "Authorization: Bearer ***");
        assert_eq!(r.redact("{\"v\":\"cap_val\"}"), "{\"v\":\"***\"}");
        assert_eq!(r.redact("error: cap_val failed"), "error: *** failed");
    }

    #[test]
    fn redacts_percent_encoded_and_json_escaped_variants() {
        let secret = "pa ss\"q\\w";
        let r = Redactor::new(vec![secret.to_string()]);
        assert_eq!(r.redact("?t=pa%20ss%22q\\w"), "?t=***");
        assert_eq!(r.redact("?t=pa+ss"), "?t=pa+ss");
        assert_eq!(r.redact("{\"seen\":\"pa ss\\\"q\\\\w\"}"), "{\"seen\":\"***\"}");
        assert_eq!(r.redact("{\"seen\":\"pa%20ss%22q\\w\"}"), "{\"seen\":\"***\"}");
        assert_eq!(r.redact("https://x/pa%20ss%22q%5Cw"), "https://x/***");
        assert_eq!(r.redact("https://x/p/pa%20ss%22q/w"), "https://x/p/***");
        let apostrophe = Redactor::new(vec!["pass word's".to_string()]);
        assert_eq!(apostrophe.redact("https://x/p/pass%20word's"), "https://x/p/***");
        assert_eq!(apostrophe.redact("https://x/?q=pass%20word%27s"), "https://x/?q=***");
    }

    #[test]
    fn redacts_alternate_json_escapes_and_lowercase_percent_escapes() {
        let r = Redactor::new(vec![
            "abc/def".to_string(),
            "päss".to_string(),
            "a<b&c".to_string(),
            "a+b".to_string(),
            "x=y'z".to_string(),
        ]);
        assert_eq!(r.redact("{\"t\":\"abc\\/def\"}"), "{\"t\":\"***\"}");
        assert_eq!(r.redact("{\"t\":\"p\\u00e4ss\"}"), "{\"t\":\"***\"}");
        assert_eq!(r.redact("{\"t\":\"p\\u00E4ss\"}"), "{\"t\":\"***\"}");
        assert_eq!(r.redact("{\"t\":\"a\\u003cb\\u0026c\"}"), "{\"t\":\"***\"}");
        assert_eq!(r.redact("{\"t\":\"a\\u002Bb\"}"), "{\"t\":\"***\"}");
        assert_eq!(r.redact("{\"t\":\"x\\u003dy\\u0027z\"}"), "{\"t\":\"***\"}");
        assert_eq!(r.redact("?t=abc%2fdef"), "?t=***");
        assert_eq!(r.redact("?t=p%c3%a4ss"), "?t=***");
    }

    #[test]
    fn redacts_per_character_json_escape_subsets_and_component_percent_forms() {
        let r = Redactor::new(vec![
            "pa ss\"q\\w".to_string(),
            "a`b".to_string(),
            "a=b'c".to_string(),
            "a=b<c".to_string(),
            "a=b&c".to_string(),
            "pa ss@!w".to_string(),
        ]);
        assert_eq!(r.redact("{\"x\":\"pa ss\\u0022q\\\\w\"}"), "{\"x\":\"***\"}");
        assert_eq!(r.redact("{\"x\":\"a\\u0060b\"}"), "{\"x\":\"***\"}");
        assert_eq!(r.redact("{\"x\":\"a=b\\u0027c\"}"), "{\"x\":\"***\"}");
        assert_eq!(r.redact("{\"x\":\"a=b\\u003cc\"}"), "{\"x\":\"***\"}");
        assert_eq!(r.redact("{\"x\":\"a=b\\u003Cc\"}"), "{\"x\":\"***\"}");
        assert_eq!(r.redact("{\"x\":\"a=b\\u0026c\"}"), "{\"x\":\"***\"}");
        assert_eq!(r.redact("?q=pa%20ss%40!w"), "?q=***");
    }

    #[test]
    fn backtracks_over_ambiguous_backslash_and_percent_encodings() {
        let r = Redactor::new(vec![r"\\".to_string()]);
        assert_eq!(r.redact(r"\\%"), "***%");
        assert_eq!(r.redact(r"\\\\"), "***");
        let pct = Redactor::new(vec!["%25".to_string()]);
        assert_eq!(pct.redact("%2525"), "***");
    }

    #[test]
    fn redacts_large_values_without_panicking() {
        let big = "a\"b\\".repeat(10_000);
        let r = Redactor::new(vec![big.clone()]);
        assert_eq!(r.redact(&format!("x{big}y")), "x***y");
    }

    #[test]
    fn replacement_marker_is_not_reprocessed_and_unicode_ok() {
        let r = Redactor::new(vec!["*".to_string(), "é".to_string()]);
        assert_eq!(r.redact("a*é"), "a******");
    }
}
