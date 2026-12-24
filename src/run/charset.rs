//! Response body decoding from the `Content-Type` charset or a byte-order mark.

use std::collections::BTreeMap;

use encoding_rs::{Encoding, UTF_16BE, UTF_16LE, WINDOWS_1252};

use super::stream::stream_format;
use crate::redact::Redactor;

/// Shorter values can appear by chance inside multi-byte characters.
const MIN_HIDDEN_VALUE_LEN: usize = 4;

struct Transcoded {
    encoding: &'static Encoding,
    bom: Vec<u8>,
    text: String,
}

/// Decode a body to text. Without a usable charset or byte-order mark this is lossy UTF-8.
///
/// `known` holds secrets: a wrong label must not swallow part of one and so hide it from redaction.
pub(super) fn decode_body<'a>(
    raw: &[u8],
    headers: &BTreeMap<String, String>,
    known: impl IntoIterator<Item = &'a String>,
) -> String {
    match transcode(raw, headers, known) {
        Some(transcoded) => transcoded.text,
        None => String::from_utf8_lossy(raw).into_owned(),
    }
}

/// Like [`decode_body`], reusing the memory of `raw` when it is plain UTF-8.
pub(super) fn decode_body_owned<'a>(
    raw: Vec<u8>,
    headers: &BTreeMap<String, String>,
    known: impl IntoIterator<Item = &'a String>,
) -> String {
    match transcode(&raw, headers, known) {
        Some(transcoded) => transcoded.text,
        None => String::from_utf8(raw)
            .unwrap_or_else(|err| String::from_utf8_lossy(err.as_bytes()).into_owned()),
    }
}

/// Redact `values` in a body whose text differs from its UTF-8 view, keeping its encoding.
/// `None` means the body has no such encoding.
pub(super) fn redact_encoded(
    raw: &[u8],
    headers: &BTreeMap<String, String>,
    values: &[String],
) -> Option<Vec<u8>> {
    rewrite_encoded(raw, headers, values, |text| {
        Redactor::new(values.iter().cloned()).redact(text)
    })
}

/// Like [`redact_encoded`], with `rewrite` changing the text that may hold the `known` values.
pub(super) fn rewrite_encoded(
    raw: &[u8],
    headers: &BTreeMap<String, String>,
    known: &[String],
    rewrite: impl FnOnce(&str) -> String,
) -> Option<Vec<u8>> {
    let transcoded = transcode(raw, headers, known)?;
    let redacted = rewrite(&transcoded.text);
    if redacted == transcoded.text {
        return Some(raw.to_vec());
    }
    let mut out = transcoded.bom;
    // encoding_rs has no UTF-16 encoder.
    if transcoded.encoding == UTF_16LE {
        out.extend(redacted.encode_utf16().flat_map(u16::to_le_bytes));
    } else if transcoded.encoding == UTF_16BE {
        out.extend(redacted.encode_utf16().flat_map(u16::to_be_bytes));
    } else {
        out.extend_from_slice(&transcoded.encoding.encode(&redacted).0);
    }
    Some(out)
}

fn transcode<'a>(
    raw: &[u8],
    headers: &BTreeMap<String, String>,
    known: impl IntoIterator<Item = &'a String>,
) -> Option<Transcoded> {
    // SSE and NDJSON are UTF-8 by specification, whatever the label says.
    if stream_format(headers).is_some() {
        return None;
    }
    let (encoding, bom_len) = match Encoding::for_bom(raw) {
        Some(found) => found,
        None => (labelled_encoding(raw, headers)?, 0),
    };
    let (bom, content) = raw.split_at(bom_len);
    let (text, malformed) = encoding.decode_without_bom_handling(content);
    if bom.is_empty() {
        let utf16 = encoding == UTF_16LE || encoding == UTF_16BE;
        // Many servers label UTF-8 as ISO-8859-1, where any bytes decode without an error. Real
        // UTF-16 can be valid UTF-8 too, but only with NUL bytes unless it is a few characters.
        let mislabelled = (encoding == WINDOWS_1252 || utf16 || malformed)
            && is_utf8(raw)
            && !(utf16 && raw.contains(&0));
        if mislabelled {
            return None;
        }
    }
    let raw_view = String::from_utf8_lossy(raw);
    let hides_value = known.into_iter().any(|value| {
        value.len() >= MIN_HIDDEN_VALUE_LEN && raw_view.contains(value) && !text.contains(value)
    });
    (!hides_value).then(|| Transcoded {
        encoding,
        bom: bom.to_vec(),
        text: text.into_owned(),
    })
}

fn labelled_encoding(raw: &[u8], headers: &BTreeMap<String, String>) -> Option<&'static Encoding> {
    let (_, content_type) = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))?;
    let label = content_type.split(';').skip(1).find_map(|param| {
        let (name, value) = param.split_once('=')?;
        name.trim()
            .eq_ignore_ascii_case("charset")
            .then(|| value.trim().trim_matches(['"', '\'']))
    })?;
    let encoding = Encoding::for_label_no_replacement(label.as_bytes())?;
    // Plain `utf-16` without a byte-order mark does not say the byte order; ASCII shows it.
    if label.eq_ignore_ascii_case("utf-16") {
        let nuls = |offset| raw.iter().skip(offset).step_by(2).filter(|b| **b == 0);
        if nuls(0).count() > nuls(1).count() {
            return Some(UTF_16BE);
        }
    }
    Some(encoding)
}

/// Whether `raw` is UTF-8, allowing a last character cut off by the download view limit.
fn is_utf8(raw: &[u8]) -> bool {
    match std::str::from_utf8(raw) {
        Ok(_) => true,
        Err(err) => err.error_len().is_none() && !raw[..err.valid_up_to()].is_ascii(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(content_type: &str) -> BTreeMap<String, String> {
        BTreeMap::from([("content-type".to_string(), content_type.to_string())])
    }

    fn decode(raw: &[u8], content_type: &str) -> String {
        decode_body(raw, &headers(content_type), [])
    }

    fn utf16le(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn utf16be(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_be_bytes).collect()
    }

    #[test]
    fn decodes_labelled_text() {
        assert_eq!(decode(b"caf\xe9", "text/plain; charset=ISO-8859-1"), "café");
        assert_eq!(
            decode(b"caf\xe9", "text/plain; a=b; Charset=\"latin1\""),
            "café"
        );
        let sjis = b"\x93\xfa\x96\x7b";
        assert_eq!(decode(sjis, "text/plain;charset=Shift_JIS"), "日本");
        let jis = b"\x1b$BF|K\\\x1b(B";
        assert_eq!(decode(jis, "text/plain; charset=iso-2022-jp"), "日本");
        let json = "{\"a\":\"日本\"}";
        for (raw, label) in [
            (utf16le(json), "utf-16"),
            (utf16be(json), "utf-16"),
            (utf16le(json), "utf-16le"),
            (utf16be(json), "utf-16be"),
        ] {
            assert_eq!(
                decode(&raw, &format!("application/json; charset={label}")),
                json
            );
        }
    }

    #[test]
    fn byte_order_mark_wins_over_the_label_and_is_removed() {
        let mut raw = b"\xff\xfe".to_vec();
        raw.extend(utf16le("hé"));
        assert_eq!(decode(&raw, "text/plain; charset=iso-8859-1"), "hé");
        assert_eq!(decode(&raw, "text/plain"), "hé");
        assert_eq!(decode(b"\xef\xbb\xbf{}", "application/json"), "{}");
    }

    #[test]
    fn unusable_labels_keep_the_lossy_utf8_view() {
        let lossy = "caf\u{fffd}";
        for content_type in [
            "text/plain",
            "text/plain; charset",
            "text/plain; charset=",
            "text/plain; charset=nope",
            "text/plain; charset=utf-8",
            "text/plain; charset=hz-gb-2312",
            "text/event-stream; charset=iso-8859-1",
            "application/x-ndjson; charset=iso-8859-1",
        ] {
            assert_eq!(decode(b"caf\xe9", content_type), lossy, "{content_type}");
        }
        assert_eq!(decode_body(b"caf\xe9", &BTreeMap::new(), []), lossy);
        // UTF-8 with a wrong label, whole or cut off by the download view limit.
        for label in ["iso-8859-1", "us-ascii", "utf-16", "euc-jp"] {
            let content_type = format!("text/plain; charset={label}");
            assert_eq!(decode("né 日本".as_bytes(), &content_type), "né 日本");
        }
        assert_eq!(
            decode(b"n\xc3\xa9 \xe6\x97", "text/plain; charset=latin1"),
            "né \u{fffd}"
        );
    }

    #[test]
    fn a_wrong_label_cannot_hide_part_of_a_known_value() {
        // 0xE9 is a Shift_JIS lead byte that would swallow the `s`.
        let raw = b"\xe9secret-value";
        let known = ["secret-value".to_string()];
        let headers = headers("text/plain; charset=shift_jis");
        assert!(!decode_body(raw, &headers, []).contains("secret-value"));
        assert!(decode_body(raw, &headers, &known).contains("secret-value"));
        assert!(redact_encoded(raw, &headers, &known).is_none());
    }

    #[test]
    fn redacts_in_the_original_encoding() {
        let values = ["pässword".to_string()];
        let latin1 = headers("text/plain; charset=iso-8859-1");
        assert_eq!(
            redact_encoded(b"\xe9 p\xe4ssword", &latin1, &values).unwrap(),
            b"\xe9 ***"
        );
        let mut raw = b"\xfe\xff".to_vec();
        raw.extend(utf16be("é pässword"));
        let mut expected = b"\xfe\xff".to_vec();
        expected.extend(utf16be("é ***"));
        assert_eq!(redact_encoded(&raw, &latin1, &values).unwrap(), expected);
        assert_eq!(
            redact_encoded(b"\xe9 none", &latin1, &values).unwrap(),
            b"\xe9 none"
        );
    }
}
