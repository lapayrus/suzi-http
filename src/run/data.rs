//! `--data`: rows of a CSV, JSON, or NDJSON file, each run as its own pass over the selection.
//!
//! Errors name rows, lines, and columns, never cell values.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::Path;

use serde_json::value::RawValue;

use super::discovery::normalize_display_path;
use crate::parser::{RequestFile, is_valid_ident};

const MAX_ROWS: usize = 10_000;
const MAX_BYTES: u64 = 16 * 1024 * 1024;
const MAX_SHOWN_NAME_CHARS: usize = 40;

type Cells = BTreeMap<String, String>;

#[derive(Debug, Default)]
pub(crate) struct DataSet {
    /// Every column, including ones that only some rows set.
    pub(crate) columns: BTreeSet<String>,
    pub(super) rows: Vec<Row>,
}

#[derive(Debug)]
pub(super) struct Row {
    /// 1-based, not counting a CSV header.
    pub(super) number: usize,
    cells: Cells,
}

impl Row {
    /// `file` without its requests, with this row's cells as variables. `overrides` (`--var`) win.
    pub(super) fn scope(&self, file: &RequestFile, overrides: &Cells) -> RequestFile {
        let mut file_vars = file.file_vars.clone();
        file_vars.extend(self.cells.clone());
        file_vars.extend(overrides.clone());
        RequestFile {
            path: file.path.clone(),
            base_dir: file.base_dir.clone(),
            file_vars,
            requests: Vec::new(),
        }
    }
}

/// Read a data file; its extension picks the format.
pub(crate) fn load(path: &Path) -> Result<DataSet, String> {
    let display = normalize_display_path(path);
    let extension = path.extension().and_then(|extension| extension.to_str());
    let parse = match extension.map(str::to_ascii_lowercase).as_deref() {
        Some("csv") => parse_csv,
        Some("json") => parse_json,
        Some("ndjson" | "jsonl") => parse_ndjson,
        _ => {
            return Err(format!(
                "data file `{display}` must end in .csv, .json, .ndjson, or .jsonl"
            ));
        }
    };
    let failed = |err: std::io::Error| format!("failed to read data file `{display}`: {err}");
    let mut bytes = Vec::new();
    fs::File::open(path)
        .map_err(failed)?
        .take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(failed)?;
    decode(&bytes)
        .and_then(parse)
        .and_then(|data| match data.rows.len() {
            0 => Err("it has no rows".to_string()),
            rows if rows > MAX_ROWS => Err(format!("it has {rows} rows; the limit is {MAX_ROWS}")),
            _ => Ok(data),
        })
        .map_err(|reason| format!("data file `{display}`: {reason}"))
}

fn decode(bytes: &[u8]) -> Result<&str, String> {
    if bytes.len() as u64 > MAX_BYTES {
        return Err(format!("it is over {} MiB", MAX_BYTES / (1024 * 1024)));
    }
    let text = std::str::from_utf8(bytes).map_err(|err| {
        let valid = &bytes[..err.valid_up_to()];
        let line = valid.iter().filter(|byte| **byte == b'\n').count() + 1;
        format!("line {line} is not UTF-8; save the file as UTF-8")
    })?;
    Ok(text.strip_prefix('\u{feff}').unwrap_or(text))
}

fn check_name(name: &str) -> Result<(), String> {
    if is_valid_ident(name) {
        return Ok(());
    }
    let mut shown: String = name.chars().take(MAX_SHOWN_NAME_CHARS).collect();
    if shown.len() < name.len() {
        shown.push_str("...");
    }
    Err(format!(
        "column `{}` is not a valid variable name (expected [A-Za-z_][A-Za-z0-9_]*)",
        shown.escape_debug()
    ))
}

fn parse_csv(text: &str) -> Result<DataSet, String> {
    let mut data = DataSet::default();
    let mut records = csv_records(text)?.into_iter();
    let Some((_, header)) = records.next() else {
        return Ok(data);
    };
    let names: Vec<String> = header.iter().map(|name| name.trim().to_string()).collect();
    for name in &names {
        check_name(name).map_err(|err| format!("{err}; the first line must name the columns"))?;
        if !data.columns.insert(name.clone()) {
            return Err(format!("column `{name}` appears twice"));
        }
    }
    for (line, fields) in records {
        let number = data.rows.len() + 1;
        if fields.len() != names.len() {
            return Err(format!(
                "row {number} (line {line}) has {} cells, but the header has {}",
                fields.len(),
                names.len()
            ));
        }
        let cells = names.iter().cloned().zip(fields).collect();
        data.rows.push(Row { number, cells });
    }
    Ok(data)
}

/// RFC 4180 records with the line each starts on. Blank lines are skipped. Misplaced quotes are
/// errors, because guessing could silently merge rows.
fn csv_records(text: &str) -> Result<Vec<(usize, Vec<String>)>, String> {
    let mut records = Vec::new();
    let mut fields = Vec::new();
    let mut chars = text.chars().peekable();
    let (mut line, mut first_line) = (1, 1);
    loop {
        let mut field = String::new();
        let quoted = chars.next_if_eq(&'"').is_some();
        if quoted {
            let opened = line;
            loop {
                match chars.next() {
                    None => return Err(format!("the quote on line {opened} is never closed")),
                    Some('"') if chars.next_if_eq(&'"').is_none() => break,
                    Some(ch) => {
                        line += usize::from(ch == '\n');
                        field.push(ch);
                    }
                }
            }
        }
        while let Some(ch) = chars.next_if(|ch| !matches!(ch, ',' | '\r' | '\n')) {
            if quoted {
                return Err(format!("line {line} has text after a closing quote"));
            }
            if ch == '"' {
                return Err(format!(
                    "line {line} has a quote inside an unquoted cell; quote the whole cell and double the quotes in it"
                ));
            }
            field.push(ch);
        }
        let end = chars.next();
        if end == Some(',') {
            fields.push(field);
            continue;
        }
        if quoted || !field.is_empty() || !fields.is_empty() {
            fields.push(field);
            records.push((first_line, std::mem::take(&mut fields)));
        }
        match end {
            None => return Ok(records),
            Some('\r') => _ = chars.next_if_eq(&'\n'),
            Some(_) => {}
        }
        line += 1;
        first_line = line;
    }
}

type JsonRow = BTreeMap<String, Box<RawValue>>;

fn parse_json(text: &str) -> Result<DataSet, String> {
    let rows: Vec<JsonRow> = serde_json::from_str(text)
        .map_err(|err| json_error(&err, err.line(), "a JSON array of objects"))?;
    json_rows(rows)
}

fn parse_ndjson(text: &str) -> Result<DataSet, String> {
    let rows = text
        .lines()
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty())
        .map(|(index, line)| {
            serde_json::from_str(line)
                .map_err(|err| json_error(&err, index + 1, "one JSON object per line"))
        })
        .collect::<Result<_, _>>()?;
    json_rows(rows)
}

/// serde_json's own message can quote the value.
fn json_error(err: &serde_json::Error, line: usize, expected: &str) -> String {
    if err.is_data() {
        format!("expected {expected} (line {line})")
    } else {
        format!("invalid JSON at line {line}, column {}", err.column())
    }
}

/// Strings are unescaped; other values keep their exact spelling, so large numbers stay intact.
/// `null` leaves the variable unset, like a missing key.
fn json_rows(rows: Vec<JsonRow>) -> Result<DataSet, String> {
    let mut data = DataSet::default();
    for (index, row) in rows.into_iter().enumerate() {
        let number = index + 1;
        let mut cells = Cells::new();
        for (name, value) in row {
            check_name(&name).map_err(|err| format!("row {number}: {err}"))?;
            data.columns.insert(name.clone());
            let value = match value.get() {
                "null" => continue,
                text if text.starts_with('"') => serde_json::from_str(text)
                    .map_err(|_| format!("row {number}: column `{name}` is not a valid string"))?,
                text => text.to_string(),
            };
            cells.insert(name, value);
        }
        data.rows.push(Row { number, cells });
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows(data: DataSet) -> Vec<Vec<(String, String)>> {
        let rows = data.rows.into_iter().enumerate();
        rows.map(|(index, row)| {
            assert_eq!(row.number, index + 1);
            row.cells.into_iter().collect()
        })
        .collect()
    }

    fn row(cells: &[(&str, &str)]) -> Vec<(String, String)> {
        let cells = cells.iter();
        cells
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect()
    }

    #[test]
    fn csv_quotes_newlines_and_line_endings() {
        for end in ["\n", "\r\n", "\r"] {
            let text = [
                "a, b ",
                "1,\"x, \"\"y\"\"\r\nz\"",
                "",
                " 2 ,",
                "\"\",é{{secret:X}}",
            ]
            .join(end);
            for text in [text.clone(), text + end] {
                assert_eq!(
                    rows(parse_csv(&text).unwrap()),
                    [
                        row(&[("a", "1"), ("b", "x, \"y\"\r\nz")]),
                        row(&[("a", " 2 "), ("b", "")]),
                        row(&[("a", ""), ("b", "é{{secret:X}}")]),
                    ],
                    "{text:?}"
                );
            }
        }
        // A quoted empty cell is a row; a blank line is not.
        let one = parse_csv("a\n\n\"\"\n").unwrap();
        assert_eq!(rows(one), [row(&[("a", "")])]);
    }

    #[test]
    fn csv_errors_locate_the_problem_without_cell_values() {
        for (text, expected) in [
            (
                "a,b\n1,2\n\"SENSITIVE\n\",2,3\n",
                "row 2 (line 3) has 3 cells",
            ),
            ("a,b\nSENSITIVE\n", "row 1 (line 2) has 1 cells"),
            (
                "a\n\"x\ny\"\n\"SENSITIVE\n\n",
                "quote on line 4 is never closed",
            ),
            (
                "a\n\"SENSITIVE\"x\n",
                "line 2 has text after a closing quote",
            ),
            ("a\nSENSITIVE\"\n", "line 2 has a quote inside"),
            (
                "a,user id\nSENSITIVE,2\n",
                "column `user id` is not a valid",
            ),
            ("a,\nSENSITIVE,2\n", "column `` is not a valid"),
            ("a,b,a\nSENSITIVE,2,3\n", "column `a` appears twice"),
        ] {
            let err = parse_csv(text).unwrap_err();
            assert!(err.contains(expected), "{text:?}: {err}");
            assert!(!err.contains("SENSITIVE"), "{err}");
        }
    }

    #[test]
    fn json_values_keep_their_spelling_and_null_is_unset() {
        let expected = [
            row(&[("big", "12345678901234567890123"), ("f", "1.50")]),
            row(&[("ok", "true"), ("o", r#"{"b": [1, null], "a": 2}"#)]),
            row(&[("s", "a\"\né")]),
        ]
        .map(|mut row| {
            row.sort();
            row
        });
        let lines = [
            r#"{"big": 12345678901234567890123, "f": 1.50, "s": null}"#,
            r#"{"ok": true, "o": {"b": [1, null], "a": 2}}"#,
            r#"{"s": "a\"\n\u00e9"}"#,
        ];
        let json = parse_json(&format!("[{}]", lines.join(",\n"))).unwrap();
        assert_eq!(
            json.columns.iter().collect::<Vec<_>>(),
            ["big", "f", "o", "ok", "s"]
        );
        assert_eq!(rows(json), expected);
        let ndjson = parse_ndjson(&(lines.join("\r\n\r\n") + "\n")).unwrap();
        assert_eq!(rows(ndjson), expected);
    }

    #[test]
    fn json_errors_locate_the_problem_without_cell_values() {
        for (text, expected) in [
            (
                "{\"a\": \"SENSITIVE\"}",
                "expected a JSON array of objects (line 1)",
            ),
            (
                "[{\"a\": 1},\n\"SENSITIVE\"]",
                "expected a JSON array of objects (line 2)",
            ),
            ("[{\"a\": SENSITIVE}]", "invalid JSON at line 1"),
            ("[{\"a\": 1}, {\"b-c\": 1}]", "row 2: column `b-c`"),
            ("[{\"a\": \"SENSITIVE\\ud800\"}]", "column `a`"),
        ] {
            let err = parse_json(text).unwrap_err();
            assert!(err.contains(expected), "{text}: {err}");
            assert!(!err.contains("SENSITIVE"), "{err}");
        }
        let err = parse_ndjson("{\"a\":1}\n\n\"SENSITIVE\"\n").unwrap_err();
        assert_eq!(err, "expected one JSON object per line (line 3)");
    }

    #[test]
    fn only_utf8_is_accepted_with_or_without_a_byte_order_mark() {
        assert_eq!(decode("\u{feff}a\n1".as_bytes()), Ok("a\n1"));
        let latin1 = decode(b"a\nb\xe9\n").unwrap_err();
        assert!(latin1.contains("line 2 is not UTF-8"), "{latin1}");
        assert!(decode(b"\xff\xfea\0").is_err());
    }
}
