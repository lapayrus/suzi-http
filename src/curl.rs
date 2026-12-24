//! Parse pasted `curl` command lines (terminal history, API docs, browser "Copy as cURL").

/// One parsed `curl` invocation. Values are raw; the importer sanitizes them before rendering.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CurlCommand {
    pub method: Option<String>,
    pub url: Option<String>,
    pub headers: Vec<(String, String)>,
    /// `-d`-style data joined with `&`, as curl does.
    pub data: Option<String>,
    pub data_file: Option<String>,
    pub json: bool,
    pub form: Vec<CurlForm>,
    /// Basic auth user; the password is never retained. Empty when there is no password: the
    /// user is then commonly an API key.
    pub user: Option<String>,
    /// `-u KEY:`, with an explicitly empty password.
    pub empty_password: bool,
    pub get: bool,
    pub head: bool,
    pub upload: bool,
    pub max_time: Option<u64>,
    /// Notes naming options only, never their values.
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CurlForm {
    Field(String, String),
    File(String, String),
}

#[derive(Debug, PartialEq, Eq)]
enum Token {
    Word(String),
    End,
}

/// Split POSIX-shell text into words. `$NAME`/`${NAME}` outside single quotes become `{{NAME}}`.
fn tokenize(input: &str) -> Result<Vec<Token>, String> {
    let mut tokens = Vec::new();
    let mut word: Option<String> = None;
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => match chars.next() {
                Some('\r') => {
                    chars.next_if_eq(&'\n');
                }
                Some('\n') | None => {}
                Some(next) => word.get_or_insert_default().push(next),
            },
            '\'' => {
                let out = word.get_or_insert_default();
                loop {
                    match chars.next() {
                        Some('\'') => break,
                        Some(next) => out.push(next),
                        None => return Err("unterminated single quote".to_string()),
                    }
                }
            }
            '"' => {
                let out = word.get_or_insert_default();
                loop {
                    match chars.next() {
                        Some('"') => break,
                        Some('\\') => match chars.next() {
                            Some('\n') => {}
                            Some(next @ ('"' | '\\' | '$' | '`')) => out.push(next),
                            Some(next) => {
                                out.push('\\');
                                out.push(next);
                            }
                            None => return Err("unterminated double quote".to_string()),
                        },
                        Some('$') => push_variable(&mut chars, out),
                        Some(next) => out.push(next),
                        None => return Err("unterminated double quote".to_string()),
                    }
                }
            }
            '$' if chars.next_if_eq(&'\'').is_some() => {
                read_ansi_c(&mut chars, word.get_or_insert_default())?;
            }
            '$' => push_variable(&mut chars, word.get_or_insert_default()),
            '#' if word.is_none() => while chars.next_if(|next| *next != '\n').is_some() {},
            '\n' | ';' | '|' | '&' => {
                tokens.extend(word.take().map(Token::Word));
                tokens.push(Token::End);
            }
            '<' | '>' => {
                // Drop a file-descriptor prefix such as the `2` in `2>/dev/null`.
                if let Some(current) = word.take()
                    && !current.bytes().all(|b| b.is_ascii_digit())
                {
                    tokens.push(Token::Word(current));
                }
                tokens.push(Token::End);
            }
            ch if ch.is_whitespace() => tokens.extend(word.take().map(Token::Word)),
            ch => word.get_or_insert_default().push(ch),
        }
    }
    tokens.extend(word.take().map(Token::Word));
    tokens.push(Token::End);
    Ok(tokens)
}

type Chars<'a> = std::iter::Peekable<std::str::Chars<'a>>;

fn push_variable(chars: &mut Chars<'_>, out: &mut String) {
    let braced = chars.peek() == Some(&'{');
    let mut ahead = chars.clone();
    if braced {
        ahead.next();
    }
    let mut name = String::new();
    while let Some(ch) = ahead.next_if(|ch| ch.is_ascii_alphanumeric() || *ch == '_') {
        name.push(ch);
    }
    let closed = !braced || ahead.next_if_eq(&'}').is_some();
    if closed && crate::parser::is_valid_ident(&name) {
        out.push_str("{{");
        out.push_str(&name);
        out.push_str("}}");
        *chars = ahead;
    } else {
        out.push('$');
    }
}

/// Bash `$'...'` quoting, which browsers emit for bodies with quotes or newlines.
fn read_ansi_c(chars: &mut Chars<'_>, out: &mut String) -> Result<(), String> {
    let unterminated = || "unterminated $' quote".to_string();
    loop {
        match chars.next().ok_or_else(unterminated)? {
            '\'' => return Ok(()),
            '\\' => match chars.next().ok_or_else(unterminated)? {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                kind @ ('u' | 'U' | 'x') => {
                    let mut value = read_hex(chars, kind);
                    // Browsers write astral characters as UTF-16 surrogate pairs.
                    if let Some(high @ 0xD800..=0xDBFF) = value {
                        let mut ahead = chars.clone();
                        if ahead.next() == Some('\\')
                            && ahead.next() == Some('u')
                            && let Some(low @ 0xDC00..=0xDFFF) = read_hex(&mut ahead, 'u')
                        {
                            value = Some(0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00));
                            *chars = ahead;
                        }
                    }
                    out.push(value.and_then(char::from_u32).unwrap_or('\u{fffd}'));
                }
                other => out.push(other),
            },
            other => out.push(other),
        }
    }
}

fn read_hex(chars: &mut Chars<'_>, kind: char) -> Option<u32> {
    let max = match kind {
        'x' => 2,
        'u' => 4,
        _ => 8,
    };
    let mut digits = String::new();
    while digits.len() < max
        && let Some(ch) = chars.next_if(char::is_ascii_hexdigit)
    {
        digits.push(ch);
    }
    u32::from_str_radix(&digits, 16).ok()
}

/// Map a short option to its long name and whether it takes a value.
fn short_option(ch: char) -> Option<(&'static str, bool)> {
    Some(match ch {
        'X' => ("request", true),
        'H' => ("header", true),
        'd' => ("data", true),
        'F' => ("form", true),
        'u' => ("user", true),
        'A' => ("user-agent", true),
        'e' => ("referer", true),
        'b' => ("cookie", true),
        'm' => ("max-time", true),
        'T' => ("upload-file", true),
        'G' => ("get", false),
        'I' => ("head", false),
        'k' => ("insecure", false),
        'o' => ("output", true),
        'w' => ("write-out", true),
        'c' => ("cookie-jar", true),
        'x' => ("proxy", true),
        'E' => ("cert", true),
        'K' => ("config", true),
        'r' => ("range", true),
        'L' => ("location", false),
        's' => ("silent", false),
        'S' => ("show-error", false),
        'v' => ("verbose", false),
        'i' => ("include", false),
        'f' => ("fail", false),
        'g' => ("globoff", false),
        'N' => ("no-buffer", false),
        'O' => ("remote-name", false),
        '#' => ("progress-bar", false),
        '4' => ("ipv4", false),
        '6' => ("ipv6", false),
        _ => return None,
    })
}

fn long_takes_value(name: &str) -> bool {
    matches!(
        name,
        "request"
            | "header"
            | "data"
            | "data-raw"
            | "data-ascii"
            | "data-binary"
            | "data-urlencode"
            | "json"
            | "form"
            | "form-string"
            | "user"
            | "user-agent"
            | "referer"
            | "cookie"
            | "max-time"
            | "upload-file"
            | "url"
            | "oauth2-bearer"
            | "output"
            | "output-dir"
            | "write-out"
            | "cookie-jar"
            | "proxy"
            | "proxy-user"
            | "cert"
            | "key"
            | "cacert"
            | "capath"
            | "cert-type"
            | "key-type"
            | "pass"
            | "config"
            | "range"
            | "connect-timeout"
            | "retry"
            | "retry-delay"
            | "retry-max-time"
            | "max-redirs"
            | "resolve"
            | "connect-to"
            | "interface"
            | "limit-rate"
            | "ciphers"
            | "tls-max"
            | "aws-sigv4"
            | "unix-socket"
            | "dump-header"
            | "trace"
            | "trace-ascii"
            | "noproxy"
            | "url-query"
    )
}

/// Output/progress options with no effect on the request itself.
fn is_cosmetic(name: &str) -> bool {
    matches!(
        name,
        "location"
            | "silent"
            | "show-error"
            | "verbose"
            | "include"
            | "fail"
            | "fail-with-body"
            | "globoff"
            | "no-buffer"
            | "remote-name"
            | "progress-bar"
            | "compressed"
            | "output"
            | "output-dir"
            | "write-out"
            | "http1.1"
            | "http2"
            | "no-progress-meter"
    )
}

impl CurlCommand {
    fn note(&mut self, note: String) {
        if !self.notes.contains(&note) {
            self.notes.push(note);
        }
    }

    fn append_data(&mut self, value: &str) {
        match &mut self.data {
            Some(data) => {
                data.push('&');
                data.push_str(value);
            }
            None => self.data = Some(value.to_string()),
        }
    }

    fn apply(&mut self, name: &str, value: &str) {
        match name {
            "request" => self.method = Some(value.to_string()),
            "url" => {
                if self.url.is_some() {
                    self.note("only the first URL of a multi-URL command is imported".to_string());
                } else {
                    self.url = Some(value.to_string());
                }
            }
            "header" => match value.split_once(':') {
                Some((name, value)) => self
                    .headers
                    .push((name.trim().to_string(), value.trim().to_string())),
                None => self.note("skipped a --header without a `Name: value` pair".to_string()),
            },
            "user-agent" => self
                .headers
                .push(("User-Agent".to_string(), value.to_string())),
            "referer" => self
                .headers
                .push(("Referer".to_string(), value.to_string())),
            "cookie" if value.contains('=') => {
                self.headers.push(("Cookie".to_string(), value.to_string()))
            }
            "cookie" => self.note("skipped --cookie file".to_string()),
            "oauth2-bearer" => self
                .headers
                .push(("Authorization".to_string(), format!("Bearer {value}"))),
            "data" | "data-ascii" | "data-binary" | "json" => {
                self.json |= name == "json";
                match value.strip_prefix('@') {
                    Some("-") => self.note(format!("skipped --{name} read from stdin")),
                    Some(path) => self.data_file = Some(path.to_string()),
                    // Repeated --json values are concatenated without a separator.
                    None if name == "json" => self.data.get_or_insert_default().push_str(value),
                    None => self.append_data(value),
                }
            }
            "data-raw" => self.append_data(value),
            "data-urlencode" => match value.split_once('=') {
                Some(("", content)) => self.append_data(&form_encode(content)),
                Some((name, content)) => {
                    self.append_data(&format!("{name}={}", form_encode(content)));
                }
                None if value.contains('@') => {
                    self.note("skipped --data-urlencode read from a file".to_string());
                }
                None => self.append_data(&form_encode(value)),
            },
            "form" | "form-string" => match value.split_once('=') {
                Some((field, content)) if name == "form" && content.starts_with('@') => {
                    let path = content[1..].split(';').next().unwrap_or("");
                    self.form.push(CurlForm::File(
                        field.to_string(),
                        path.trim_matches('"').to_string(),
                    ));
                }
                Some((_, content)) if name == "form" && content.starts_with('<') => {
                    self.note("skipped --form field read from a file".to_string());
                }
                Some((field, content)) => self
                    .form
                    .push(CurlForm::Field(field.to_string(), content.to_string())),
                None => self.note(format!("skipped malformed --{name}")),
            },
            "user" => {
                let (user, password) = match value.split_once(':') {
                    Some((user, password)) => (user, Some(password.trim())),
                    None => (value, None),
                };
                self.empty_password = password == Some("");
                let named = password.is_some_and(|password| !password.is_empty());
                self.user = Some(if named {
                    user.to_string()
                } else {
                    String::new()
                });
            }
            "upload-file" => {
                self.upload = true;
                self.data_file = Some(value.to_string());
            }
            "max-time" => {
                self.max_time = value
                    .parse::<f64>()
                    .ok()
                    .filter(|secs| *secs > 0.0 && *secs <= 86_400.0)
                    .map(|secs| secs.ceil() as u64);
            }
            "get" => self.get = true,
            "head" => self.head = true,
            "insecure" => self.note(
                "ignored --insecure; suzi always verifies TLS (use `suzi run --cacert`)"
                    .to_string(),
            ),
            "cert" | "key" => self.note(format!(
                "ignored --{name}; pass `suzi run --client-cert/--client-key`"
            )),
            "cacert" => self.note("ignored --cacert; pass `suzi run --cacert`".to_string()),
            name if is_cosmetic(name) => {}
            name => self.note(format!("ignored unsupported curl option --{name}")),
        }
    }
}

fn form_encode(input: &str) -> String {
    url::form_urlencoded::byte_serialize(input.as_bytes()).collect()
}

/// Parse every `curl` command in `input`; other commands in the paste are ignored.
pub fn parse(input: &str) -> Result<Vec<CurlCommand>, String> {
    let mut commands = Vec::new();
    let mut words: Vec<String> = Vec::new();
    for token in tokenize(input)? {
        match token {
            Token::Word(word) => words.push(word),
            Token::End => {
                let line = std::mem::take(&mut words);
                // Tolerate a pasted `$ ` prompt.
                let start = usize::from(line.first().is_some_and(|word| word == "$"));
                let is_curl = line.get(start).is_some_and(|word| {
                    let name = word.rsplit(['/', '\\']).next().unwrap_or(word);
                    name == "curl" || name == "curl.exe"
                });
                if is_curl {
                    parse_args(&line[start + 1..], &mut commands)?;
                }
            }
        }
    }
    Ok(commands)
}

fn parse_args(args: &[String], commands: &mut Vec<CurlCommand>) -> Result<(), String> {
    let mut command = CurlCommand::default();
    let mut args = args.iter();
    let missing = |name: &str| format!("curl option --{name} is missing its value");
    while let Some(arg) = args.next() {
        if arg == "--next" || arg == "-:" {
            commands.push(std::mem::take(&mut command));
        } else if let Some(name) = arg.strip_prefix("--").filter(|name| !name.is_empty()) {
            // Never echo the raw token: a malformed paste may glue a credential to it.
            let safe = name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-.".contains(&b));
            if !safe {
                command.note("ignored a malformed curl option".to_string());
            } else if long_takes_value(name) {
                let value = args.next().ok_or_else(|| missing(name))?;
                command.apply(name, value);
            } else {
                command.apply(name, "");
            }
        } else if let Some(cluster) = arg.strip_prefix('-').filter(|rest| !rest.is_empty()) {
            let mut rest = cluster;
            while let Some(ch) = rest.chars().next() {
                rest = &rest[ch.len_utf8()..];
                match short_option(ch) {
                    Some((name, true)) => {
                        if rest.is_empty() {
                            let value = args.next().ok_or_else(|| missing(name))?;
                            command.apply(name, value);
                        } else {
                            command.apply(name, rest);
                        }
                        break;
                    }
                    Some((name, false)) => command.apply(name, ""),
                    None => {
                        command.note("ignored an unknown short curl option".to_string());
                        break;
                    }
                }
            }
        } else {
            command.apply("url", arg);
        }
    }
    commands.push(command);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(input: &str) -> CurlCommand {
        let mut commands = parse(input).unwrap();
        assert_eq!(commands.len(), 1, "{commands:?}");
        commands.remove(0)
    }

    #[test]
    fn parses_quotes_continuations_and_attached_short_options() {
        let cmd = one(
            "$ curl -sSL -XPOST 'https://x.test/a?b=1&c=2' \\\n  -H\"Accept: a \\\"b\\\"\" \\\r\n --data-raw $'it\\'s\\n\\u0041\\ud83d\\ude00' > out.json 2>/dev/null",
        );
        assert_eq!(cmd.method.as_deref(), Some("POST"));
        assert_eq!(cmd.url.as_deref(), Some("https://x.test/a?b=1&c=2"));
        assert_eq!(cmd.headers, [("Accept".into(), "a \"b\"".into())]);
        assert_eq!(cmd.data.as_deref(), Some("it's\nA\u{1f600}"));
        assert!(cmd.notes.is_empty(), "{:?}", cmd.notes);
    }

    #[test]
    fn shell_variables_become_templates_except_in_single_quotes() {
        let cmd = one("curl \"$BASE/${ver}/$1\" -d '$KEEP' -d \"cost=$\"");
        assert_eq!(cmd.url.as_deref(), Some("{{BASE}}/{{ver}}/$1"));
        assert_eq!(cmd.data.as_deref(), Some("$KEEP&cost=$"));
    }

    #[test]
    fn data_form_user_and_flags() {
        let cmd = one(
            "curl x.test -u me:hunter2 -F a=b -F 'f=@up.png;type=image/png' --data-urlencode 'q=a b' -k -m 1.5",
        );
        assert_eq!(cmd.user.as_deref(), Some("me"));
        assert!(!format!("{cmd:?}").contains("hunter2"));
        assert_eq!(
            cmd.form,
            [
                CurlForm::Field("a".into(), "b".into()),
                CurlForm::File("f".into(), "up.png".into())
            ]
        );
        assert_eq!(cmd.data.as_deref(), Some("q=a+b"));
        assert_eq!(cmd.max_time, Some(2));
        assert_eq!(cmd.notes.len(), 1);
    }

    #[test]
    fn splits_commands_and_reports_errors_without_values() {
        let commands =
            parse("# docs\ncurl a.test && echo hi; curl b.test --next c.test\n").unwrap();
        let urls: Vec<_> = commands.iter().filter_map(|c| c.url.as_deref()).collect();
        assert_eq!(urls, ["a.test", "b.test", "c.test"]);
        assert!(parse("curl 'https://x").is_err());
        assert!(parse("curl x -H").is_err());
        let noisy = one("curl x --token=hunter2 --weird");
        assert!(!noisy.notes.join(" ").contains("hunter2"));
    }
}
