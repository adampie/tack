//! Hides values that look like secrets, because people paste plans into public places. This is a
//! guess from names and shapes, so it can miss a secret that looks like ordinary text.

const HIDDEN: &str = "(sensitive value)";

const SENSITIVE_WORDS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "apikey",
    "api_key",
    "api-key",
    "privatekey",
    "private_key",
    "private-key",
    "presharedkey",
    "credential",
    "authorization",
    "bearer",
    "psk",
    "passcode",
    "_pwd",
    "accesskey",
    "access_key",
    "access-key",
    "signingkey",
    "signing_key",
    "signing-key",
    "encryptionkey",
    "encryption_key",
    "encryption-key",
    "cookie",
    "webhook",
];

/// What can follow a sensitive word without being a secret, such as `PasswordAuthentication no`.
const PLAIN_VALUES: &[&str] = &["yes", "no", "true", "false", "on", "off", "null", "none"];

/// The words that follow `password` in a PAM file and `passwd:` in `nsswitch.conf`.
const LOGIN_SETTINGS: &[&str] = &[
    "files",
    "compat",
    "required",
    "requisite",
    "sufficient",
    "optional",
    "include",
    "substack",
];

fn is_plain_value(value: &str) -> bool {
    PLAIN_VALUES.contains(&value.to_ascii_lowercase().as_str())
}

fn is_path(value: &str) -> bool {
    value.starts_with('/') && !value.contains(char::is_whitespace) && !looks_random(value)
}

/// Hides values line by line. Some secrets start on one line and continue on the next, so the lines
/// of a file have to be passed together and in order.
pub fn redact(file_name: &str, lines: &[String]) -> Vec<String> {
    if is_secret_file(file_name) {
        return lines.iter().map(|_| HIDDEN.to_owned()).collect();
    }
    let mut in_key_block = false;
    let mut open: Option<OpenValue> = None;
    lines
        .iter()
        .map(|line| {
            if line.contains("-----BEGIN") && line.contains("PRIVATE KEY") {
                in_key_block = true;
            }
            if in_key_block {
                in_key_block = !line.contains("-----END");
                return HIDDEN.to_owned();
            }
            if let Some(value) = &mut open {
                if line.trim().is_empty() {
                    return line.clone();
                }
                if value.takes(line) {
                    return format!("{}{HIDDEN}", indent(line));
                }
                open = None;
            }
            let (shown, still_open) = hide_named_value(&hide_url_password(line));
            open = still_open;
            hide_random_words(&shown)
        })
        .collect()
}

/// A sensitive value that goes on after the line with its name.
#[derive(Default)]
struct OpenValue {
    /// How far the line with the name is indented. Everything deeper belongs to the value.
    indent: usize,
    /// How many brackets or tags are still open.
    depth: usize,
    /// The quote that is still open.
    quote: Option<char>,
    /// Whether the next line is the value even when it is not indented further.
    next_line: bool,
}

impl OpenValue {
    fn takes(&mut self, line: &str) -> bool {
        let text = line.trim();
        let deeper = indent(line).len() > self.indent;
        let list_item = text.starts_with("- ") && indent(line).len() == self.indent;
        if !(self.next_line || self.depth > 0 || self.quote.is_some() || deeper || list_item) {
            return false;
        }
        self.next_line = false;
        if let Some(quote) = self.quote {
            if text.matches(quote).count() % 2 == 1 {
                self.quote = None;
            }
            return true;
        }
        self.depth = depth_after(self.depth, text);
        true
    }
}

/// Counts brackets and XML tags. A bracket inside a string can miscount, but then the indentation
/// still says what belongs to the value.
fn depth_after(depth: usize, text: &str) -> usize {
    if text.starts_with('<') {
        let opens = matches!(text, "<dict>" | "<array>");
        let closes = matches!(text, "</dict>" | "</array>");
        return (depth + usize::from(opens)).saturating_sub(usize::from(closes));
    }
    text.chars().fold(depth, |depth, c| match c {
        '{' | '[' | '(' => depth + 1,
        '}' | ']' | ')' => depth.saturating_sub(1),
        _ => depth,
    })
}

fn is_secret_file(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let stem = name.split_once('.').map_or(name.as_str(), |(stem, _)| stem);
    [".key", ".pem"].iter().any(|end| name.ends_with(end))
        || ["password", "passphrase", "secret", "token"]
            .iter()
            .any(|end| stem.ends_with(end))
}

fn indent(line: &str) -> &str {
    &line[..line.len() - line.trim_start().len()]
}

/// Hides what follows the first sensitive word. Also returns the value when it goes on after this
/// line.
fn hide_named_value(line: &str) -> (String, Option<OpenValue>) {
    // Lowercasing only ASCII keeps every byte position the same.
    let lower = line.to_ascii_lowercase();
    let word = SENSITIVE_WORDS
        .iter()
        .filter_map(|word| lower.find(word).map(|at| (at, at + word.len())))
        .min_by_key(|(start, end)| (*start, usize::MAX - *end));
    let Some((start, word_end)) = word else {
        return (line.to_owned(), None);
    };
    let is_name = |c: char| c.is_ascii_alphabetic() || c == '_' || c == '-';
    let name_end = line[word_end..]
        .find(|c: char| !is_name(c))
        .map_or(line.len(), |length| word_end + length);
    let after = &line[name_end..];
    if after.starts_with("()") {
        // A shell function, whose body is not a value.
        return (line.to_owned(), None);
    }
    let after_tag = ["</key>", "</string>"]
        .iter()
        .find_map(|tag| after.strip_prefix(tag));
    let separators = |c: char| c.is_whitespace() || matches!(c, ':' | '=' | '"' | '\'' | '\\');
    let value = after_tag.unwrap_or(after).trim_start_matches(separators);
    let value_text = value.trim_end_matches(|c: char| separators(c) || matches!(c, ',' | ';'));

    let open = OpenValue {
        indent: indent(line).len(),
        depth: depth_after(0, value_text),
        quote: open_quote(line, after),
        next_line: after_tag.is_some()
            || line.ends_with('\\')
            || (value_text.is_empty() && names_the_next_value(&lower)),
    };
    let goes_on = open.depth > 0 || open.quote.is_some();

    if value_text.is_empty() {
        let is_open = goes_on || open.next_line || after.contains([':', '=']);
        return (line.to_owned(), is_open.then_some(open));
    }
    if matches!(value_text, "{" | "[" | "(") {
        return (line.to_owned(), Some(open));
    }
    if value_text.starts_with(['|', '>']) && value_text.len() <= 3 {
        // A YAML block, whose lines are indented further.
        return (line.to_owned(), Some(open));
    }
    let is_login_setting = line[..start].trim().is_empty()
        && value_text
            .split_whitespace()
            .next()
            .is_some_and(|first| LOGIN_SETTINGS.contains(&first) || is_pam_actions(first));
    if is_login_setting || is_path(value_text) || is_plain_value(value_text) {
        return (line.to_owned(), None);
    }
    let value_start = line.len() - value.len();
    let shown = format!("{}{HIDDEN}", &line[..value_start]);
    (shown, goes_on.then_some(open))
}

/// Whether a line of JSON or YAML that ends in a sensitive name says what the next line holds, such
/// as `"--password",` or `"name": "DB_PASSWORD",`.
fn names_the_next_value(lower: &str) -> bool {
    let text =
        lower.trim_start_matches(|c: char| c.is_whitespace() || matches!(c, '{' | '"' | '\''));
    let text = text.strip_prefix("- ").unwrap_or(text);
    text.starts_with('-')
        || ["name", "key", "id"].iter().any(|field| {
            text.strip_prefix(field)
                .is_some_and(|rest| rest.starts_with(['"', ':']))
        })
}

/// Such as `[success=1` in a PAM file.
fn is_pam_actions(word: &str) -> bool {
    word.starts_with('[') && word.contains('=')
}

/// The quote around a value that does not end on this line.
fn open_quote(line: &str, after: &str) -> Option<char> {
    if line.matches('"').count() % 2 == 1 {
        return Some('"');
    }
    // An apostrophe is more often part of a sentence, so it has to be where a value starts.
    let value = after.trim_start_matches([' ', '\t', ':', '=']);
    (value.starts_with('\'') && value.matches('\'').count() == 1 && value.len() < after.len())
        .then_some('\'')
}

/// Hides the password in `scheme://user:password@host`.
fn hide_url_password(line: &str) -> String {
    let mut shown = String::new();
    let mut rest = line;
    while let Some(at) = rest.find("://") {
        let (before, after) = rest.split_at(at + 3);
        shown.push_str(before);
        let end = after
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '"' | '\''))
            .unwrap_or(after.len());
        let (host, tail) = after.split_at(end);
        match host.rsplit_once('@') {
            Some((login, host)) if login.contains(':') => {
                let user = login.split(':').next().unwrap_or_default();
                shown.push_str(&format!("{user}:{HIDDEN}@{host}"));
            }
            _ => shown.push_str(host),
        }
        rest = tail;
    }
    shown + rest
}

/// Hides words that look generated, such as API tokens and password hashes.
fn hide_random_words(line: &str) -> String {
    // A Git revision looks like a token, but is public and says which nixpkgs a system has.
    let allows_hex = line.to_ascii_lowercase().contains("revision");

    let is_word =
        |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '_' | '-' | '$' | '.');
    let mut shown = String::new();
    let mut rest = line;
    while let Some(start) = rest.find(is_word) {
        let (before, word) = rest.split_at(start);
        let end = word.find(|c: char| !is_word(c)).unwrap_or(word.len());
        shown.push_str(before);
        shown.push_str(
            if looks_random(&word[..end]) && !(allows_hex && is_hex(&word[..end])) {
                HIDDEN
            } else {
                &word[..end]
            },
        );
        rest = &word[end..];
    }
    shown + rest
}

fn is_hex(word: &str) -> bool {
    word.len() >= 32 && word.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Long runs of letters and digits, such as API keys without capitals.
fn is_random_lowercase(run: &str) -> bool {
    let digits = run.bytes().filter(u8::is_ascii_digit).count();
    run.len() >= 24 && digits < run.len() && digits * 8 >= run.len()
}

fn looks_random(word: &str) -> bool {
    let is_password_hash = word.len() > 20
        && word.starts_with('$')
        && word[1..].find('$').is_some_and(|at| (1..=8).contains(&at));
    if is_password_hash {
        return true;
    }
    word.split(['/', '.', '$']).any(|part| {
        let count = |test: fn(&u8) -> bool| part.bytes().filter(test).count();
        let digits = count(u8::is_ascii_digit);
        let mixed = count(u8::is_ascii_uppercase) > 0 && count(u8::is_ascii_lowercase) > 0;
        let known_prefix = [
            "ghp_",
            "gho_",
            "ghs_",
            "github_pat_",
            "sk-",
            "xox",
            "AKIA",
            "glpat-",
        ]
        .iter()
        .any(|prefix| part.starts_with(prefix));
        (known_prefix && part.len() >= 16)
            || is_hex(part)
            || part.split(['-', '_']).any(is_random_lowercase)
            || (part.len() >= 20 && mixed && digits * 12 >= part.len())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn redact_line(line: &str) -> String {
        redact("app.conf", &[line.to_owned()]).remove(0)
    }

    #[test]
    fn values_that_look_secret_are_hidden() {
        let cases = [
            ("db_password = hunter2", "db_password = (sensitive value)"),
            (
                "Environment=\"API_KEY=abc\"",
                "Environment=\"API_KEY=(sensitive value)",
            ),
            ("psk=correct horse battery", "psk=(sensitive value)"),
            (
                "url = https://me:hunter2@example.org/x",
                "url = https://me:(sensitive value)@example.org/x",
            ),
            (
                "root:$6$abcdefgh$ijklmnopqrstuv:1::",
                "root:(sensitive value):1::",
            ),
            ("key abcdefghijkl0123456789mnop", "key (sensitive value)"),
            ("x ghp_abcdefghijklmnop0123 y", "x (sensitive value) y"),
            (
                "id = 0123456789abcdef0123456789abcdef",
                "id = (sensitive value)",
            ),
        ];
        for (line, expected) in cases {
            assert_eq!(redact_line(line), expected);
        }
    }

    #[test]
    fn ordinary_settings_stay_readable() {
        for line in [
            "PasswordAuthentication no",
            "passwordFile = /run/secrets/db",
            "password sufficient pam_unix.so nullok",
            "ExecStart=/nix/store/…-openssh-10.0p2/bin/sshd -D -f /etc/ssh/sshd_config",
            "passwd:    files systemd",
            r#"{"nixpkgsRevision":"0123456789abcdef0123456789abcdef01234567"}"#,
            "worker_processes 4;",
            "export XDG_CONFIG_DIRS=/etc/xdg:/run/current-system/sw/etc/xdg",
            "url = https://example.org:8443/a@b",
        ] {
            assert_eq!(redact_line(line), line);
        }
    }

    #[test]
    fn a_secret_on_the_next_line_is_hidden() {
        let lines = [
            "<key>Password</key>",
            "  <string>hunter2</string>",
            "<true/>",
        ];
        let lines = lines.map(str::to_owned);
        assert_eq!(
            redact("agent.plist", &lines),
            ["<key>Password</key>", "  (sensitive value)", "<true/>"]
        );
    }

    #[test]
    fn private_keys_and_secret_files_are_hidden_whole() {
        let key = [
            "-----BEGIN PRIVATE KEY-----",
            "abc",
            "-----END PRIVATE KEY-----",
            "after",
        ];
        assert_eq!(
            redact("notes", &key.map(str::to_owned)),
            [HIDDEN, HIDDEN, HIDDEN, "after"]
        );
        assert_eq!(redact("db-password.txt", &["hunter2".to_owned()]), [HIDDEN]);
    }

    #[test]
    fn everything_nested_under_a_secret_name_is_hidden() {
        let cases = [
            // JSON that does not parse, and Nix.
            "\"credentials\": {\n  \"files\": [\n    \"hunter2\"\n  ]\n},",
            // Without indentation, only the brackets say where it ends.
            "secrets = {\na = [\nhunter2\n]\nb = hunter2\n}",
            // YAML.
            "secrets:\n  db:\n    user: hunter2",
            "tokens:\n- hunter2\n- hunter2",
            "password: |\n  hunter2\n  hunter2",
            // A launchd plist.
            "<key>Credentials</key>\n<dict>\n<key>a</key>\n<string>hunter2</string>\n</dict>",
            "<string>--password</string>\n<string>hunter2</string>",
            // Names and values that are apart.
            "{\n  \"name\": \"DB_PASSWORD\",\n  \"value\": \"hunter2\"\n}",
            "- name: DB_PASSWORD\n  value: hunter2",
            "[\n  \"--password\",\n  \"hunter2\"\n]",
            // Shell.
            "password=\"hunter1\nhunter2\"",
            "password='hunter1\nhunter2'",
            "login --password \\\n  hunter2",
        ];
        for case in cases {
            let text = format!("{case}\nport = 80");
            let lines: Vec<String> = text.lines().map(str::to_owned).collect();
            let shown = redact("app.conf", &lines).join("\n");
            assert!(!shown.contains("hunter2"), "{shown}");
            assert!(shown.ends_with("\nport = 80"), "{shown}");
        }
    }

    #[test]
    fn lines_after_an_empty_or_ordinary_value_stay_readable() {
        for text in [
            "password=\nport=80",
            "read_password() {\n  echo hello\n}",
            "PasswordAuthentication no\n  Port 22",
            "# don't log the password\necho hello",
        ] {
            let lines: Vec<String> = text.lines().map(str::to_owned).collect();
            assert_eq!(redact("app.conf", &lines).join("\n"), text);
        }
    }
}
