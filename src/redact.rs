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

/// Hides values line by line. Some secrets start on one line and continue on the next, so the lines
/// of a file have to be passed together and in order.
pub fn redact(file_name: &str, lines: &[String]) -> Vec<String> {
    if is_secret_file(file_name) {
        return lines.iter().map(|_| HIDDEN.to_owned()).collect();
    }
    let mut in_key_block = false;
    let mut value_is_next = false;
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
            if value_is_next && !line.trim().is_empty() {
                value_is_next = false;
                return format!("{}{HIDDEN}", indent(line));
            }
            let line = hide_url_password(line);
            let (line, open) = hide_named_value(&line);
            value_is_next |= open;
            hide_random_words(&line)
        })
        .collect()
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

/// Hides what follows the first sensitive word. Also returns whether the value is still to come, on
/// the next line.
fn hide_named_value(line: &str) -> (String, bool) {
    // Lowercasing only ASCII keeps every byte position the same.
    let lower = line.to_ascii_lowercase();
    let word = SENSITIVE_WORDS
        .iter()
        .filter_map(|word| lower.find(word).map(|at| (at, at + word.len())))
        .min_by_key(|(start, end)| (*start, usize::MAX - *end));
    let Some((start, word_end)) = word else {
        return (line.to_owned(), false);
    };
    let is_name = |c: char| c.is_ascii_alphabetic() || c == '_' || c == '-';
    let name_end = line[word_end..]
        .find(|c: char| !is_name(c))
        .map_or(line.len(), |length| word_end + length);
    let after = &line[name_end..];
    let closing_tag = after.strip_prefix("</key>");
    let separators = |c: char| c.is_whitespace() || matches!(c, ':' | '=' | '"' | '\'' | '\\');
    let value = closing_tag.unwrap_or(after).trim_start_matches(separators);
    let value_text = value.trim_end_matches(|c: char| separators(c) || matches!(c, ',' | ';'));

    if value_text.is_empty() {
        let open = closing_tag.is_some() || after.contains([':', '=']);
        return (line.to_owned(), open);
    }
    let one_word = !value_text.contains(char::is_whitespace);
    let is_path = one_word && value_text.starts_with('/') && !looks_random(value_text);
    let is_login_setting = line[..start].trim().is_empty()
        && value_text
            .split_whitespace()
            .next()
            .is_some_and(|first| LOGIN_SETTINGS.contains(&first) || first.starts_with('['));
    if is_path
        || is_login_setting
        || PLAIN_VALUES.contains(&value_text.to_ascii_lowercase().as_str())
    {
        return (line.to_owned(), false);
    }
    let value_start = line.len() - value.len();
    (format!("{}{HIDDEN}", &line[..value_start]), false)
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
}
