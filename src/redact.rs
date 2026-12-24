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

/// How many values to follow at once. More than one is rare, and each makes every line slower.
const MAX_OPEN: usize = 32;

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
    value.starts_with('/')
        && !value.contains(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';'))
        && !looks_random(value)
}

/// Hides values line by line. Some secrets start on one line and continue on the next, so the lines
/// of a file have to be passed together and in order. `file` is the path of the file, starting with
/// the name of its store path.
pub fn redact(file: &str, lines: &[String]) -> Vec<String> {
    if is_secret_file(file) {
        return lines.iter().map(|_| HIDDEN.to_owned()).collect();
    }
    let first = lines.iter().map(|line| line.trim()).find(|l| !l.is_empty());
    let is_json = first.is_some_and(|first| first.starts_with('{') || first == "[");
    let mut in_key_block = false;
    let mut section: Option<Nesting> = None;
    let mut open: Vec<OpenValue> = Vec::new();
    let mut named: Option<usize> = None;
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
            if line.trim().is_empty() {
                return line.clone();
            }
            if let Some(nesting) = &mut section {
                if nesting.is_open() || !is_section_header(line) {
                    if !line.trim_start().starts_with(['#', ';']) {
                        nesting.read(line);
                    }
                    return format!("{}{HIDDEN}", indent(line));
                }
                section = None;
            }
            let is_sensitive_section =
                !is_json && is_section_header(line) && find_word(line, SENSITIVE_WORDS).is_some();
            if is_sensitive_section {
                section = Some(Nesting::default());
            }
            open.retain_mut(|value| value.takes(line));
            if !open.is_empty() {
                // A stray quote or bracket can make one value seem to go on too long and swallow the
                // name of the next, so that one is followed as well.
                if let (_, Some(value)) = hide_named_value(line, SENSITIVE_WORDS) {
                    open.retain(|outer| outer.is_open() || outer.indent < value.indent);
                    if open.len() == MAX_OPEN {
                        open.remove(0);
                    }
                    open.push(value);
                }
                return format!("{}{HIDDEN}", indent(line));
            }
            if is_sensitive_section {
                return hide_random_words(&hide_url_password(line));
            }

            let left_block = |at| indent(line).len() < at || line.trim().starts_with(['}', '-']);
            if named.is_some_and(left_block) {
                named = None;
            }
            let mut words = SENSITIVE_WORDS.to_vec();
            if named.is_some() {
                words.push("value");
            }
            let line = hide_url_password(line);
            if names_a_value(&line) && find_word(&line, SENSITIVE_WORDS).is_some() {
                named = Some(indent(&line).len());
            }
            let (shown, still_open) = hide_named_value(&line, &words);
            open.extend(still_open);
            hide_random_words(&shown)
        })
        .collect()
}

/// Such as `[database]` in an INI file and `[servers."a.b"]` in TOML. What follows belongs to it
/// until the next one.
fn is_section_header(line: &str) -> bool {
    let line = line.trim();
    let end = line.rfind(']').map_or(0, |at| at + 1);
    let is_comment = |text: &str| text.is_empty() || text.starts_with(['#', ';']);
    line.starts_with('[')
        && is_comment(line[end..].trim_start())
        && !line[..end]
            .trim_matches(['[', ']'])
            .contains([',', '=', '{', '[', ']'])
}

/// Where a text is inside brackets and quotes.
#[derive(Default)]
struct Nesting {
    brackets: usize,
    /// The quote that is still open.
    quote: Option<char>,
}

impl Nesting {
    fn is_open(&self) -> bool {
        self.brackets > 0 || self.quote.is_some()
    }

    /// Reads on from where the last text ended. Brackets inside quotes do not count.
    fn read(&mut self, text: &str) {
        let mut escaped = false;
        let mut last = ' ';
        for c in text.chars() {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if let Some(quote) = self.quote {
                if c == quote {
                    self.quote = None;
                }
            } else {
                match c {
                    '"' => self.quote = Some(c),
                    // An apostrophe is more often part of a word, as in "don't".
                    '\'' if !last.is_alphanumeric() => self.quote = Some(c),
                    '{' | '[' | '(' => self.brackets += 1,
                    '}' | ']' | ')' => self.brackets = self.brackets.saturating_sub(1),
                    _ => {}
                }
            }
            last = c;
        }
    }
}

/// The names of the XML tags that are still open.
#[derive(Default)]
struct Tags(Vec<String>);

impl Tags {
    /// Reads on from where the last text ended. A tag can go on after the text, so it counts as soon
    /// as it starts.
    fn read(&mut self, text: &str) {
        for (at, _) in text.match_indices(['<', '>']) {
            let rest = &text[at..];
            if let Some(closed) = rest.strip_prefix("</") {
                // What a tag without an end, such as HTML's `<input>`, left open closes with it.
                if let Some(at) = self.0.iter().rposition(|open| open == tag_name(closed)) {
                    self.0.truncate(at);
                }
            } else if rest.starts_with('>') {
                if text[..at].ends_with('/') {
                    self.0.pop();
                }
            } else if !tag_name(&rest[1..]).is_empty() {
                self.0.push(tag_name(&rest[1..]).to_owned());
            }
        }
    }

    /// Whether a line ends a tag that was open before the value started.
    fn are_all_closed_by(&self, line: &str) -> bool {
        line.strip_prefix("</")
            .is_some_and(|closed| !self.0.iter().any(|open| open == tag_name(closed)))
    }
}

fn tag_name(text: &str) -> &str {
    if !text.starts_with(|c: char| c.is_alphabetic() || c == '_') {
        return "";
    }
    let is_end = |c: char| c.is_whitespace() || matches!(c, '<' | '>' | '/');
    &text[..text.find(is_end).unwrap_or(text.len())]
}

/// A sensitive value that goes on after the line with its name.
#[derive(Default)]
struct OpenValue {
    /// How far the line with the name is indented. Everything deeper belongs to the value.
    indent: usize,
    /// Whether the name is itself in a list, so that the next item is not part of the value.
    in_list: bool,
    nesting: Nesting,
    /// It is `None` when the file is not XML.
    tags: Option<Tags>,
    /// Whether the next line is the value even when it is not indented further.
    next_line: bool,
    /// Whether the value has not started yet, so that a bracket on the next line starts it.
    not_started: bool,
    /// Whether a brace is all that can start the value, as after a word in a sentence.
    only_brace: bool,
}

impl OpenValue {
    fn is_open(&self) -> bool {
        self.nesting.is_open() || self.tags.as_ref().is_some_and(|tags| !tags.0.is_empty())
    }

    fn takes(&mut self, line: &str) -> bool {
        let text = line.trim();
        let depth = indent(line).len();
        let starts = std::mem::take(&mut self.not_started)
            && (text.starts_with(['{', '(']) || text.starts_with('[') && !text.ends_with(']'));
        if std::mem::take(&mut self.only_brace) && !text.starts_with('{') {
            return false;
        }
        if self
            .tags
            .as_ref()
            .is_some_and(|tags| tags.are_all_closed_by(text))
        {
            return false;
        }
        let is_item = text == "-" || text.starts_with("- ");
        let belongs = depth > self.indent || (is_item && depth == self.indent && !self.in_list);
        if !(self.next_line || starts || self.is_open() || belongs) {
            return false;
        }
        // A comment can stand between a name and its value.
        self.next_line &= text.starts_with("<!--");
        match &mut self.tags {
            Some(tags) => tags.read(text),
            None => self.nesting.read(text),
        }
        true
    }
}

/// Whether a file, or a folder it is in, is named after what it holds, such as `db-password.txt`.
fn is_secret_file(path: &str) -> bool {
    path.to_ascii_lowercase().split('/').any(|name| {
        let is_unit = [
            ".service", ".socket", ".timer", ".path", ".mount", ".target",
        ]
        .iter()
        .any(|end| name.ends_with(end));
        !is_unit
            && ([".key", ".pem"].iter().any(|end| name.ends_with(end))
                || name.split('.').any(|part| {
                    let part = part.strip_suffix('s').unwrap_or(part);
                    ["password", "passphrase", "secret", "token", "credential"]
                        .iter()
                        .any(|end| part.ends_with(end))
                }))
    })
}

fn indent(line: &str) -> &str {
    &line[..line.len() - line.trim_start().len()]
}

/// Where the first of the words is.
fn find_word(line: &str, words: &[&str]) -> Option<(usize, usize)> {
    // Lowercasing only ASCII keeps every byte position the same.
    let lower = line.to_ascii_lowercase();
    words
        .iter()
        .filter_map(|word| lower.find(word).map(|at| (at, at + word.len())))
        .min_by_key(|(start, end)| (*start, usize::MAX - *end))
}

/// Hides what follows the first sensitive word. Also returns the value when it goes on after this
/// line.
fn hide_named_value(line: &str, words: &[&str]) -> (String, Option<OpenValue>) {
    let Some((start, word_end)) = find_word(line, words) else {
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
    let text = line.trim_start();
    let mut open = OpenValue {
        indent: indent(line).len(),
        in_list: text.starts_with("- "),
        ..OpenValue::default()
    };
    if text.starts_with('<') {
        return hide_xml_value(line, start, name_end, open);
    }

    let separators = |c: char| c.is_whitespace() || matches!(c, ':' | '=' | '"' | '\'' | '\\');
    let value = after.trim_start_matches(separators);
    let value_start = line.len() - value.len();
    let value_text = value.trim_end_matches(|c: char| separators(c) || matches!(c, ',' | ';'));

    open.nesting.read(&line[..value_start]);
    open.nesting.brackets = 0;
    open.nesting.read(value);
    open.next_line = line.ends_with('\\') || (names_the_next_value(line, after));
    let is_comment = text.starts_with(['#', ';']) || text.starts_with("//");

    open.not_started = is_rest_of_name(after.trim_end_matches(separators));
    if value_text.is_empty() {
        open.only_brace = !(open.nesting.is_open() || open.next_line || after.contains([':', '=']));
        return (line.to_owned(), (!is_comment).then_some(open));
    }
    let is_yaml_block = value_text.starts_with(['|', '>']) && value_text.len() <= 3;
    if matches!(value_text, "{" | "[" | "(") || is_yaml_block {
        return (line.to_owned(), Some(open));
    }
    if !open.nesting.is_open() {
        if is_login_setting(&line[..start], &line[start..value_start], value_text)
            || is_path(value_text)
            || is_plain_value(value_text)
        {
            return (line.to_owned(), None);
        }
        // Another name can follow a path on the same line.
        if let Some(end) = value.find('"').filter(|end| is_path(&value[..*end])) {
            let rest = value_start + end + 1;
            let (shown, open) = hide_named_value(&line[rest..], words);
            return (format!("{}{shown}", &line[..rest]), open);
        }
    }
    let shown = format!("{}{HIDDEN}", &line[..value_start]);
    let goes_on = open.nesting.is_open() || open.next_line;
    let is_done = !goes_on && (is_comment || is_control_flow(text));
    (shown, (!is_done).then_some(open))
}

/// Hides the rest of an XML element, or the value after a `<key>` in a launchd plist.
fn hide_xml_value(
    line: &str,
    start: usize,
    name_end: usize,
    mut open: OpenValue,
) -> (String, Option<OpenValue>) {
    let after = &line[name_end..];
    let tag = line[..start].rfind('<').unwrap_or(0);
    let hide_from = |at: usize, open: OpenValue| {
        let shown = format!("{}{HIDDEN}", &line[..at]);
        (shown, Some(open))
    };

    let names_a_value = [("</key>", true), ("</string>", false)]
        .into_iter()
        .find_map(|(end, any_name)| {
            let (name, value) = after.split_once(end)?;
            let is_name = |c: char| c.is_ascii_digit() || c == '_' || c == '-';
            (any_name && !name.contains('<') || name.chars().all(is_name)).then_some(value)
        });
    if let Some(value) = names_a_value {
        open.tags.insert(Tags::default()).read(value);
        if value.trim().is_empty() {
            open.next_line = true;
            return (line.to_owned(), Some(open));
        }
        return hide_from(line.len() - value.len(), open);
    }
    if line[tag..].starts_with("</") {
        return (line.to_owned(), None);
    }
    open.tags.insert(Tags::default()).read(&line[tag..]);
    let in_tag = !line[tag..start].contains('>');
    match after.strip_prefix('>') {
        Some(value) if in_tag && value.trim().is_empty() => (line.to_owned(), Some(open)),
        Some(value) if in_tag => hide_from(line.len() - value.len(), open),
        _ if in_tag && after.trim() == "/>" => (line.to_owned(), None),
        _ => hide_from(name_end, open),
    }
}

/// Lines such as `if [ -n "$token" ]; then`, where what follows is code and not a value.
fn is_control_flow(text: &str) -> bool {
    let first = text.split_whitespace().next().unwrap_or_default();
    ["if", "elif", "while", "until", "for", "def"].contains(&first)
        && ["then", "do", ":"].iter().any(|end| text.ends_with(end))
}

/// Such as `.db` in `secrets.db`.
fn is_rest_of_name(text: &str) -> bool {
    text.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// Whether a line of JSON or YAML that ends in a sensitive name says what the next line holds, such
/// as `"--password",` or `"name": "DB_PASSWORD",`. `after` is what follows the name.
fn names_the_next_value(line: &str, after: &str) -> bool {
    let ends_in_name = is_rest_of_name(after.trim_end_matches(['"', '\'', ',', ' ']));
    let text = line.trim_start_matches(|c: char| c.is_whitespace() || matches!(c, '"' | '\''));
    let text = text.strip_prefix("- ").unwrap_or(text);
    ends_in_name && (text.starts_with('-') || names_a_value(line) && !line.contains('='))
}

/// Whether a line says what a value is called, such as `"name": "DB_PASSWORD",`.
fn names_a_value(line: &str) -> bool {
    let line = line.to_ascii_lowercase();
    let is_start = |c: char| c.is_whitespace() || matches!(c, '{' | '"' | '\'');
    let text = line.trim_start_matches(is_start);
    let text = text.strip_prefix("- ").unwrap_or(text);
    ["name", "key", "id"].iter().any(|field| {
        text.strip_prefix(field).is_some_and(|rest| {
            rest.trim_start_matches(['"', '\'', ' '])
                .starts_with([':', '='])
        })
    })
}

/// Whether this is a line of a PAM file or `nsswitch.conf`, such as `password required pam_unix.so`.
/// `name` goes up to the value.
fn is_login_setting(before: &str, name: &str, value: &str) -> bool {
    let name = name.trim_end().to_ascii_lowercase();
    let first = value.split_whitespace().next().unwrap_or_default();
    // Such as `[success=1` in a PAM file.
    let is_pam_actions = name == "password" && first.starts_with('[') && first.contains('=');
    matches!(before.trim(), "" | "-")
        && matches!(name.as_str(), "password" | "passwd:")
        && (LOGIN_SETTINGS.contains(&first) || is_pam_actions)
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
            "\"credentials\":\n{\n\"a\": \"hunter2\"\n},",
            "secrets = {\na = \"}\"\nb = hunter2\n}",
            "secrets: # for the database\n  db: hunter2",
            "secrets: &shared\n  db: hunter2",
            "secrets: !vault |\n  hunter2",
            "token2:\n  db: hunter2",
            "secrets.db:\n  user: hunter2",
            "tokens: [a=hunter2, b]",
            "{\"passwordFile\":\"/run/x\",\"token\":\"hunter2\"}",
            "{\n  \"name\": \"DB_PASSWORD\",\n  \"type\": \"env\",\n  \"value\": \"hunter2\"\n}",
            // Sections of TOML and INI files.
            "[secrets.db]\nuser = \"hunter2\"\nkeys = [\n  [\"hunter2\"]\n]\n[server]",
            "[credentials] # note\nuser = hunter2\n\n# don't\nname = hunter2\n[server]",
            // XML.
            "<password>\nhunter2\n</password>",
            "<credentials>\n<user>hunter2</user>\n</credentials>",
            "<secret name=\"a\"\n  value=\"hunter2\"\n/>",
            "\t<key>Token</key>\n\t<data>\n\thunter2\n\t</data>",
            "<key>Password 2</key>\n<string>hunter2</string>",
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
    fn hiding_stops_where_the_value_ends() {
        for text in [
            "[credentials]\nuser = a\n[server]\nport = 80",
            "if [ -n \"$token\" ]; then\n  port = 80",
            "- name: DB_PASSWORD\n  value: a\n- port = 80",
            "<form>\n  <input name=\"password\">\n</form>\n<p>port = 80</p>",
            "{\n  \"name\": \"DB_PASSWORD\",\n  \"value\": \"a\"\n},\n{\n  \"port = 80\": 1\n}",
            "password = a\n[server]\nport = 80",
            "tokens = [\n  \"a ]\"\n]\nport = 80",
        ] {
            let lines: Vec<String> = text.lines().map(str::to_owned).collect();
            let shown = redact("app.conf", &lines).join("\n");
            assert!(shown.contains("port = 80"), "{shown}");
        }
    }

    #[test]
    fn files_named_after_secrets_are_hidden_whole() {
        let is_hidden = |path| redact(path, &["hunter2".to_owned()]) == [HIDDEN];
        for path in [
            "secrets.yaml/",
            "etc/secrets/db",
            "etc/.aws/credentials",
            "db.token/",
            "etc/ssl/a.pem",
        ] {
            assert!(is_hidden(path), "{path}");
        }
        for path in ["etc/app.conf", "unit-install-secrets.service/a.service"] {
            assert!(!is_hidden(path), "{path}");
        }
    }

    #[test]
    fn lines_after_an_empty_or_ordinary_value_stay_readable() {
        for text in [
            "password=\nport=80",
            "read_password() {\n  echo hello\n}",
            "PasswordAuthentication no\n  Port 22",
            "# don't log the password\necho hello",
            "read -r password\n[ -n \"$x\" ] && exit",
            "<form>\n  <password/>\n</form>\n<p>hello</p>",
            "[server]\nport = 80\n[[routes]]\npath = \"/\"",
        ] {
            let lines: Vec<String> = text.lines().map(str::to_owned).collect();
            assert_eq!(redact("app.conf", &lines).join("\n"), text);
        }
    }
}
