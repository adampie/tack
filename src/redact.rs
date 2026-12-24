//! Hides values that look like secrets, because people paste plans into public places. This is a
//! guess from names and shapes, so it can miss a secret that looks like ordinary text.

use std::collections::BTreeMap;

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
    "authkey",
    "auth_key",
    "auth-key",
    "preshared",
    "pre_shared",
    "pre-shared",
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
    let mut redactor = Redactor::default();
    lines.iter().map(|line| redactor.redact(line)).collect()
}

/// What the lines so far say about the next one.
#[derive(Default)]
struct Redactor {
    /// Whether the text starts like JSON, where `["token"]` is a list and not a section. It is `None`
    /// before the first line.
    is_json: Option<bool>,
    in_key_block: bool,
    /// Where the text is inside a section with a sensitive name.
    section: Option<Nesting>,
    /// The sensitive values that are not finished.
    open: Vec<OpenValue>,
    /// How far the line is indented that gave a sensitive name to the `value` near it.
    named: Option<usize>,
    /// Whether the last line was a `<key>` in a plist that says a name comes next.
    name_is_next: bool,
    /// Comments are read as a text of their own, because they often hold settings that were turned
    /// off. These are the ones since the last line that is not a comment, by what they start with.
    comments: BTreeMap<&'static str, Redactor>,
    is_comment: bool,
}

impl Redactor {
    fn redact(&mut self, line: &str) -> String {
        if line.contains("-----BEGIN") && line.contains("PRIVATE KEY") {
            self.in_key_block = true;
        }
        if self.in_key_block {
            self.in_key_block = !line.contains("-----END");
            return HIDDEN.to_owned();
        }
        let text = line.trim();
        if text.is_empty() {
            return line.to_owned();
        }
        let is_json = *self
            .is_json
            .get_or_insert(text.starts_with('{') || text == "[");
        if let Some(nesting) = &mut self.section {
            if nesting.is_open() || !is_section_header(line) {
                if nesting.quote.is_some() || comment_marker(text).is_none() {
                    nesting.read(line);
                }
                return hide_line(line);
            }
            self.section = None;
        }
        let is_sensitive_section = !(is_json && line.contains(['"', '\'']))
            && is_section_header(line)
            && find_word(line, SENSITIVE_WORDS).is_some();
        if is_sensitive_section {
            self.section = Some(Nesting::default());
        }

        if let Some(marker) = comment_marker(text).filter(|_| !self.is_comment) {
            // Every value has to see the line, so this cannot stop at the first that holds it.
            let holding = self.open.iter_mut().map(|value| value.holds_comment(line));
            if holding.fold(false, |any, holds| any | holds) {
                return hide_line(line);
            }
            let (before, comment) = line.split_at(indent(line).len() + marker.len());
            return format!("{before}{}", self.redact_comment(marker, comment));
        }
        self.comments.clear();
        self.open.retain_mut(|value| value.takes(line));
        let is_hidden = !self.open.is_empty();

        let words = self.words_for(line);
        if is_hidden {
            // A stray quote or bracket can make one value seem to go on too long and swallow the
            // name of the next, so that one is followed as well.
            if let (_, Some(value)) = hide_named_value(line, &words) {
                self.open
                    .retain(|outer| outer.is_open() || outer.indent < value.indent);
                if self.open.len() == MAX_OPEN {
                    self.open.remove(0);
                }
                self.open.push(value);
            }
            return hide_line(line);
        }
        if is_sensitive_section {
            return hide_shapes(line);
        }
        let line = hide_url_password(line);
        let (shown, still_open) = hide_named_value(&line, &words);
        self.open.extend(still_open);
        hide_random_words(&shown)
    }

    fn redact_comment(&mut self, marker: &'static str, comment: &str) -> String {
        let new = || Redactor {
            is_comment: true,
            ..Redactor::default()
        };
        self.comments
            .entry(marker)
            .or_insert_with(new)
            .redact(comment)
    }

    /// The words that a secret can follow on this line. Next to a sensitive name, `value` is one.
    fn words_for(&mut self, line: &str) -> Vec<&'static str> {
        let text = line.trim();
        let left_block = |at| {
            key_indent(line) < at
                || (text.starts_with('-') && indent(line).len() < at)
                || text.starts_with(['}', '{'])
                || text.starts_with("</dict")
                || is_section_header(line)
        };
        if self.named.is_some_and(left_block) {
            self.named = None;
        }
        let gives_name = std::mem::take(&mut self.name_is_next) || names_a_value(line);
        self.name_is_next = ["<key>name</key>", "<key>key</key>", "<key>id</key>"]
            .iter()
            .any(|key| text.eq_ignore_ascii_case(key));
        if gives_name && find_word(line, SENSITIVE_WORDS).is_some() {
            self.named = Some(key_indent(line));
        }
        let mut words = SENSITIVE_WORDS.to_vec();
        if self.named.is_some() {
            words.push("value");
        }
        words
    }
}

fn hide_line(line: &str) -> String {
    format!("{}{HIDDEN}", indent(line))
}

/// What a comment starts with, if this is one.
fn comment_marker(text: &str) -> Option<&'static str> {
    // A definition in C can go on after its line.
    if text.starts_with("#define") {
        return None;
    }
    ["#", "//", ";", "-- "]
        .into_iter()
        .find(|marker| text.starts_with(marker))
}

/// What ends the text that a shell script starts with, for example, `<<'EOF'`.
fn heredoc_end(line: &str) -> Option<String> {
    let (_, rest) = line.split_once("<<")?;
    let rest = rest.trim_start_matches(['-', '~']);
    let word = rest.trim_start_matches(['"', '\'', '\\']);
    let end = word
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(word.len());
    // Anything else is more often a shift, as in `1 <<bits`.
    let is_quoted = word.len() < rest.len();
    let is_marker = is_quoted || word.starts_with(|c: char| c.is_ascii_uppercase());
    (is_marker && end > 0).then(|| word[..end].to_owned())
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

/// The quotes that can hold more than one line, the longest first.
const QUOTES: [&str; 4] = [r#"""""#, "'''", "\"", "'"];

/// Where a text is inside brackets and quotes.
#[derive(Default)]
struct Nesting {
    brackets: usize,
    /// The quote that is still open.
    quote: Option<&'static str>,
}

impl Nesting {
    fn is_open(&self) -> bool {
        self.brackets > 0 || self.quote.is_some()
    }

    /// Reads on from where the last text ended. Brackets inside quotes do not count.
    fn read(&mut self, text: &str) {
        let mut rest = text;
        let mut last = ' ';
        while let Some(c) = rest.chars().next() {
            let mut length = c.len_utf8();
            // Single quotes have no escapes in shell scripts and TOML.
            let has_escapes = self.quote.is_none_or(|quote| quote.starts_with('"'));
            if c == '\\' && has_escapes {
                length += rest[1..].chars().next().map_or(0, char::len_utf8);
            } else if let Some(quote) = self.quote {
                if rest.starts_with(quote) {
                    self.quote = None;
                    length = quote.len();
                }
            } else {
                // An apostrophe is more often part of a word, as in "don't".
                let quote = QUOTES
                    .into_iter()
                    .find(|quote| rest.starts_with(quote))
                    .filter(|_| c == '"' || !last.is_alphanumeric());
                if let Some(quote) = quote {
                    self.quote = Some(quote);
                    length = quote.len();
                }
                match c {
                    '{' | '[' | '(' => self.brackets += 1,
                    '}' | ']' | ')' => self.brackets = self.brackets.saturating_sub(1),
                    _ => {}
                }
            }
            last = c;
            rest = &rest[length..];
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
    /// How far the name is indented. Everything deeper belongs to the value.
    indent: usize,
    /// The line that ends the value, after `<<EOF` in a shell script.
    end: Option<String>,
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
        self.end.is_some()
            || self.nesting.is_open()
            || self.tags.as_ref().is_some_and(|tags| !tags.0.is_empty())
    }

    /// Whether a comment is inside the value. It never ends the value, and its brackets mean nothing.
    fn holds_comment(&mut self, line: &str) -> bool {
        if self.end.is_some() || self.nesting.quote.is_some() {
            // This only looks like a comment.
            return self.takes(line);
        }
        self.is_open()
            || self.next_line
            || (self.not_started && !self.only_brace)
            || indent(line).len() > self.indent
    }

    fn takes(&mut self, line: &str) -> bool {
        let text = line.trim();
        let depth = indent(line).len();
        if let Some(end) = &self.end {
            if text == end {
                self.end = None;
            }
            return true;
        }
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
        let belongs = depth > self.indent || (is_item && depth == self.indent);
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
                    let singular = part.strip_suffix('s').unwrap_or(part);
                    [
                        "password",
                        "passphrase",
                        "secret",
                        "token",
                        "credential",
                        "pgpass",
                        "htpasswd",
                    ]
                    .iter()
                    .any(|end| part.ends_with(end) || singular.ends_with(end))
                }))
    })
}

fn indent(line: &str) -> &str {
    &line[..line.len() - line.trim_start().len()]
}

/// How far the key on a line is indented. In YAML it can follow the dash of a list.
fn key_indent(line: &str) -> usize {
    let mut key = line.trim_start();
    while let Some(rest) = key.strip_prefix("- ") {
        key = rest.trim_start();
    }
    line.len() - key.len()
}

/// Where the first of the words is, or a name such as `DB_PASS`.
fn find_word(line: &str, words: &[&str]) -> Option<(usize, usize)> {
    // Lowercasing only ASCII keeps every byte position the same.
    let lower = line.to_ascii_lowercase();
    words
        .iter()
        .filter_map(|word| lower.find(word).map(|at| (at, at + word.len())))
        .chain(find_pass(line, &lower))
        .min_by_key(|(start, end)| (*start, usize::MAX - *end))
}

/// Finds `pass` in a name. It is too short to be a sensitive word anywhere, because of names such as
/// `bypass` and nginx's `proxy_pass`.
fn find_pass(line: &str, lower: &str) -> Option<(usize, usize)> {
    lower.match_indices("pass").find_map(|(at, word)| {
        let end = at + word.len();
        let (before, name, after) = (&line[..at], &line[at..end], &line[end..]);
        // Such as `pass`, `DB_PASS` and `dbPass`.
        let starts_word = !before.ends_with(char::is_alphanumeric)
            || (name == "Pass" && before.ends_with(char::is_lowercase));
        let ends_word = !after.starts_with(|c: char| c.is_ascii_alphabetic());
        let is_assigned = after.starts_with("</key>")
            || after
                .trim_start_matches(['"', '\'', ' '])
                .starts_with([':', '=']);
        let is_variable = name == "PASS" && before.ends_with('_');
        (starts_word && ends_word && (is_assigned || is_variable)).then_some((at, end))
    })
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
        indent: key_indent(line),
        end: heredoc_end(line),
        ..OpenValue::default()
    };
    if text.starts_with('<') {
        return hide_xml_value(line, start, name_end, open);
    }

    let separators = |c: char| c.is_whitespace() || matches!(c, ':' | '=' | '"' | '\'' | '\\');
    let value = after.trim_start_matches(separators);
    let value_start = line.len() - value.len();
    let value_text = value.trim_end_matches(|c: char| separators(c) || matches!(c, ',' | ';'));

    open.nesting.read(skip_end_of_string(&line[..value_start]));
    open.nesting.brackets = 0;
    open.nesting.read(value);
    open.next_line = line.ends_with('\\') || (names_the_next_value(line, after));

    open.not_started = is_rest_of_name(after.trim_end_matches(separators));
    if value_text.is_empty() {
        open.only_brace = !(open.is_open() || open.next_line || after.contains([':', '=']));
        return (line.to_owned(), Some(open));
    }
    let is_yaml_block = value_text.starts_with(['|', '>']) && value_text.len() <= 3;
    if matches!(value_text, "{" | "[" | "(") || is_yaml_block {
        return (line.to_owned(), Some(open));
    }
    if !open.is_open() {
        if is_login_setting(&line[..start], &line[start..value_start], value_text)
            || is_path(value_text)
            || is_plain_value(value_text)
        {
            return (line.to_owned(), None);
        }
        // Another name can follow a path on the same line.
        if let Some(end) = value.find('"').filter(|end| is_path(&value[..*end])) {
            let rest = value_start + end + 1;
            let (shown, mut still_open) = hide_named_value(&line[rest..], words);
            if let Some(value) = &mut still_open {
                value.indent = open.indent;
            }
            return (format!("{}{shown}", &line[..rest]), still_open);
        }
    }
    let shown = format!("{}{HIDDEN}", &line[..value_start]);
    let is_done = !open.is_open() && !open.next_line && is_control_flow(text);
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

/// Leaves out the end of a string that started on an earlier line, as in `last words", key = "`.
/// Its quote would make the others on the line pair up wrongly.
fn skip_end_of_string(text: &str) -> &str {
    let is_text = |at: usize| {
        let slashes = at - text[..at].trim_end_matches('\\').len();
        slashes % 2 == 1
            || (text[..at].ends_with(char::is_alphanumeric)
                && text[at + 1..].starts_with(char::is_alphanumeric))
    };
    let mut quotes = text.match_indices(['"', '\'']);
    let Some((at, _)) = quotes.find(|(at, _)| !is_text(*at)) else {
        return text;
    };
    let (before, rest) = text.split_at(at);
    let after = rest.trim_start_matches(['"', '\'']);
    let follows_text = before.ends_with(|c: char| !c.is_whitespace() && c != '=' && c != ':');
    let is_end = after.trim_start().starts_with([',', ';', ')', ']', '}'])
        || (follows_text && after.starts_with(char::is_whitespace));
    if is_end { after } else { text }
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

/// Hides what looks like a secret by itself, whatever its name is.
pub fn hide_shapes(text: &str) -> String {
    hide_random_words(&hide_url_password(text))
}

/// Hides the password in `scheme://user:password@host`, and the token in `https://token@host`.
fn hide_url_password(line: &str) -> String {
    let mut shown = String::new();
    let mut rest = line;
    while let Some(at) = rest.find("://") {
        let (before, after) = rest.split_at(at + 3);
        shown.push_str(before);
        let is_http = ["http://", "https://"]
            .iter()
            .any(|end| before.ends_with(end));
        let end = after
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '"' | '\''))
            .unwrap_or(after.len());
        let (host, tail) = after.split_at(end);
        match host.rsplit_once('@') {
            Some((login, host)) if login.contains(':') => {
                let user = login.split(':').next().unwrap_or_default();
                shown.push_str(&format!("{user}:{HIDDEN}@{host}"));
            }
            Some((login, host)) if is_http && login != "git" => {
                shown.push_str(&format!("{HIDDEN}@{host}"));
            }
            _ => shown.push_str(host),
        }
        rest = tail;
    }
    shown + rest
}

/// The letters that often follow each letter, from `a` to `z`, in words and names from nixpkgs.
const COMMON_NEXT: [&str; 26] = [
    "bcdfgiklmnprstuvy",
    "aeilorsu",
    "acehikloprstu",
    "abdefilorsu",
    "abcdefgilmnoprstvwxy",
    "aefilorstu",
    "aehilnorsu",
    "aeiortu",
    "abcdefgklmnoprstvxz",
    "ao",
    "aeios",
    "adeilopstuy",
    "abeilmopstu",
    "acdefgiknostuv",
    "abcdfgiklmnoprstuvwx",
    "abcdehiloprstuy",
    "tu",
    "acdegiklmnoprstuvy",
    "acdehiklmopstuy",
    "acdehilmoprstuy",
    "abcdegilmnprst",
    "aei",
    "aeio",
    "efipt",
    "anpst",
    "e",
];

/// The starts of tokens that say what they are, however short the rest is.
const TOKEN_PREFIXES: &[&str] = &[
    "ghp_",
    "gho_",
    "ghs_",
    "ghu_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "gldt-",
    "glrt-",
    "glcbt-",
    "glptt-",
    "glft-",
    "glimt-",
    "glagent-",
    "gloas-",
    "glsoat-",
    "glffct-",
    "GR1348941",
    "sk-",
    "sk_live_",
    "sk_test_",
    "sk_prod_",
    "rk_live_",
    "rk_test_",
    "rk_prod_",
    "xox",
    "xapp-",
    "AKIA",
    "ASIA",
    "ABIA",
    "ACCA",
    "AIza",
    "hf_",
    "api_org_",
    "npm_",
    "pypi-",
    "dop_v1_",
    "doo_v1_",
    "dor_v1_",
    "tskey-",
    "ntn_",
    "shpat_",
    "shpca_",
    "shppa_",
    "shpss_",
    "SG.",
    "hvs.",
    "hvb.",
    "dapi",
    "lin_api_",
    "pscale_",
    "pul-",
    "rubygems_",
    "glc_",
    "glsa_",
    "sntrys_",
    "sntryu_",
    "tfp_",
    "sm_aat_",
    "sm_pat_",
    "sm_sat_",
    "ops_ey",
    "A3-",
    "AGE-SECRET-KEY-",
    "PMAK-",
    "NRAK-",
    "key-",
    "EZAK",
    "EZTK",
    "HRKU-",
    "pplx-",
    "ico-",
    "pnu_",
    "sgp_",
    "dp.pt.",
    "access-sandbox-",
    "access-development-",
    "access-production-",
    "live_",
    "FLWSECK",
    "duffel_",
    "fio-u-",
    "dnkey-",
];

/// Hides words that look generated, such as API tokens and password hashes.
fn hide_random_words(line: &str) -> String {
    let is_word = |c: char| {
        c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '_' | '-' | '$' | '.' | '%' | '~')
    };
    let mut shown = String::new();
    let mut rest = line;
    while let Some(start) = rest.find(is_word) {
        let (before, word) = rest.split_at(start);
        let end = word.find(|c: char| !is_word(c)).unwrap_or(word.len());
        shown.push_str(before);
        let word_start = line.len() - word.len();
        let (word, after) = word.split_at(end);
        shown.push_str(&hide_random(&line[..word_start], word));
        rest = after;
    }
    shown + rest
}

/// Hides a word if it is random. In a path, only the parts that are.
fn hide_random(before: &str, word: &str) -> String {
    if !looks_random(word) || is_public(before, word) {
        return word.to_owned();
    }
    let parts: Vec<&str> = word.split('/').collect();
    let (random, plain): (Vec<&str>, Vec<&str>) = parts.iter().partition(|part| looks_random(part));
    let (odd, all) = oddness_of_all(&plain.join("/"));
    // Base64 can hold slashes too, but what is between them does not read like words.
    let is_path = parts.len() > 1 && !random.is_empty() && all >= 4 && odd * 4 <= all;
    if !is_path {
        return HIDDEN.to_owned();
    }
    let shown: Vec<&str> = parts
        .iter()
        .map(|part| if looks_random(part) { HIDDEN } else { part })
        .collect();
    shown.join("/")
}

/// Such as `3f1b6c1e-52a7-4b8e-9c0d-1d2e3f4a5b6c`.
fn is_uuid(word: &str) -> bool {
    word.len() == 36
        && word.bytes().enumerate().all(|(at, byte)| {
            if matches!(at, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

/// Whether a random word is one that everyone may see, going by what is around it.
fn is_public(before: &str, word: &str) -> bool {
    let lower = before.to_ascii_lowercase();
    let is_name_of = |names: &[&str]| {
        let name = lower.trim_end_matches([' ', '\t', '=', ':', '"', '\'', '>', '[']);
        names.iter().any(|end| name.ends_with(end))
    };
    let is_checksum = [
        ("sha1-", 27),
        ("sha256-", 43),
        ("sha384-", 64),
        ("sha512-", 86),
    ]
    .iter()
    .any(|(start, length)| {
        word.strip_prefix(start)
            .is_some_and(|rest| rest.len() == *length)
    });
    let is_only_hex = |length| {
        let mut random = word
            .split(['/', '.'])
            .filter(|part| looks_random(part))
            .peekable();
        random.peek().is_some() && random.all(|part| part.len() == length && is_hex(part))
    };
    let is_commit = is_only_hex(40)
        && (is_name_of(&["rev", "revision", "commit"])
            || ["/archive/", "/commit/", "/tree/", "/blob/"]
                .iter()
                .any(|at| word.contains(at)));
    let is_store = word
        .strip_prefix("/nix/store/")
        .is_some_and(|rest| rest.as_bytes().get(32) == Some(&b'-') && !looks_random(&rest[33..]));
    // A UUID under `uuid` can be the password of a proxy, so only the spellings for disks count.
    let is_disk = (is_uuid(word) && before.ends_with("UUID="))
        || word
            .strip_prefix("/dev/disk/by-")
            .and_then(|rest| rest.split_once("uuid/"))
            .is_some_and(|(_, id)| is_uuid(id));
    let is_ssh_key = word.starts_with("AAAA")
        && [
            "ssh-ed25519 ",
            "ssh-rsa ",
            "nistp256 ",
            "nistp384 ",
            "nistp521 ",
            "@openssh.com ",
        ]
        .iter()
        .any(|kind| before.ends_with(kind));
    is_checksum
        || is_commit
        || is_store
        || is_disk
        || is_ssh_key
        || (word.len() == 64 && is_hex(word) && lower.ends_with("sha256:"))
        || (word.len() == 43 && before.ends_with("SHA256:"))
        || (word.len() == 62 && word.starts_with("age1"))
        || (is_name_of(&["publickey", "public_key", "public-key"])
            && (word.len() == 43 || word.starts_with("AAAA"))
            && !has_token_prefix(word))
        || (word.len() == 43 && lower.contains("public-keys") && before.ends_with(':'))
}

fn is_hex(word: &str) -> bool {
    word.len() >= 32 && word.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// A long run with enough digits, even one whose letters are in order, such as `abc123`.
fn is_long_with_digits(run: &str) -> bool {
    let digits = run.bytes().filter(u8::is_ascii_digit).count();
    run.len() >= 24 && digits < run.len() && digits * 8 >= run.len()
}

/// How unlike a word a run of letters and digits is: how many neighbours do not usually follow each
/// other, out of how many. In a word it is few, and in generated text about seven of ten.
fn oddness(run: &str) -> (usize, usize) {
    let odd = run.as_bytes().windows(2).filter(|pair| {
        let (a, b) = (pair[0], pair[1]);
        if a.is_ascii_alphabetic() && b.is_ascii_alphabetic() {
            let next = COMMON_NEXT[usize::from(a.to_ascii_lowercase() - b'a')];
            // A letter repeated is more often filler, such as `XXXXXX`.
            a != b && !next.as_bytes().contains(&b.to_ascii_lowercase())
        } else {
            a.is_ascii_alphabetic() != b.is_ascii_alphabetic()
        }
    });
    (odd.count(), run.len().saturating_sub(1))
}

/// The same for every run in a text together.
fn oddness_of_all(text: &str) -> (usize, usize) {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .map(oddness)
        .fold((0, 0), |sum, next| (sum.0 + next.0, sum.1 + next.1))
}

/// Whether a token that says what it is starts anywhere in a word.
fn has_token_prefix(word: &str) -> bool {
    let bytes = word.as_bytes();
    let starts_part = |at: &usize| *at == 0 || !bytes[at - 1].is_ascii_alphanumeric();
    (0..word.len()).filter(starts_part).any(|at| {
        let part = &word[at..];
        let mut starts = TOKEN_PREFIXES.iter();
        starts.any(|prefix| part.strip_prefix(prefix).is_some_and(is_rest_of_token))
    })
}

fn is_rest_of_token(rest: &str) -> bool {
    let rest = rest.split('/').next().unwrap_or_default();
    let (odd, pairs) = oddness_of_all(rest);
    let digits = rest.bytes().filter(u8::is_ascii_digit).count();
    rest.len() >= 8 && ((odd * 4 >= pairs && odd > 1) || digits >= 10)
}

/// Whether a word holds a UUID, or groups of the same length, as recovery codes have.
fn is_in_groups(word: &str) -> bool {
    // Four groups of four and what is between them.
    if word.len() < 19 {
        return false;
    }
    let mut same = 0;
    let mut start = 0;
    let mut lengths = [0; 5];
    let mut at = 0;
    for group in word.split(|c: char| !c.is_ascii_alphanumeric()) {
        let end = at + group.len();
        if same > 0 && group.len() == lengths[4] {
            same += 1;
        } else {
            same = 1;
            start = at;
        }
        lengths.rotate_left(1);
        lengths[4] = group.len();
        let is_uuid_shape = lengths == [8, 4, 4, 4, 12] && is_uuid(&word[end - 36..end]);
        let text = &word[start..end];
        if is_uuid_shape || (group.len() >= 4 && same >= 4 && are_codes(text, same)) {
            return true;
        }
        at = end + 1;
    }
    false
}

/// Whether groups of the same length are codes and not words.
fn are_codes(groups: &str, count: usize) -> bool {
    let (odd, pairs) = oddness_of_all(groups);
    let is_number = groups
        .split(|c: char| !c.is_ascii_alphanumeric())
        .all(|group| group.len() >= 5 && group.bytes().all(|byte| byte.is_ascii_digit()));
    (odd >= 4 && odd * 10 >= pairs * 3) || (count >= 6 && is_number)
}

fn looks_random(word: &str) -> bool {
    if !word.is_ascii() {
        // The checks below cut the word by bytes.
        return word.split(|c: char| !c.is_ascii()).any(looks_random);
    }
    let is_password_hash = word.len() > 20
        && word.starts_with('$')
        && word[1..].find('$').is_some_and(|at| (1..=8).contains(&at));
    if is_password_hash {
        return true;
    }
    if has_token_prefix(word) || is_in_groups(word) {
        return true;
    }
    let (mut all_odd, mut all, mut length) = (0, 0, 0);
    for run in word.split(|c: char| !c.is_ascii_alphanumeric()) {
        let (odd, pairs) = oddness(run);
        let digits = run.bytes().filter(u8::is_ascii_digit).count();
        let is_hex_id = run.len() >= 16
            && digits > 0
            && digits < run.len()
            && run.bytes().all(|b| b.is_ascii_hexdigit());
        let least = if run.len() < 16 { 45 } else { 40 };
        // Shorter hex is a shortened commit, as in the version of a NixOS system.
        let is_short_hex = run.len() < 16 && run.bytes().all(|b| b.is_ascii_hexdigit());
        if is_hex(run)
            || is_long_with_digits(run)
            || is_hex_id
            || (run.len() >= 12 && !is_short_hex && odd * 100 >= pairs * least)
        {
            return true;
        }
        all_odd += odd;
        all += pairs;
        length += run.len();
    }
    // Generated text with `-`, `_`, `+` or `/` in it can have no long run.
    length >= 16 && all_odd >= 8 && all_odd * 2 >= all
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
            (
                "url = https://hunter2@example.org/x",
                "url = https://(sensitive value)@example.org/x",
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
            "url = git+ssh://me@example.org/x https://git@example.org",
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
            "{\n[credentials]\nuser = hunter2\n[server]",
            "[credentials] # note\nuser = hunter2\n\n# don't\nname = hunter2\n[server]",
            // XML.
            "<password>\nhunter2\n</password>",
            "<credentials>\n<user>hunter2</user>\n</credentials>",
            "<secret name=\"a\"\n  value=\"hunter2\"\n/>",
            "\t<key>Token</key>\n\t<data>\n\thunter2\n\t</data>",
            "<key>Password 2</key>\n<string>hunter2</string>",
            "- name: DB_PASSWORD\n  type: env\n  value: hunter2",
            "<key>name</key>\n<string>DB_PASSWORD</string>\n<key>value</key>\n<string>hunter2</string>",
            "DB_PASS=hunter2\npass: hunter2\nsmtpPass = hunter2",
            // Settings that are turned off.
            "# secrets:\n#   db: hunter2",
            "#[credentials]\n#user=hunter2",
            "  // \"token\": {\n  //   \"a\": \"hunter2\"\n  // }",
            "secrets = {\n# }\na = hunter2\n}",
            "secrets:\n  a:\n# don't }\n    b: hunter2",
            "a = \"x\ny\", password = \"hunter1\nhunter2\"",
            // Shell.
            "cat >/run/secrets/db <<EOF\nuser=hunter2\nEOF",
            "password=\"\"\"\na \" hunter2\nhunter2\"\"\"",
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
            "- password: a\n  port = 80",
            "# secrets:\n#   a: b\nport = 80",
            "# the 'password (or {token\nport = 80",
            "cat >secret <<'EOF'\na\nEOF\nport = 80",
            "proxy_pass http://a;\nbypass = port = 80",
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

    /// Text that is as random as a token, but the same on every run.
    fn generated(letters: &str, length: usize, seed: u64) -> String {
        let letters = letters.as_bytes();
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            letters[usize::try_from(state >> 33).unwrap() % letters.len()] as char
        };
        (0..length).map(|_| next()).collect()
    }

    const LOWER: &str = "abcdefghijklmnopqrstuvwxyz0123456789";
    const HEX: &str = "0123456789abcdef";
    const BASE64: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    #[test]
    fn generated_values_are_hidden_under_any_name() {
        let shapes = [
            (LOWER, 16, 90),
            (&LOWER[..26], 32, 90),
            (&BASE64[..62], 16, 90),
            (&BASE64[..62], 32, 99),
            (&BASE64[..52], 32, 95),
            (BASE64, 43, 99),
            (HEX, 16, 95),
            (HEX, 40, 100),
        ];
        for (letters, length, least) in shapes {
            let hidden = (1..=500)
                .filter(|seed| {
                    let secret = generated(letters, length, *seed);
                    !redact_line(&format!("value = {secret}")).contains(&secret)
                })
                .count();
            assert!(
                hidden >= least * 5,
                "{hidden} of 500 hidden: {length} of {letters}"
            );
        }
    }

    #[test]
    fn tokens_are_hidden_by_how_they_start() {
        for (start, rest) in [("hf_", 34), ("sk_live_", 12), ("glrt-", 20), ("xoxb-", 24)] {
            let secret = format!("{start}{}", generated(LOWER, rest, 7));
            assert_eq!(
                redact_line(&format!("id: {secret}")),
                format!("id: {HIDDEN}")
            );
        }
    }

    #[test]
    fn letters_outside_ascii_do_not_stop_the_search() {
        let secret = generated(LOWER, 32, 7);
        let hidden = redact_line(&format!("password = /é/3f1b6c1e-52a7…4b8e/é{secret}é"));
        assert!(!hidden.contains(&secret), "{hidden}");
        assert_eq!(
            redact_line("password_file = /srv/é…é/éa-bbbb-cccc-dddd-é/x"),
            "password_file = /srv/é…é/éa-bbbb-cccc-dddd-é/x"
        );
    }

    #[test]
    fn tokens_are_hidden_inside_longer_words() {
        let uuid = "3f1b6c1e-52a7-4b8e-9c0d-1d2e3f4a5b6c";
        let codes = "qzxj-vbkw-xqhf-gwzk";
        let token = format!("xoxb-{}", generated("0123456789", 24, 7));
        for secret in [uuid, codes, &token] {
            for line in [
                format!("my_app_{secret}_prod"),
                format!("server-key-{secret}-office"),
                format!("config.{secret}"),
                format!("publicKey = {secret}"),
            ] {
                assert!(!redact_line(&line).contains(secret), "{line}");
            }
        }
    }

    #[test]
    fn names_that_look_odd_are_shown() {
        for line in [
            "perl5.40.0-Function-Parameters-2.002004",
            "perl5.38.2-DateTime-Format-Pg-0.16014-devdoc",
            "nixos-system-nixos-25.11.12484.b6018f87da91",
            "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-CHACHA20-POLY1305",
            "CONFIG_HAVE_ARCH_TRANSPARENT_HUGEPAGE_PUD=y",
            "mktemp --directory wrappers.XXXXXXXXXX",
            "/nix/store/…-security-wrapper-chsh-x86_64-unknown-linux-musl/bin/x",
            "sk-learn-pipeline-tools",
            "libxfce4util qtquick3dphysics libkmahjongg v4l2loopback",
            "python3.13-azure-mgmt-sql vscode-extension-dotjoshjohnson-xml",
        ] {
            assert_eq!(redact_line(line), line);
        }
    }

    #[test]
    fn public_values_are_shown() {
        let hex = |length| generated(HEX, length, 3);
        let base64 = |length| generated(BASE64, length, 3);
        let uuid = "3f1b6c1e-52a7-4b8e-9c0d-1d2e3f4a5b6c";
        for line in [
            format!("rev = \"{}\"", hex(40)),
            format!(
                "https://github.com/NixOS/nixpkgs/archive/{}.tar.gz",
                hex(40)
            ),
            format!("hash = \"sha256-{}=\"", base64(43)),
            format!("image = nginx@sha256:{}", hex(64)),
            format!("ssh-ed25519 AAAA{} me@host", base64(64)),
            format!("PublicKey = {}=", base64(43)),
            format!("trusted-public-keys = cache.example.org-1:{}=", base64(43)),
            format!("/dev/disk/by-uuid/{uuid} / ext4"),
            format!("root=PARTUUID={uuid}"),
        ] {
            assert_eq!(redact_line(&line), line);
        }
        // Elsewhere a UUID can be a password, as in the users of a proxy.
        assert_eq!(
            redact_line(&format!("uuid: {uuid}")),
            format!("uuid: {HIDDEN}")
        );
        assert_eq!(
            redact_line(&format!("id: {}", hex(40))),
            format!("id: {HIDDEN}")
        );
        assert_eq!(
            redact_line(&format!("prev = {}", base64(43))),
            format!("prev = {HIDDEN}")
        );
    }

    #[test]
    fn a_path_keeps_the_parts_that_are_words() {
        let id = generated(HEX, 20, 5);
        assert_eq!(
            redact_line(&format!("https://example.org/hook/{id}/run")),
            format!("https://example.org/hook/{HIDDEN}/run")
        );
    }
}
