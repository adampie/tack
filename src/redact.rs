//! Hides values that look like secrets, because people paste plans into public places. This is a
//! guess from names, shapes and commands, so it can miss a secret that looks like ordinary text.

use std::collections::{BTreeMap, BTreeSet};

// The fuzzers include this file from another folder, so it has to say where its modules are.
#[path = "redact/commands.rs"]
mod commands;
#[path = "redact/names.rs"]
mod names;
#[path = "redact/nesting.rs"]
mod nesting;
#[path = "redact/pieces.rs"]
mod pieces;
#[path = "redact/shapes.rs"]
mod shapes;
#[path = "redact/values.rs"]
mod values;

use names::{Context, Kind};
use nesting::{Nesting, Tags, skip_end_of_string};
pub use shapes::hide_shapes;
use shapes::{hide_after_scheme, hide_random_words, hide_url_secrets};
use values::{first_argument, is_plain, is_safe};

const HIDDEN: &str = "(sensitive value)";

/// How many values to follow at once. More than one is rare, and each makes every line slower.
const MAX_OPEN: usize = 32;

/// How many lines back to look for the value of a name that comes after it.
const MAX_LOOK_BACK: usize = 20;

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
/// of a file have to be passed together and in order. `file` is the path of the file, starting with
/// the name of its store path.
pub fn redact(file: &str, lines: &[String]) -> Vec<String> {
    if is_secret_file(file) {
        return lines.iter().map(|_| HIDDEN.to_owned()).collect();
    }
    let lines: Vec<String> = lines
        .iter()
        // Some editors start a file with a mark that nobody sees.
        .map(|line| line.strip_prefix('\u{feff}').unwrap_or(line).to_owned())
        .collect();
    let (without_commands, hid_name) = commands::hide_all(&lines);
    let mut shown = redact_lines(&without_commands);
    // Part of a secret can be next to a sensitive name or hold one, so hiding it first would hide
    // the name from the other rules. That is why they also read the text in another way then.
    if hid_name {
        shown = hide_both(&lines, shown, redact_lines(&lines));
    }
    let without_pieces = pieces::hide_pieces(&lines);
    if without_pieces != lines {
        let (without_both, _) = commands::hide_all(&without_pieces);
        shown = hide_both(&lines, shown, redact_lines(&without_both));
    }
    shown
}

/// Hides what either of two readings of the same lines hides.
fn hide_both(lines: &[String], one: Vec<String>, other: Vec<String>) -> Vec<String> {
    lines
        .iter()
        .zip(one.into_iter().zip(other))
        .map(|(line, (one, other))| {
            if one == *line || one == other {
                other
            } else if other == *line {
                one
            } else {
                hide_line(line)
            }
        })
        .collect()
}

fn redact_lines(lines: &[String]) -> Vec<String> {
    let text = Text::read(lines);
    let mut redactor = Redactor::default();
    lines
        .iter()
        .enumerate()
        .map(|(at, line)| redactor.redact(line, text.named.contains(&at), &text))
        .collect()
}

/// What only the whole text can say.
struct Text<'a> {
    /// The lines with a `value` whose sensitive name comes after it.
    named: BTreeSet<usize>,
    /// The lines that are one word, which can end a text in a shell script.
    single_words: BTreeSet<&'a str>,
    /// Whether it has strings between `''`, which are empty strings in other languages.
    has_nix_strings: bool,
    is_kubernetes_secret: bool,
}

impl<'a> Text<'a> {
    fn read(lines: &'a [String]) -> Self {
        let mut named = BTreeSet::new();
        for (at, line) in lines.iter().enumerate() {
            if names_a_value(line) && names::has_any(line) {
                named.extend(values_before(lines, at));
            }
        }
        Self {
            named,
            has_nix_strings: lines
                .iter()
                .any(|line| line.trim_start().starts_with("'';")),
            single_words: lines
                .iter()
                .map(|line| line.trim())
                .filter(|line| !line.is_empty() && !line.contains(char::is_whitespace))
                .collect(),
            is_kubernetes_secret: lines.iter().any(|line| {
                let text = line.replace(['"', '\'', ' '], "").replace('=', ":");
                text.split([',', '{', '}', ';', '#'])
                    .any(|part| part.trim_start_matches('-') == "kind:Secret")
            }),
        }
    }
}

/// The lines before a name that belong to the same block.
fn values_before(lines: &[String], at: usize) -> impl Iterator<Item = usize> {
    let indent = key_indent(&lines[at]);
    let is_first = |line: &str| line.trim_start().starts_with("- ");
    let is_end = move |line: &str| {
        let text = line.trim();
        if text.is_empty() {
            return false;
        }
        // A bracket that closes can end what is nested in the same block.
        let is_nested = indent > 0 && key_indent(line) == indent && text.starts_with(['}', ']']);
        key_indent(line) < indent
            || (text.starts_with(['{', '}', '[', ']']) && !is_nested)
            || text == "<dict>"
    };
    let mut is_done = is_first(&lines[at]);
    (at.saturating_sub(MAX_LOOK_BACK)..at)
        .rev()
        .take_while(move |before| {
            let line = &lines[*before];
            let goes_on = !is_done && !is_end(line);
            is_done = is_first(line) && key_indent(line) == indent;
            goes_on
        })
}

/// What the lines so far say about the next one.
#[derive(Default)]
struct Redactor {
    /// Whether the text starts like JSON, where `["token"]` is a list and not a section. It is `None`
    /// before the first line.
    is_json: Option<bool>,
    /// What ends the block that holds a key.
    key_block: Option<&'static str>,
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
    fn redact(&mut self, line: &str, is_named: bool, text_context: &Text) -> String {
        self.key_block = self.key_block.or_else(|| key_block_end(line));
        if let Some(end) = self.key_block {
            // One key can end on the line where the next one starts.
            let ends = line.rfind(end);
            if ends.is_some() && ends > line.rfind("BEGIN ") {
                self.key_block = None;
            }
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
            && names::is_sensitive(section_name(line));
        if is_sensitive_section {
            self.section = Some(Nesting::default());
        }

        if let Some(marker) = comment_marker(text).filter(|_| !self.is_comment) {
            // Every value has to see the line, so this cannot stop at the first that holds it.
            let holding = self
                .open
                .iter_mut()
                .map(|value| value.holds_comment(line, text_context));
            if holding.fold(false, |any, holds| any | holds) {
                return hide_line(line);
            }
            let (before, comment) = line.split_at(indent(line).len() + marker.len());
            let new = || Redactor {
                is_comment: true,
                ..Redactor::default()
            };
            let comments = self.comments.entry(marker).or_insert_with(new);
            let comment = comments.redact(comment, is_named, text_context);
            return format!("{before}{comment}");
        }
        self.comments.clear();
        self.open
            .retain_mut(|value| value.takes(line, text_context));
        let is_hidden = !self.open.is_empty();

        let context = Context {
            is_named: self.is_named(line) || is_named || names_a_value_inside(line),
            is_kubernetes_secret: text_context.is_kubernetes_secret,
        };
        if is_hidden {
            // A stray quote or bracket can make one value seem to go on too long and swallow the
            // name of the next, so that one is followed as well.
            if let (_, Some(value)) = hide_named_value(line, context, text_context) {
                self.open
                    .retain(|outer| outer.is_open() || outer.indent < value.indent);
                if self.open.len() == MAX_OPEN {
                    // The first one usually holds all the others.
                    self.open.remove(1);
                }
                self.open.push(value);
            }
            return hide_line(line);
        }
        if is_sensitive_section {
            return hide_shapes(line);
        }
        let line = hide_after_scheme(&hide_url_secrets(line));
        let (shown, still_open) = hide_named_value(&line, context, text_context);
        self.open.extend(still_open);
        hide_random_words(&shown)
    }

    /// Whether a line is near a sensitive name, so that its `value` holds a secret.
    fn is_named(&mut self, line: &str) -> bool {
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
        if gives_name && names::has_sensitive_value(line) {
            self.named = Some(key_indent(line));
        }
        self.named.is_some()
    }
}

fn hide_line(line: &str) -> String {
    format!("{}{HIDDEN}", indent(line))
}

/// What ends the key that starts on a line, if one does.
fn key_block_end(line: &str) -> Option<&'static str> {
    let starts_key = line.contains("---BEGIN") || line.contains("--- BEGIN");
    if starts_key && (line.contains("PRIVATE KEY") || line.contains("Static key")) {
        return Some("END ");
    }
    if line.trim_start().starts_with("Private-Lines:") {
        return Some("Private-MAC");
    }
    // OpenVPN has its files inside its settings.
    [
        "key",
        "secret",
        "tls-auth",
        "tls-crypt",
        "tls-crypt-v2",
        "auth-user-pass",
        "pkcs12",
    ]
    .iter()
    .zip([
        "</key>",
        "</secret>",
        "</tls-auth>",
        "</tls-crypt>",
        "</tls-crypt-v2>",
        "</auth-user-pass>",
        "</pkcs12>",
    ])
    .find(|(tag, _)| {
        line.trim()
            .strip_prefix('<')
            .and_then(|tag| tag.strip_suffix('>'))
            == Some(tag)
    })
    .map(|(_, end)| end)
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
fn heredoc_end(line: &str, text: &Text) -> Option<(String, usize)> {
    let (_, rest) = line.split_once("<<")?;
    let rest = rest.trim_start_matches(['-', '~']).trim_start();
    let word = rest.trim_start_matches(['"', '\'', '\\']);
    let end = word
        .find(|c: char| c.is_whitespace() || "\"'|;&<>()".contains(c))
        .unwrap_or(word.len());
    let word = &word[..end];
    // Without an end, it is more often a shift, as in `1 << bits`. The end can be missing too.
    let is_quoted = rest.starts_with(['"', '\'']) && line.contains("cat");
    let is_marker = word.starts_with("EOF") || is_quoted || text.single_words.contains(word);
    // Only `<<-` and `<<~` allow the end to be indented further than the command.
    let is_indented = line.contains("<<-") || line.contains("<<~");
    let indent = if is_indented {
        usize::MAX
    } else {
        indent(line).len()
    };
    (!word.is_empty() && is_marker).then(|| (word.to_owned(), indent))
}

/// Such as `[database]` in an INI file and `[servers."a.b"]` in TOML. What follows belongs to it
/// until the next one.
fn is_section_header(line: &str) -> bool {
    let line = line.trim();
    let end = line.rfind(']').map_or(0, |at| at + 1);
    let is_comment = |text: &str| text.is_empty() || text.starts_with(['#', ';']);
    // A name in quotes can hold anything, but then the brackets are one before and one after it.
    let name = line[..end].trim_matches(['[', ']', ' ']);
    let is_quoted = name.ends_with('"')
        && name.matches('"').count() == 2
        && name.starts_with(|c: char| c.is_alphanumeric());
    if is_quoted && line.starts_with('[') && is_comment(line[end..].trim_start()) {
        return true;
    }
    let has_quotes = line[..end].contains(['"', '\'']);
    line.starts_with('[')
        && !line.contains('$')
        && is_comment(line[end..].trim_start())
        && !line[..end].trim_matches(['[', ']']).contains(|c: char| {
            matches!(c, '=' | '{') || (has_quotes && matches!(c, ',' | '[' | ']'))
        })
}

/// What is between the brackets of a section header.
fn section_name(line: &str) -> &str {
    let line = line.trim();
    let end = line.rfind(']').unwrap_or(line.len());
    line[..end].trim_matches(['[', ']', ' '])
}

/// A sensitive value that goes on after the line with its name.
#[derive(Default)]
struct OpenValue {
    /// How far the name is indented. Everything deeper belongs to the value.
    indent: usize,
    /// The line that ends the value, after `<<EOF` in a shell script, and how far it can be indented.
    end: Option<(String, usize)>,
    nesting: Nesting,
    /// It is `None` when the file is not XML.
    tags: Option<Tags>,
    /// Whether the next line is the value even when it is not indented further.
    next_line: bool,
    /// Whether the value has not started yet, so that a bracket on the next line starts it.
    not_started: bool,
    /// Whether the next line can be the value, unless it looks like another setting.
    maybe_next: Option<Next>,
    /// Whether a brace is all that can start the value, as after a word in a sentence.
    only_brace: bool,
}

impl OpenValue {
    fn is_open(&self) -> bool {
        self.end.is_some()
            || self.nesting.is_open()
            || self.tags.as_ref().is_some_and(|tags| !tags.0.is_empty())
    }

    /// Whether a bracket or a quote is open, or a tag inside the value.
    fn is_open_inside(&self) -> bool {
        self.nesting.is_open() || self.tags.as_ref().is_some_and(|tags| !tags.0.is_empty())
    }

    /// Whether a comment is inside the value. It never ends the value, and its brackets mean nothing.
    fn holds_comment(&mut self, line: &str, context: &Text) -> bool {
        if self.end.is_some() || self.nesting.quote.is_some() {
            // This only looks like a comment.
            return self.takes(line, context);
        }
        self.is_open()
            || self.next_line
            || (self.not_started && !self.only_brace)
            || indent(line).len() > self.indent
    }

    fn takes(&mut self, line: &str, context: &Text) -> bool {
        let text = line.trim();
        let depth = indent(line).len();
        if let Some((end, indent)) = &self.end {
            if text == end && depth <= *indent {
                self.end = None;
            }
            return true;
        }
        let starts = std::mem::take(&mut self.not_started)
            && (text.starts_with(['{', '(']) || text.starts_with('[') && !text.ends_with(']'));
        let maybe = self
            .maybe_next
            .take()
            .is_some_and(|next| is_lone_value(text, next));
        if std::mem::take(&mut self.only_brace) && !text.starts_with('{') && !maybe {
            return false;
        }
        if self
            .tags
            .as_ref()
            .is_some_and(|tags| tags.are_all_closed_by(text))
        {
            return false;
        }
        if self.next_line && !self.is_open_inside() && is_safe(without_tag(text)) {
            return false;
        }
        let is_item = text == "-" || text.starts_with("- ");
        let belongs = depth > self.indent || (is_item && depth == self.indent);
        if !(self.next_line || starts || self.is_open() || belongs || maybe) {
            return false;
        }
        if self.nesting.quote.is_none() {
            self.end = heredoc_end(line, context);
        }
        // A comment can stand between a name and its value.
        self.next_line &= text.starts_with("<!--")
            || text == "\\"
            // A longer value, and not the next argument of a command.
            || (text.ends_with('\\') && !text.ends_with(" \\"));
        match &mut self.tags {
            Some(tags) => tags.read(text),
            None => self.nesting.read(text),
        }
        true
    }
}

/// What the line after a name without a value can be.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Next {
    /// A string in quotes, as after `password` in SQL and Lisp.
    String,
    /// Only what to use without the first value, such as `|| "hunter2"`.
    Fallback,
    /// Any single value, as after `password =`.
    Value,
}

/// Whether a line after a name without a value can only be that value.
fn is_lone_value(text: &str, next: Next) -> bool {
    const CODE: &[&str] = &[
        "fi", "done", "else", "exit", "return", "end", "esac", "then", "do", "EOF",
    ];
    if next == Next::Fallback {
        return ["||", "??", "//", "or "]
            .iter()
            .any(|sign| text.starts_with(sign))
            && text.contains(['"', '\'']);
    }
    let is_string = ['"', '\''].iter().any(|quote| {
        text.strip_prefix(*quote)
            .and_then(|text| text.split_once(*quote))
            .is_some_and(|(_, after)| after.is_empty() || after.starts_with([',', ';', ')']))
    });
    let is_list = text.starts_with('[') && text.contains(['"', '\'']);
    // Such as `: "hunter2"`, for a name on a line of its own.
    let is_rest = text.starts_with([':', '=']) && text.len() > 1;
    let is_word = !text.contains(|c: char| c.is_whitespace() || c == '=')
        && !text.ends_with([':', '{'])
        && !text.starts_with(['[', '{', '}', ']', '(', ')', '<', '-', '@', ':', '#'])
        && !CODE.contains(&text);
    is_string || is_rest || (next == Next::Value && (is_list || is_word))
}

/// The value in `<string>value</string>`.
fn without_tag(text: &str) -> &str {
    text.strip_prefix("<string>")
        .and_then(|text| text.strip_suffix("</string>"))
        .unwrap_or(text)
        .trim_end_matches(',')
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
            && (matches!(
                name,
                "shadow" | "netrc" | ".netrc" | "sasl_passwd" | "userlist.txt"
            ) || [".key", ".pem", ".passwd", "wpa_psk", "askpass"]
                .iter()
                .any(|end| name.ends_with(end))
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

/// Hides what follows the first sensitive name with a secret after it. Also returns the value when
/// it goes on after this line.
fn hide_named_value(
    line: &str,
    context: Context,
    text_context: &Text,
) -> (String, Option<OpenValue>) {
    let unchanged = || (line.to_owned(), None);
    let mut from = 0;
    let mut passed = 0;
    let mut fallback_next = false;
    while let Some(name) = names::find(line, from, context) {
        passed += 1;
        if passed > names::MAX_MENTIONS {
            return (format!("{}{HIDDEN}", &line[..name.end]), None);
        }
        let after = &line[name.end..];
        let name_text = &line[name.start..name.end];
        if let Some(body) = after
            .strip_prefix("()")
            .filter(|body| !body.starts_with('='))
        {
            // A function, whose body is a value only when it is on the same line.
            let is_done = body.starts_with(':') || body.ends_with(['}', ')']);
            let body = body.trim_start_matches([':', ' ', '{', '(']);
            if body.is_empty() || !is_done {
                return unchanged();
            }
            return (
                format!("{}{HIDDEN}", &line[..line.len() - body.len()]),
                None,
            );
        }
        let mut open = OpenValue {
            indent: key_indent(line),
            end: heredoc_end(line, text_context),
            ..OpenValue::default()
        };
        if line.trim_start().starts_with('<') {
            return hide_xml_value(line, name.start, name.end, open);
        }

        let separators = |c: char| c.is_whitespace() || matches!(c, ':' | '=' | '"' | '\'' | '\\');
        let value = after
            .trim_start_matches(['"', '\'', ']', '}', '`'])
            .trim_start_matches(separators);
        let value_start = line.len() - value.len();
        let value_text = value.trim_end_matches(|c: char| separators(c) || matches!(c, ',' | ';'));

        open.nesting.read(skip_end_of_string(&line[..value_start]));
        open.nesting.brackets = 0;
        open.nesting.read(value);
        open.next_line = line.ends_with('\\') || names_the_next_value(line, after);
        open.not_started = is_rest_of_name(after.trim_end_matches(separators));
        let is_yaml_block = value_text.starts_with(['|', '>']) && value_text.len() <= 3;
        let is_block = matches!(value_text, "{" | "[" | "(") || is_yaml_block;
        // Such as `"auth": {`, which is more often about the way to sign in.
        let is_auth = name.kind == Kind::Single && name_text.to_ascii_lowercase().ends_with("auth");
        if is_auth && (value_text.is_empty() || matches!(value_text, "{" | "[")) {
            from = name.end;
            continue;
        }
        if value_text.is_empty() {
            let is_assigned = after.contains([':', '=']);
            open.only_brace = !(open.is_open() || open.next_line || is_assigned);
            open.maybe_next = Some(if is_assigned {
                Next::Value
            } else {
                Next::String
            });
            if is_control_flow(line.trim_start()) {
                return unchanged();
            }
            if text_context.has_nix_strings && after.trim_end().ends_with("''") {
                open.nesting.quote = Some("''");
            }
            return (line.to_owned(), Some(open));
        }
        // Only a mention, as in `fetch_token; start` and `--token) token=$2`.
        let before = &line[..name.start];
        let is_command_end =
            after.starts_with(';') || after.starts_with("| ") || after.starts_with('&');
        let is_mention = (is_command_end && !after.contains("<<<"))
            || (after.starts_with(')')
                && !after.contains(") =")
                // Such as `INSERT INTO users (name, password) VALUES ('me', 'hunter2')`.
                && !after.to_ascii_lowercase().contains("values")
                && before.contains(['(', '-', '$']))
            || (name_text == "passwd" && value.starts_with("--"));
        if is_mention {
            from = name.end;
            continue;
        }
        if is_block {
            return (line.to_owned(), Some(open));
        }

        // What says where the secret is can stay, and so can what follows it when that is something
        // else.
        let is_flag = line[..name.end]
            .rsplit([' ', '"', '\''])
            .next()
            .is_some_and(|word| word.starts_with("--"));
        let scheme = ["Bearer ", "Basic ", "Token ", "token "]
            .iter()
            .find(|scheme| value.starts_with(**scheme))
            .map_or(0, |scheme| scheme.len());
        let (argument, length) = first_argument(&value[scheme..]);
        let (value_start, value) = (value_start + scheme, &value[scheme..]);
        let rest = &value[length..];
        let is_harmless = |value: &str| is_safe(value) || is_plain(value, name.kind);
        if is_login_setting(
            &line[..name.start],
            &line[name.start..value_start],
            value_text,
        ) {
            return unchanged();
        }
        if !open.is_open() && is_harmless(value_text) {
            fallback_next = true;
            break;
        }
        let ends_value = |c: char| {
            matches!(
                c,
                '"' | '\'' | '`' | ',' | ';' | ')' | '}' | ']' | '|' | '&' | '<' | '>'
            )
        };
        let next = rest.trim_start();
        let is_argument = is_flag || line[..name.end].contains(" -") || line.contains(" --");
        let is_whole = next.is_empty()
            || value[argument.len()..].starts_with(ends_value)
            || next.starts_with(ends_value)
            || (next.starts_with('-') && is_argument)
            || is_flag;
        // Such as `"$TOKEN"hunter2` and `no;hunter2`.
        let is_glued = rest.starts_with(|c: char| c.is_alphanumeric())
            && !value[argument.len()..].starts_with(',');
        // Such as `process.env.TOKEN || "hunter2"`.
        let fallback = value[argument.len()..].trim_start_matches(['"', '\'', ')', ']', '}', ' ']);
        let has_fallback = ["||", "??", "//", "or ", "?:"]
            .iter()
            .any(|sign| fallback.starts_with(sign));
        let is_whole = is_whole && !is_glued && !has_fallback;
        if has_fallback && is_harmless(argument) {
            let start = line.len() - fallback.len();
            let literal = fallback.trim_start_matches(|c: char| "|?/:or \"'".contains(c));
            open.next_line = literal.is_empty();
            if literal.is_empty() {
                return (line.to_owned(), Some(open));
            }
            return (format!("{}{HIDDEN}", &line[..start]), Some(open));
        }
        // Such as `TOKEN_URL=https://example.org/token`.
        let is_link = ["url", "uri", "endpoint"]
            .iter()
            .any(|end| name_text.to_ascii_lowercase().ends_with(end))
            && ["https://", "http://"]
                .iter()
                .any(|start| argument.starts_with(start))
            && !argument.contains(['?', '@', '(']);
        if is_whole && (is_harmless(argument) || is_link) {
            // The value to use without it can be on the next line.
            fallback_next = next.is_empty() || next == "\\";
            from = value_start + length;
            continue;
        }
        let shown = format!("{}{HIDDEN}", &line[..value_start - scheme]);
        let is_done = !open.is_open() && !open.next_line && is_control_flow(line.trim_start());
        return (shown, (!is_done).then_some(open));
    }
    // Such as `cat > /run/secrets/db <<EOF`, where the secret is not on the line.
    let mut words = line.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '>'));
    let end = heredoc_end(line, text_context).filter(|_| {
        words.any(|word| word.contains(['/', '.', '$', '_']) && names::is_sensitive(word))
            || commands::is_read(line)
    });
    if fallback_next && end.is_none() {
        let open = OpenValue {
            indent: usize::MAX,
            maybe_next: Some(Next::Fallback),
            ..OpenValue::default()
        };
        return (line.to_owned(), Some(open));
    }
    let open = end.map(|end| OpenValue {
        indent: usize::MAX,
        end: Some(end),
        ..OpenValue::default()
    });
    (line.to_owned(), open)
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
    const STARTS: &[&str] = &[
        "if", "elif", "while", "until", "for", "def", "class", "with", "match", "case", "except",
        "async", "function", "switch",
    ];
    let first = text.split([' ', '(']).next().unwrap_or_default();
    STARTS.contains(&first)
        && (["then", "do", ":", "in", "{"]
            .iter()
            .any(|end| text.ends_with(end))
            || text.contains("; do ")
            || text.ends_with("]]")
            || text.ends_with(" ]"))
}

/// Such as `.db` in `secrets.db`.
fn is_rest_of_name(text: &str) -> bool {
    text.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// Whether a line of JSON or YAML that ends in a sensitive name says what the next line holds, such
/// as `"--password",` or `"name": "DB_PASSWORD",`. `after` is what follows the name.
fn names_the_next_value(line: &str, after: &str) -> bool {
    let ends_in_name = is_rest_of_name(after.trim_end_matches(['"', '\'', ',', ';', ' ']));
    // Such as `argv[1] = "--token";` in a wrapper that is written in C.
    if ends_in_name && line.trim_end().ends_with("\";") {
        let word = line.trim_end().trim_end_matches(['"', ';']);
        return word
            .rsplit('"')
            .next()
            .is_some_and(|word| word.starts_with("--"));
    }
    let text = line.trim_start_matches(|c: char| c.is_whitespace() || matches!(c, '"' | '\''));
    let text = text.strip_prefix("- ").unwrap_or(text);
    ends_in_name && (text.starts_with('-') || names_a_value(line) && !line.contains('='))
}

/// The fields that say what a value next to them is called.
const NAME_FIELDS: &[&str] = &[
    "name", "key", "id", "variable", "var", "header", "label", "env", "param", "option", "setting",
    "field", "title", "type",
];

/// Whether a line says what a value is called, such as `"name": "DB_PASSWORD",`.
fn names_a_value(line: &str) -> bool {
    let is_start = |c: char| c.is_whitespace() || matches!(c, '{' | '"' | '\'' | '<');
    let text = line.trim_start_matches(is_start);
    let text = text.strip_prefix("- ").unwrap_or(text);
    is_name_field(text.trim_start_matches(is_start))
}

/// The same for a name that comes later on the line, as in `{"value": "a", "name": "DB_PASSWORD"}`.
fn names_a_value_inside(line: &str) -> bool {
    line.match_indices(['{', ',', ' ', ';']).any(|(at, _)| {
        let text = line[at + 1..].trim_start_matches([' ', '"', '\'']);
        // Such as `put-parameter --name /app/token --value hunter2`.
        if let Some(name) = text.strip_prefix("--name ") {
            return name
                .split_whitespace()
                .next()
                .is_some_and(names::is_sensitive);
        }
        is_name_field(text) && {
            let end = text.find([',', ';', '}']).unwrap_or(text.len());
            names::has_sensitive_value(&text[..end])
        }
    })
}

fn is_name_field(text: &str) -> bool {
    let end = text
        .find(|c: char| !c.is_ascii_alphabetic())
        .unwrap_or(text.len());
    // A `<key>` in a plist is followed by its own value.
    if text.starts_with("key>") {
        return false;
    }
    NAME_FIELDS.contains(&text[..end].to_ascii_lowercase().as_str())
        && text[end..]
            .trim_start_matches(['"', '\'', ' '])
            .starts_with([':', '=', '>'])
}

/// Whether this is a line of a PAM file or `nsswitch.conf`, such as `password required pam_unix.so`.
/// `name` goes up to the value.
fn is_login_setting(before: &str, name: &str, value: &str) -> bool {
    let name = name.trim_end().to_ascii_lowercase();
    let mut words = value.split_whitespace();
    let first = words.next().unwrap_or_default();
    // Such as `[success=1` in a PAM file.
    let is_actions = first.starts_with('[') && first.contains('=');
    let is_pam = name == "password"
        && (is_actions || LOGIN_SETTINGS.contains(&first))
        && (words.any(|word| word.ends_with(".so")) || matches!(first, "include" | "substack"));
    matches!(before.trim(), "" | "-")
        && (is_pam || (name == "passwd:" && LOGIN_SETTINGS.contains(&first)))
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

    /// The files in `tests/masking`: a line with `====` and a name, and then the text.
    fn made_up_files(all: &str) -> impl Iterator<Item = (&str, &str)> {
        all.split("\n==== ")
            .skip(1)
            .filter_map(|file| file.split_once('\n'))
    }

    fn redact_text(file: &str, text: &str) -> String {
        let lines: Vec<String> = text.lines().map(str::to_owned).collect();
        redact(file, &lines).join("\n")
    }

    #[test]
    fn secrets_in_made_up_files_are_hidden() {
        for (file, text) in made_up_files(include_str!("../tests/masking/hidden.txt")) {
            for secret in ["hunter2", "correcthorsebattery", "Tr0ub4dor&3!x"] {
                let shown = redact_text(file, &text.replace("@S@", secret));
                assert!(!shown.contains(secret), "{file}:\n{shown}");
            }
        }
    }

    #[test]
    fn made_up_files_without_secrets_stay_readable() {
        for (file, text) in made_up_files(include_str!("../tests/masking/shown.txt")) {
            assert_eq!(redact_text(file, text), text.trim_end(), "{file}");
        }
    }

    #[test]
    fn a_long_list_of_secrets_is_hidden_to_its_end() {
        let many = "password = \"a\", ".repeat(MAX_OPEN + 1);
        let text = format!("# secrets = [\n# {{ {many} }},\n# \"hunter2\",\n# ]\n# port = 80");
        let shown = redact_text("app.conf", &text);
        assert!(!shown.contains("hunter2"), "{shown}");
        assert!(shown.ends_with("port = 80"), "{shown}");
    }

    #[test]
    fn one_long_line_does_not_take_forever() {
        let start = std::time::Instant::now();
        for part in [
            "\"passwordFile\":\"/run/x\",",
            "fetch_token; ",
            "http://a:",
            "\"$TOKEN\" ",
        ] {
            let shown = redact_line(&format!("{} token=hunter2", part.repeat(3_000)));
            assert!(!shown.contains("hunter2"));
        }
        assert!(start.elapsed().as_secs() < 20);
    }

    #[test]
    fn a_space_of_more_than_one_byte_is_read() {
        for space in ['\u{85}', '\u{a0}', '\u{3000}'] {
            let shown = redact_line(&format!("a{space}password{space}={space}hunter2{space}"));
            assert!(!shown.contains("hunter2"), "{shown}");
        }
    }

    #[test]
    fn a_name_next_to_a_piece_of_a_secret_still_counts() {
        for text in [
            "y2msy2mssy2msql\\\nAPI_KEY='hunter2\nhunter2'",
            "\"sgvpv\\\nsecrets:\n  a:\n    b: hunter2",
            "-pa2zwozd\\\npassword: hunter2",
            "v\\pEZTKv\\\npassword: hunter2",
            "mysql -p'''d\\\n[credentials]\nuser = hunter2",
            "echo = cr>>>>ps>>>\\\n{\"token\": [\n\"hunter2\"\n]}",
            ";auth\\\nAPI_KEY='hunter2\nhunter2'",
            "gpg --passphrase-fd 0 <<<\\\npassword: hunter2",
            "'mysql -pa&k'\u{8}|\n[credentials]\nuser = hunter2",
            "curl -u a:'''\\\n{\"token\": [\n\"hunter2\"\n]}",
        ] {
            let shown = redact_text("app.conf", text);
            assert!(!shown.contains("hunter2"), "{shown}");
        }
    }
}
