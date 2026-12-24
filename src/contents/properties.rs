//! Checks what must hold for any file, with made-up files in the formats that Nix configs use.

use std::fmt::Write;

use proptest::collection::vec;
use proptest::prelude::*;
#[cfg(test)]
use proptest::sample::Index;
use proptest::sample::select;

use super::*;

#[cfg(fuzzing)]
pub mod fuzzing;

/// A document without a format. Values get their text when they are written: `leak1` under a
/// sensitive name, and `shown1` anywhere else.
#[derive(Clone, Debug)]
enum Value {
    /// What follows the text on its first line, and whether there is a second line.
    Text(&'static str, bool),
    Map(Vec<(&'static str, Value)>),
    List(Vec<Value>),
    /// A name and its value side by side, as in `{"name": "DB_PASSWORD", "value": "…"}`, and
    /// whether something else is between them.
    Named(&'static str, bool, Box<Value>),
}

const NAMES: &[&str] = &["port", "db", "host2", "log.level"];
const SENSITIVE_NAMES: &[&str] = &[
    "password",
    "secrets",
    "token2",
    "db_password",
    "client-secret",
    "secrets.db",
    "Credentials",
    "apiKey_1",
    "DB_PASS",
    "pre_shared_key",
    "rootpw",
    "smtpPass",
];
/// Text that looks like the end or the start of something else.
const DISTRACTIONS: &[&str] = &["", "", " }", " ]", " {", ",", " # x", "'s", " \" ", " \\"];

fn document(distractions: &'static [&'static str], long: bool) -> impl Strategy<Value = Value> {
    let name = || prop_oneof![2 => select(NAMES), 1 => select(SENSITIVE_NAMES)];
    let text = (select(distractions), any::<bool>())
        .prop_map(move |(distraction, second)| Value::Text(distraction, second && long));
    let value = text.prop_recursive(3, 24, 4, move |inner| {
        prop_oneof![
            vec((name(), inner.clone()), 1..4).prop_map(Value::Map),
            vec(inner.clone(), 1..4).prop_map(Value::List),
            (name(), any::<bool>(), inner).prop_map(|(name, apart, value)| Value::Named(
                name,
                apart,
                Box::new(value)
            )),
        ]
    });
    vec((name(), value), 1..5).prop_map(Value::Map)
}

#[derive(Clone, Copy, Debug)]
enum Format {
    OneLineJson,
    Json,
    Yaml,
    Toml,
    Nix,
    Plist,
    Xml,
    Blocks,
    Shell,
}

#[derive(Clone, Debug)]
struct Style {
    format: Format,
    indent: &'static str,
    /// Put an opening bracket on a line of its own.
    bracket_below: bool,
    /// Follow a YAML name with this before its nested values.
    after_name: &'static str,
    /// Do not indent the lists in YAML.
    flat_lists: bool,
    /// Start a map in a YAML list on the line of its dash.
    inline_items: bool,
    /// Write YAML as `{name: "…"}` below the first level.
    flow: bool,
    /// What a value with more than one line is quoted with in TOML and shell scripts.
    long_quote: &'static str,
    /// What every line starts with, when the whole document is commented out.
    comment: &'static str,
}

const FORMATS: &[Format] = &[
    Format::OneLineJson,
    Format::Json,
    Format::Yaml,
    Format::Toml,
    Format::Nix,
    Format::Plist,
    Format::Xml,
    Format::Blocks,
    Format::Shell,
];
/// The formats where every value has a line of its own. On a shared line, a secret hides the rest.
const FORMATS_WITH_LINES: &[Format] = &[
    Format::Json,
    Format::Yaml,
    Format::Nix,
    Format::Plist,
    Format::Xml,
    Format::Blocks,
    Format::Shell,
];

/// The formats where a comment starts with `#`.
const COMMENTED_FORMATS: &[Format] = &[Format::Yaml, Format::Toml, Format::Nix, Format::Blocks];

const AFTER_NAMES: &[&str] = &["", " # note", " &anchor", " !tag"];
const LONG_QUOTES: &[&str] = &["\"", "'", "\"\"\""];
const COMMENTS: &[&str] = &["", "", "", "# ", "#", "// ", "; ", "  # ", "-- "];

fn style(
    formats: &'static [Format],
    indents: &'static [&'static str],
) -> impl Strategy<Value = Style> {
    let after_name = select(AFTER_NAMES);
    let long_quote = select(LONG_QUOTES);
    let comment = select(COMMENTS);
    (
        select(formats),
        select(indents),
        (after_name, long_quote, comment),
        any::<[bool; 4]>(),
    )
        .prop_map(
            |(
                format,
                indent,
                (after_name, long_quote, comment),
                [bracket_below, flat_lists, inline_items, flow],
            )| Style {
                format,
                indent,
                bracket_below,
                after_name,
                flat_lists,
                inline_items,
                flow,
                long_quote,
                comment,
            },
        )
}

struct Writer<'a> {
    style: &'a Style,
    text: String,
    /// How many values there are so far.
    count: usize,
}

fn write_document(style: &Style, document: &Value) -> String {
    let mut writer = Writer {
        style,
        text: String::new(),
        count: 0,
    };
    let Value::Map(items) = document else {
        unreachable!("a document is a map")
    };
    match style.format {
        Format::OneLineJson | Format::Json => writer.json(document, 0, false),
        Format::Yaml => writer.yaml_map(items, 0, false),
        Format::Toml => writer.toml_table("", items, false),
        Format::Nix => writer.nix(document, 0, false),
        Format::Plist => writer.plist(document, 0, false),
        Format::Xml => writer.xml(items, 0, false),
        Format::Blocks => writer.blocks(items, 0, false),
        Format::Shell => writer.shell(items, false),
    }
    let lines = writer.text.lines();
    lines
        .map(|line| format!("{}{line}\n", style.comment))
        .collect()
}

/// The fields of `Value::Named`. The name is not a value that has to be shown or hidden.
enum Field<'a> {
    Plain(&'a str),
    Value(&'a Value),
}

fn fields<'a>(name: &'static str, apart: bool, value: &'a Value) -> Vec<(&'static str, Field<'a>)> {
    let mut fields = vec![("name", Field::Plain(name))];
    if apart {
        fields.push(("type", Field::Plain("env")));
    }
    fields.push(("value", Field::Value(value)));
    fields
}

fn is_sensitive(name: &str) -> bool {
    SENSITIVE_NAMES.contains(&name)
}

impl Writer<'_> {
    fn next(&mut self, secret: bool) -> String {
        self.count += 1;
        format!("{}{}", if secret { "leak" } else { "shown" }, self.count)
    }

    fn line(&mut self, depth: usize) {
        if !self.text.is_empty() {
            self.text.push('\n');
        }
        self.text.push_str(&self.style.indent.repeat(depth));
    }

    fn put(&mut self, text: &str) {
        self.text.push_str(text);
    }

    /// A value in double quotes, with its second line after `newline`.
    fn quoted(&mut self, (after, second): (&str, bool), newline: &str, secret: bool) {
        let text = self.next(secret);
        let after = after.replace('\\', r"\\").replace('"', "\\\"");
        write!(self.text, "\"{text}{after} {text}").unwrap();
        if second {
            write!(self.text, "{newline}{text}{after}").unwrap();
        }
        self.put("\"");
    }

    fn json(&mut self, value: &Value, depth: usize, secret: bool) {
        let one_line = matches!(self.style.format, Format::OneLineJson);
        let line = |writer: &mut Self, depth| {
            if !one_line {
                writer.line(depth);
            }
        };
        match value {
            Value::Text(after, second) => self.quoted((after, *second), "\\n", secret),
            Value::Map(items) => {
                self.put("{");
                for (at, (name, value)) in items.iter().enumerate() {
                    line(self, depth + 1);
                    write!(self.text, "\"{name}\":").unwrap();
                    if self.style.bracket_below && !matches!(value, Value::Text(..)) {
                        line(self, depth + 1);
                    }
                    self.json(value, depth + 1, secret || is_sensitive(name));
                    self.put(if at + 1 < items.len() { "," } else { "" });
                }
                line(self, depth);
                self.put("}");
            }
            Value::List(items) => {
                self.put("[");
                for (at, value) in items.iter().enumerate() {
                    line(self, depth + 1);
                    self.json(value, depth + 1, secret);
                    self.put(if at + 1 < items.len() { "," } else { "" });
                }
                line(self, depth);
                self.put("]");
            }
            Value::Named(name, apart, value) => {
                self.put("{");
                for (at, (field, value)) in fields(name, *apart, value).iter().enumerate() {
                    self.put(if at > 0 { "," } else { "" });
                    line(self, depth + 1);
                    write!(self.text, "\"{field}\": ").unwrap();
                    match value {
                        Field::Plain(text) => write!(self.text, "\"{text}\"").unwrap(),
                        Field::Value(value) => {
                            self.json(value, depth + 1, secret || is_sensitive(name));
                        }
                    }
                }
                line(self, depth);
                self.put("}");
            }
        }
    }

    fn yaml_map(&mut self, items: &[(&'static str, Value)], depth: usize, secret: bool) {
        for (at, (name, value)) in items.iter().enumerate() {
            self.yaml_key(at, depth);
            self.put(name);
            self.put(":");
            let flat = self.style.flat_lists && matches!(value, Value::List(_));
            let deeper = depth + usize::from(!flat);
            self.yaml(value, deeper, secret || is_sensitive(name));
        }
    }

    /// The first key of a map can follow the dash of a list on the same line.
    fn yaml_key(&mut self, at: usize, depth: usize) {
        if at == 0 && self.style.inline_items && self.text.ends_with('-') {
            self.put(" ");
        } else {
            self.yaml_line(depth);
        }
    }

    fn yaml_flow(&mut self, value: &Value, depth: usize, secret: bool) {
        match value {
            Value::Text(after, _) => self.quoted((after, false), "", secret),
            Value::Map(items) => {
                self.put("{");
                for (at, (name, value)) in items.iter().enumerate() {
                    if at > 0 {
                        self.put(",");
                        self.yaml_line(depth);
                    }
                    write!(self.text, "{name}: ").unwrap();
                    self.yaml_flow(value, depth, secret || is_sensitive(name));
                }
                self.put("}");
            }
            Value::List(items) => {
                self.put("[");
                for (at, value) in items.iter().enumerate() {
                    self.put(if at > 0 { ", " } else { "" });
                    self.yaml_flow(value, depth, secret);
                }
                self.put("]");
            }
            Value::Named(name, _, value) => {
                write!(self.text, "{{name: {name}, value: ").unwrap();
                self.yaml_flow(value, depth, secret || is_sensitive(name));
                self.put("}");
            }
        }
    }

    /// YAML cannot do without indentation.
    fn yaml_line(&mut self, depth: usize) {
        if !self.text.is_empty() {
            self.text.push('\n');
        }
        self.text.push_str(&"  ".repeat(depth));
    }

    fn yaml(&mut self, value: &Value, depth: usize, secret: bool) {
        match value {
            Value::Text(after, true) => {
                let text = self.next(secret);
                self.put(" |");
                self.yaml_line(depth);
                write!(self.text, "{text}{after}").unwrap();
                self.yaml_line(depth);
                self.put(&text);
            }
            Value::Text(after, false) => {
                self.put(" ");
                self.quoted((after, false), "", secret);
            }
            _ if self.style.flow && depth > 0 => {
                self.put(" ");
                self.yaml_flow(value, depth, secret);
            }
            Value::Map(items) => {
                self.after_yaml_name();
                self.yaml_map(items, depth, secret);
            }
            Value::Named(name, apart, value) => {
                self.after_yaml_name();
                for (at, (field, value)) in fields(name, *apart, value).iter().enumerate() {
                    self.yaml_key(at, depth);
                    write!(self.text, "{field}:").unwrap();
                    match value {
                        Field::Plain(text) => write!(self.text, " {text}").unwrap(),
                        Field::Value(value) => {
                            self.yaml(value, depth + 1, secret || is_sensitive(name));
                        }
                    }
                }
            }
            Value::List(items) => {
                self.after_yaml_name();
                for value in items {
                    self.yaml_line(depth);
                    self.put("-");
                    self.yaml(value, depth + 1, secret);
                }
            }
        }
    }

    fn after_yaml_name(&mut self) {
        if !(self.style.inline_items && self.text.ends_with('-')) {
            self.put(self.style.after_name);
        }
    }

    /// A value whose second line is a real one, in the quotes of the style.
    fn long(&mut self, (after, second): (&str, bool), secret: bool) {
        let quote = self.style.long_quote;
        if quote == "\"" || !second {
            return self.quoted((after, second), "\n", secret);
        }
        let after = match quote {
            "'" => after.replace(['\'', '\\'], ""),
            _ => after.replace('\\', ""),
        };
        let text = self.next(secret);
        write!(
            self.text,
            "{quote}{text}{after}\n{text}{after}\n{text}{quote}"
        )
        .unwrap();
    }

    fn toml_table(&mut self, path: &str, items: &[(&'static str, Value)], secret: bool) {
        // Plain values come first, because everything after a header belongs to that table.
        for (name, value) in items {
            if !matches!(value, Value::Map(_) | Value::Named(..)) {
                self.line(0);
                write!(self.text, "{name} = ").unwrap();
                self.toml(value, 0, secret || is_sensitive(name));
            }
        }
        for (name, value) in items {
            if let Value::Map(items) = value {
                let path = format!("{path}{name}");
                self.line(0);
                write!(self.text, "[{path}]").unwrap();
                self.toml_table(&format!("{path}."), items, secret || is_sensitive(name));
            }
            if let Value::Named(inner, apart, value) = value {
                self.line(0);
                write!(self.text, "[[{path}{name}]]").unwrap();
                let secret = secret || is_sensitive(name);
                for (field, value) in fields(inner, *apart, value) {
                    self.line(0);
                    write!(self.text, "{field} = ").unwrap();
                    match value {
                        Field::Plain(text) => write!(self.text, "\"{text}\"").unwrap(),
                        Field::Value(value) => self.toml(value, 0, secret || is_sensitive(inner)),
                    }
                }
            }
        }
    }

    fn toml(&mut self, value: &Value, depth: usize, secret: bool) {
        match value {
            Value::Text(after, second) => self.long((after, *second), secret),
            Value::Map(items) => {
                self.put("{ ");
                for (at, (name, value)) in items.iter().enumerate() {
                    self.put(if at > 0 { ", " } else { "" });
                    write!(self.text, "{name} = ").unwrap();
                    self.toml(value, depth, secret || is_sensitive(name));
                }
                self.put(" }");
            }
            Value::Named(name, _, value) => {
                write!(self.text, "{{ name = \"{name}\", value = ").unwrap();
                self.toml(value, depth, secret || is_sensitive(name));
                self.put(" }");
            }
            Value::List(items) => {
                self.put("[");
                for value in items {
                    self.line(depth + 1);
                    self.toml(value, depth + 1, secret);
                    self.put(",");
                }
                self.line(depth);
                self.put("]");
            }
        }
    }

    fn nix(&mut self, value: &Value, depth: usize, secret: bool) {
        match value {
            Value::Text(after, second) => self.quoted((after, *second), "\n", secret),
            Value::Map(items) => {
                self.put("{");
                for (name, value) in items {
                    self.line(depth + 1);
                    write!(self.text, "{name} = ").unwrap();
                    if self.style.bracket_below && !matches!(value, Value::Text(..)) {
                        self.line(depth + 1);
                    }
                    self.nix(value, depth + 1, secret || is_sensitive(name));
                    self.put(";");
                }
                self.line(depth);
                self.put("}");
            }
            Value::Named(name, apart, value) => {
                self.put("{");
                for (field, value) in fields(name, *apart, value) {
                    self.line(depth + 1);
                    write!(self.text, "{field} = ").unwrap();
                    match value {
                        Field::Plain(text) => write!(self.text, "\"{text}\"").unwrap(),
                        Field::Value(value) => {
                            self.nix(value, depth + 1, secret || is_sensitive(name));
                        }
                    }
                    self.put(";");
                }
                self.line(depth);
                self.put("}");
            }
            Value::List(items) => {
                self.put("[");
                for value in items {
                    self.line(depth + 1);
                    self.nix(value, depth + 1, secret);
                }
                self.line(depth);
                self.put("]");
            }
        }
    }

    fn plist(&mut self, value: &Value, depth: usize, secret: bool) {
        self.line(depth);
        match value {
            Value::Text(after, second) => {
                let text = self.next(secret);
                write!(self.text, "<string>{text}{after}").unwrap();
                if *second {
                    write!(self.text, "\n{text}").unwrap();
                }
                self.put("</string>");
            }
            Value::Map(items) => {
                self.put("<dict>");
                for (name, value) in items {
                    self.line(depth + 1);
                    write!(self.text, "<key>{name}</key>").unwrap();
                    self.plist(value, depth + 1, secret || is_sensitive(name));
                }
                self.line(depth);
                self.put("</dict>");
            }
            Value::Named(name, apart, value) => {
                self.put("<dict>");
                for (field, value) in fields(name, *apart, value) {
                    self.line(depth + 1);
                    write!(self.text, "<key>{field}</key>").unwrap();
                    match value {
                        Field::Plain(text) => {
                            self.line(depth + 1);
                            write!(self.text, "<string>{text}</string>").unwrap();
                        }
                        Field::Value(value) => {
                            self.plist(value, depth + 1, secret || is_sensitive(name));
                        }
                    }
                }
                self.line(depth);
                self.put("</dict>");
            }
            Value::List(items) => {
                self.put("<array>");
                for value in items {
                    self.plist(value, depth + 1, secret);
                }
                self.line(depth);
                self.put("</array>");
            }
        }
    }

    fn xml(&mut self, items: &[(&'static str, Value)], depth: usize, secret: bool) {
        for (name, value) in items {
            let secret = secret || is_sensitive(name);
            self.line(depth);
            write!(self.text, "<{name}>").unwrap();
            match value {
                Value::Text(after, second) => {
                    let text = self.next(secret);
                    write!(self.text, "{text}{after}").unwrap();
                    if *second {
                        write!(self.text, "\n{text}\n").unwrap();
                    }
                }
                Value::Map(items) => {
                    self.xml(items, depth + 1, secret);
                    self.line(depth);
                }
                Value::Named(name, _, value) => {
                    self.line(depth + 1);
                    write!(self.text, "<property name=\"{name}\">").unwrap();
                    let secret = secret || is_sensitive(name);
                    self.xml(&[("value", (**value).clone())], depth + 2, secret);
                    self.line(depth + 1);
                    self.put("</property>");
                    self.line(depth);
                }
                Value::List(items) => {
                    for value in items {
                        self.xml(&[("item", value.clone())], depth + 1, secret);
                    }
                    self.line(depth);
                }
            }
            write!(self.text, "</{name}>").unwrap();
        }
    }

    /// Blocks like those of nginx, which have no `=` or `:`.
    fn blocks(&mut self, items: &[(&'static str, Value)], depth: usize, secret: bool) {
        for (name, value) in items {
            let secret = secret || is_sensitive(name);
            self.line(depth);
            self.put(name);
            let nested: Vec<_> = match value {
                Value::Text(after, second) => {
                    self.put(" ");
                    self.quoted((after, *second), "\n", secret);
                    self.put(";");
                    continue;
                }
                Value::Map(items) => items.clone(),
                Value::List(items) => items.iter().map(|value| ("item", value.clone())).collect(),
                Value::Named(name, _, value) => vec![(*name, (**value).clone())],
            };
            if self.style.bracket_below {
                self.line(depth);
            } else {
                self.put(" ");
            }
            self.put("{");
            self.blocks(&nested, depth + 1, secret);
            self.line(depth);
            self.put("}");
        }
    }
}

impl Writer<'_> {
    /// Variables, arrays, and files that the script writes.
    fn shell(&mut self, items: &[(&'static str, Value)], secret: bool) {
        for (name, value) in items {
            let secret = secret || is_sensitive(name);
            self.line(0);
            match value {
                Value::Text(after, second) => {
                    write!(self.text, "export {name}=").unwrap();
                    self.long((after, *second), secret);
                }
                Value::List(items) => {
                    write!(self.text, "{name}=(").unwrap();
                    for (at, value) in items.iter().enumerate() {
                        self.line(1);
                        match value {
                            Value::Text(after, second) => self.long((after, *second), secret),
                            _ => write!(self.text, "{at}").unwrap(),
                        }
                    }
                    self.line(0);
                    self.put(")");
                }
                Value::Named(inner, _, value) => {
                    write!(self.text, "run --{name} --{inner} \\").unwrap();
                    self.line(1);
                    let secret = secret || is_sensitive(inner);
                    match &**value {
                        Value::Text(after, second) => self.long((after, *second), secret),
                        _ => self.put("x"),
                    }
                }
                Value::Map(items) => {
                    write!(self.text, "cat >/run/{name} <<'EOF'").unwrap();
                    for (name, _) in items {
                        self.line(0);
                        let text = self.next(secret || is_sensitive(name));
                        write!(self.text, "{name}={text}").unwrap();
                    }
                    self.line(0);
                    self.put("EOF");
                }
            }
        }
    }
}

fn shown(text: &str) -> String {
    redact("app.conf", &split_lines(text)).join("\n")
}

/// Compares two files of systems without any other store paths.
fn compare_bytes(old: &[u8], new: &[u8]) -> Option<FileChange> {
    compare_in((&[], &[]), old, new)
}

fn compare_in(
    (old_closure, new_closure): (&[StorePath], &[StorePath]),
    old: &[u8],
    new: &[u8],
) -> Option<FileChange> {
    let system = |hash: &str, closure: &[StorePath]| {
        let root = StorePath::parse(&format!("/nix/store/{}-s", hash.repeat(32))).unwrap();
        System {
            root: root.clone(),
            packages: BTreeSet::new(),
            user_packages: BTreeSet::new(),
            closure: closure.iter().cloned().chain([root]).collect(),
        }
    };
    let (old_system, new_system) = (system("8", old_closure), system("9", new_closure));
    let systems = Systems::new(&old_system, &new_system);
    let file = |bytes: &[u8]| Entry::File {
        bytes: bytes.to_vec(),
        executable: false,
    };
    compare_entries(
        "app.conf",
        (&systems.old, &file(old)),
        (&systems.new, &file(new)),
    )
}

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn nothing_under_a_sensitive_name_is_shown(
        document in document(DISTRACTIONS, true),
        style in style(FORMATS, &["  ", "\t", ""]),
    ) {
        let text = write_document(&style, &document);
        let shown = shown(&text);
        prop_assert!(!shown.contains("leak"), "{text}\n=== shown as\n{shown}");
    }

    /// A comment can hold a bracket or a quote that means nothing.
    #[test]
    fn a_comment_inside_a_secret_changes_nothing(
        document in document(DISTRACTIONS, false),
        style in style(COMMENTED_FORMATS, &["  ", ""]),
        at in any::<Index>(),
        comment in select(vec!["# it's }", "  # ) \"", "# ]"]),
    ) {
        let style = Style { comment: "", ..style };
        let text = write_document(&style, &document);
        let mut lines: Vec<&str> = text.lines().collect();
        lines.insert(at.index(lines.len()), comment);
        let text = lines.join("\n");
        let shown = shown(&text);
        prop_assert!(!shown.contains("leak"), "{text}\n=== shown as\n{shown}");
    }

    #[test]
    fn a_file_that_ends_too_early_hides_as_much(
        document in document(DISTRACTIONS, true),
        style in style(FORMATS, &["  ", ""]),
        end in any::<Index>(),
    ) {
        let text = write_document(&style, &document);
        let text = &text[..end.index(text.len())];
        let shown = shown(text);
        prop_assert!(!shown.contains("leak"), "{text}\n=== shown as\n{shown}");
    }

    /// Hiding every line would pass the tests above.
    #[test]
    fn everything_else_stays_readable(
        document in document(&[""], false),
        style in style(FORMATS_WITH_LINES, &["  "]),
    ) {
        let style = Style { flow: false, ..style };
        let text = write_document(&style, &document);
        let shown = shown(&text);
        for word in text.split(|c: char| !c.is_ascii_alphanumeric()) {
            if word.starts_with("shown") {
                prop_assert!(shown.contains(word), "{word} in {text}\n=== shown as\n{shown}");
            }
        }
    }

    #[test]
    fn files_that_differ_are_never_called_the_same(
        old in vec(any::<u8>(), 0..200),
        new in vec(any::<u8>(), 0..200),
    ) {
        prop_assert_eq!(compare_bytes(&old, &new).is_none(), old == new);
        prop_assert_eq!(compare_bytes(&old, &old), None);
    }

    #[test]
    fn text_that_differs_is_never_called_the_same(
        old in "[\\[{}\\]\"\\\\,:<>/a='\r\n -]{0,300}",
        new in "[\\[{}\\]\"\\\\,:<>/a='\r\n -]{0,300}",
    ) {
        let change = compare_bytes(old.as_bytes(), new.as_bytes());
        prop_assert_eq!(change.is_none(), old == new);
    }

    /// Text that is almost a document, which is where a parser goes wrong.
    #[test]
    fn a_damaged_file_is_compared(
        document in document(DISTRACTIONS, true),
        style in style(FORMATS, &["  ", ""]),
        at in any::<Index>(),
        damage in any::<char>(),
    ) {
        let old = write_document(&style, &document);
        let mut new = old.clone();
        new.insert(at.index(old.len()), damage);
        prop_assert!(compare_bytes(old.as_bytes(), new.as_bytes()).is_some());
    }
}

#[test]
fn the_same_bytes_are_never_a_change() {
    // The first system is at this path, and the second one does not have it.
    let path = format!("/nix/store/{}-s", "8".repeat(32));
    for end in [&b""[..], b"\xff"] {
        let bytes = [path.as_bytes(), end].concat();
        assert_eq!(compare_bytes(&bytes, &bytes), None);
    }
}
