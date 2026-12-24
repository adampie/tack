//! Checks what must hold for any file, with made-up files in the formats that Nix configs use.

use std::fmt::Write;

use proptest::collection::vec;
use proptest::prelude::*;
use proptest::sample::{Index, select};

use super::*;

/// A document without a format. Values get their text when they are written: `leak1` under a
/// sensitive name, and `shown1` anywhere else.
#[derive(Clone, Debug)]
enum Value {
    /// What follows the text on its first line, and whether there is a second line.
    Text(&'static str, bool),
    Map(Vec<(&'static str, Value)>),
    List(Vec<Value>),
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
            vec(inner, 1..4).prop_map(Value::List),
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
];
/// The formats where every value has a line of its own. On a shared line, a secret hides the rest.
const FORMATS_WITH_LINES: &[Format] = &[
    Format::Json,
    Format::Yaml,
    Format::Nix,
    Format::Plist,
    Format::Xml,
    Format::Blocks,
];

fn style(
    formats: &'static [Format],
    indents: &'static [&'static str],
) -> impl Strategy<Value = Style> {
    let after_name = select(vec!["", " # note", " &anchor", " !tag"]);
    (
        select(formats),
        select(indents),
        any::<bool>(),
        after_name,
        any::<bool>(),
    )
        .prop_map(
            |(format, indent, bracket_below, after_name, flat_lists)| Style {
                format,
                indent,
                bracket_below,
                after_name,
                flat_lists,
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
    }
    writer.text.push('\n');
    writer.text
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
        }
    }

    fn yaml_map(&mut self, items: &[(&'static str, Value)], depth: usize, secret: bool) {
        for (name, value) in items {
            self.yaml_line(depth);
            self.put(name);
            self.put(":");
            let flat = self.style.flat_lists && matches!(value, Value::List(_));
            let deeper = depth + usize::from(!flat);
            self.yaml(value, deeper, secret || is_sensitive(name));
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
            Value::Map(items) => {
                self.put(self.style.after_name);
                self.yaml_map(items, depth, secret);
            }
            Value::List(items) => {
                self.put(self.style.after_name);
                for value in items {
                    self.yaml_line(depth);
                    self.put("-");
                    self.yaml(value, depth + 1, secret);
                }
            }
        }
    }

    fn toml_table(&mut self, path: &str, items: &[(&'static str, Value)], secret: bool) {
        // Plain values come first, because everything after a header belongs to that table.
        for (name, value) in items {
            if !matches!(value, Value::Map(_)) {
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
        }
    }

    fn toml(&mut self, value: &Value, depth: usize, secret: bool) {
        match value {
            Value::Text(after, second) => self.quoted((after, *second), "\\n", secret),
            Value::Map(items) => {
                self.put("{ ");
                for (at, (name, value)) in items.iter().enumerate() {
                    self.put(if at > 0 { ", " } else { "" });
                    write!(self.text, "{name} = ").unwrap();
                    self.toml(value, depth, secret || is_sensitive(name));
                }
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

fn shown(text: &str) -> String {
    redact("app.conf", &split_lines(text)).join("\n")
}

/// Both sides of a comparison between systems without any store paths.
fn compare_bytes(old: &[u8], new: &[u8]) -> Option<FileChange> {
    let root = |hash: &str| StorePath::parse(&format!("/nix/store/{}-s", hash.repeat(32))).unwrap();
    let system = |hash| System {
        root: root(hash),
        packages: BTreeSet::new(),
        user_packages: BTreeSet::new(),
        closure: BTreeSet::from([root(hash)]),
    };
    let (old_system, new_system) = (system("0"), system("1"));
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
