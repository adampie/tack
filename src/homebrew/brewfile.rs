//! Reads the Brewfile that nix-darwin writes. A Brewfile is a Ruby program, and `homebrew.extraConfig`
//! can put anything in it, so a line that is not a plain entry is an error and is never run.

use std::collections::BTreeMap;

/// The options that nix-darwin can write and that do not change which packages Homebrew installs.
const KNOWN_OPTIONS: &[&str] = &[
    "args",
    "conflicts_with",
    "force_auto_update",
    "greedy",
    "id",
    "link",
    "postinstall",
    "restart_service",
    "start_service",
    "trusted",
];

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Brewfile {
    pub taps: Vec<String>,
    pub formulae: Vec<String>,
    pub casks: Vec<Cask>,
    pub apps: Vec<App>,
    /// How many entries there are of each other kind, such as `vscode`.
    pub others: BTreeMap<String, usize>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Cask {
    pub name: String,
    pub greedy: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct App {
    pub name: String,
    pub id: u64,
}

#[derive(Debug, PartialEq, Eq)]
enum Value {
    Text(String),
    Word(String),
    Nested,
}

impl Brewfile {
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut brewfile = Self::default();
        for (number, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            brewfile.add(line).ok_or_else(|| {
                format!(
                    "line {} of its Brewfile is not a plain entry, and tack does not run it as code",
                    number + 1
                )
            })?;
        }
        Ok(brewfile)
    }

    fn add(&mut self, line: &str) -> Option<()> {
        let (kind, rest) = line.split_once(' ')?;
        if kind == "cask_args" {
            Reader(rest).options()?;
            return Some(());
        }
        let mut reader = Reader(rest);
        let Value::Text(name) = reader.value()? else {
            return None;
        };
        reader.space();
        if kind == "tap" && reader.0.starts_with(',') {
            // The address to clone from can come before the options.
            let mut address = Reader(&reader.0[1..]);
            if let Some(Value::Text(_)) = address.value() {
                reader = address;
            }
        }
        reader.space();
        let options = match reader.0 {
            "" => BTreeMap::new(),
            rest => Reader(rest.strip_prefix(',')?).options()?,
        };
        let known = options.keys().all(|name| KNOWN_OPTIONS.contains(name));
        match kind {
            "tap" if known => self.taps.push(tap_name(&name)),
            "brew" if known => self.formulae.push(full_name(&name)),
            "cask" if known => self.casks.push(Cask {
                name: full_name(&name),
                greedy: options.get("greedy") == Some(&Value::Word("true".to_owned())),
            }),
            "mas" => {
                let Value::Word(id) = options.get("id")? else {
                    return None;
                };
                let id = id.parse().ok()?;
                self.apps.push(App { name, id });
            }
            "vscode" | "go" | "cargo" | "npm" | "uv" | "krew" | "flatpak" | "winget" => {
                *self.others.entry(kind.to_owned()).or_default() += 1;
            }
            _ => return None,
        }
        Some(())
    }
}

/// Homebrew leaves out `homebrew-` at the start of the name of a tap's repository.
fn tap_name(name: &str) -> String {
    name.to_lowercase().replacen("/homebrew-", "/", 1)
}

fn full_name(name: &str) -> String {
    match name.rsplit_once('/') {
        Some((tap, package)) => format!("{}/{}", tap_name(tap), package.to_lowercase()),
        None => name.to_lowercase(),
    }
}

struct Reader<'a>(&'a str);

impl<'a> Reader<'a> {
    fn space(&mut self) {
        self.0 = self.0.trim_start();
    }

    fn take(&mut self, text: &str) -> Option<()> {
        self.space();
        self.0 = self.0.strip_prefix(text)?;
        Some(())
    }

    fn word(&mut self) -> Option<&'a str> {
        self.space();
        let is_word = |c: char| c.is_ascii_alphanumeric() || c == '_';
        let end = self.0.find(|c| !is_word(c)).unwrap_or(self.0.len());
        let (word, rest) = self.0.split_at(end);
        self.0 = rest;
        (!word.is_empty()).then_some(word)
    }

    /// `name: value, name: value` up to the end.
    fn options(mut self) -> Option<BTreeMap<&'a str, Value>> {
        let mut options = BTreeMap::new();
        loop {
            let name = self.word()?;
            self.take(":")?;
            options.insert(name, self.value()?);
            self.space();
            if self.0.is_empty() {
                return Some(options);
            }
            self.take(",")?;
        }
    }

    fn value(&mut self) -> Option<Value> {
        self.space();
        match self.0.chars().next()? {
            '"' => {
                let (text, rest) = self.0[1..].split_once('"')?;
                // Ruby would run what is in #{…}, and a backslash can hide a quote.
                if text.contains(['#', '\\']) {
                    return None;
                }
                self.0 = rest;
                Some(Value::Text(text.to_owned()))
            }
            '[' => self.list("[", "]", |reader| reader.value().map(|_| ())),
            '{' => self.list("{", "}", |reader| {
                reader.word()?;
                reader.take(":")?;
                reader.value().map(|_| ())
            }),
            ':' => {
                self.take(":")?;
                self.word().map(|word| Value::Word(word.to_owned()))
            }
            _ => {
                let word = self.word()?;
                let is_plain =
                    matches!(word, "true" | "false") || word.bytes().all(|b| b.is_ascii_digit());
                is_plain.then(|| Value::Word(word.to_owned()))
            }
        }
    }

    fn list(
        &mut self,
        open: &str,
        close: &str,
        item: impl Fn(&mut Self) -> Option<()>,
    ) -> Option<Value> {
        self.take(open)?;
        self.space();
        while !self.0.starts_with(close) {
            item(self)?;
            self.space();
            if !self.0.starts_with(close) {
                self.take(",")?;
                self.space();
            }
        }
        self.take(close)?;
        Some(Value::Nested)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_line_nix_darwin_writes_is_read() {
        let brewfile = Brewfile::parse(
            r#"# Created by `nix-darwin`'s `homebrew` module

# Taps
tap "me/homebrew-tap", "git@example.org:me/homebrew-tap.git", force_auto_update: true, trusted: true
tap "them/tools"

# Arguments for all casks
cask_args appdir: "~/Applications", require_sha: true

# Brews
brew "jq", trusted: true
brew "Me/homebrew-tap/Tool", args: ["with-x", "HEAD"], conflicts_with: [], link: :overwrite, restart_service: :changed, trusted: true

# Casks
cask "zed", greedy: true, trusted: true
cask "firefox", args: { appdir: "/Apps", no_binaries: true }

# Mac App Store apps
mas "Some, app: \u00e9", id: 12
vscode "a.b"
vscode "c.d"
"#
            .replace("\\u00e9", "é")
            .as_str(),
        )
        .unwrap();
        assert_eq!(brewfile.taps, ["me/tap", "them/tools"]);
        assert_eq!(brewfile.formulae, ["jq", "me/tap/tool"]);
        let casks: Vec<_> = brewfile
            .casks
            .iter()
            .map(|c| (&*c.name, c.greedy))
            .collect();
        assert_eq!(casks, [("zed", true), ("firefox", false)]);
        let app = App {
            name: "Some, app: é".to_owned(),
            id: 12,
        };
        assert_eq!(brewfile.apps, [app]);
        assert_eq!(brewfile.others["vscode"], 2);
    }

    #[test]
    fn a_line_that_is_code_is_an_error() {
        for line in [
            r#"brew "jq" if OS.mac?"#,
            r##"brew "#{`whoami`}""##,
            r#"cask "java" unless system "/usr/libexec/java_home --failfast""#,
            r#"brew "jq"; system "x""#,
            r#"brew "jq", pin: true"#,
            r#"brew "jq", args: [ENV["x"]]"#,
            r#"mas "App""#,
            r#"brew 'jq'"#,
            "puts 1",
            "exit",
            r#"brew "jq", "#,
        ] {
            assert!(Brewfile::parse(line).is_err(), "{line}");
        }
    }
}
