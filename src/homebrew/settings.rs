//! Reads what a nix-darwin system does to Homebrew when it is activated. This only reads files.

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

/// What nix-darwin does with packages that the configuration does not list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cleanup {
    Keep,
    /// Activation stops when there are any.
    Refuse,
    Uninstall,
    /// Also removes the settings and data of casks.
    Zap,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Settings {
    /// The folders to look for programs in, Homebrew's first.
    pub path: String,
    pub user: String,
    pub env: BTreeMap<String, String>,
    pub brewfile: PathBuf,
    pub upgrade: bool,
    pub cleanup: Cleanup,
}

/// What activates a system. nix-darwin puts its commands for Homebrew in here.
pub const SCRIPT: &str = "activate";
const START: &str = "brew bundle --file=";
/// nix-darwin prints this before it runs Homebrew.
const MARKER: &str = "Homebrew bundle...";
const CHECK_START: &str = "homebrewCleanupResult=$(";
const CHECK_END: &str = ") || homebrewCleanupExitCode=$?";

impl Settings {
    /// Returns `None` when the system does not manage Homebrew.
    pub fn read(system: &Path) -> Result<Option<Self>, String> {
        let script = system.join(SCRIPT);
        match fs::read_to_string(&script) {
            Ok(text) => Self::parse(&text),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(format!("cannot read {}: {error}", script.display())),
        }
    }

    fn parse(script: &str) -> Result<Option<Self>, String> {
        let script = script.replace("\\\n", " ");
        let commands: Vec<&str> = script
            .lines()
            .map(str::trim)
            .filter(|line| !line.starts_with('#') && line.contains(START))
            .collect();
        let (checks, installs): (Vec<&str>, Vec<&str>) = commands
            .into_iter()
            .partition(|line| line.starts_with(CHECK_START));
        let unknown = || "tack does not know the way this system runs Homebrew".to_owned();
        let mut settings = match installs.as_slice() {
            [] if checks.is_empty() && !script.contains(MARKER) => return Ok(None),
            [install] => Self::parse_command(install)?,
            _ => return Err(unknown()),
        };
        match checks.as_slice() {
            [] => {}
            [check] if settings.cleanup == Cleanup::Keep => {
                let command = check
                    .strip_prefix(CHECK_START)
                    .and_then(|check| check.strip_suffix(CHECK_END))
                    .and_then(|check| check.strip_suffix(" cleanup 2>&1"))
                    .ok_or_else(unknown)?;
                if Self::parse_command(command)?.brewfile != settings.brewfile {
                    return Err(unknown());
                }
                settings.cleanup = Cleanup::Refuse;
            }
            _ => return Err(unknown()),
        }
        Ok(Some(settings))
    }

    fn parse_command(command: &str) -> Result<Self, String> {
        let unknown =
            |word: &str| format!("tack does not know {word:?} in how this system runs Homebrew");
        let words = split_words(command)?;
        let mut words = words.iter().map(String::as_str);

        let path = words
            .next()
            .and_then(|word| word.strip_prefix("PATH="))
            .ok_or_else(|| unknown(command))?;
        let mut user = None;
        for word in words.by_ref() {
            match word {
                "sudo" | "--preserve-env=PATH" | "--set-home" => {}
                "env" => break,
                _ => match word.strip_prefix("--user=") {
                    Some(name) => user = Some(name.to_owned()),
                    None => return Err(unknown(word)),
                },
            }
        }
        let mut env = BTreeMap::new();
        for word in words.by_ref() {
            match word.split_once('=') {
                Some((name, value)) => env.insert(name.to_owned(), value.to_owned()),
                None if word == "brew" => break,
                None => return Err(unknown(word)),
            };
        }
        let mut settings = Self {
            path: path.to_owned(),
            user: user.ok_or_else(|| unknown(command))?,
            env,
            brewfile: PathBuf::new(),
            upgrade: true,
            cleanup: Cleanup::Keep,
        };
        let (mut removes, mut zaps) = (false, false);
        for word in words {
            match word {
                "bundle" | "install" => {}
                // These change what Homebrew prints, or do nothing any more.
                "--verbose" | "-v" | "--quiet" | "-q" | "--no-lock" => {}
                "--no-upgrade" => settings.upgrade = false,
                "--upgrade" => settings.upgrade = true,
                "--cleanup" | "--force-cleanup" => removes = true,
                "--zap" => zaps = true,
                _ => match word.strip_prefix("--file=") {
                    Some(file) => settings.brewfile = file.into(),
                    None => return Err(unknown(word)),
                },
            }
        }
        settings.cleanup = match (removes, zaps) {
            (true, true) => Cleanup::Zap,
            (true, false) => Cleanup::Uninstall,
            (false, false) => Cleanup::Keep,
            (false, true) => return Err(unknown("--zap")),
        };
        if !settings.brewfile.is_absolute() {
            return Err(unknown(command));
        }
        Ok(settings)
    }

    /// The program that activation runs.
    pub fn brew(&self) -> PathBuf {
        let folder = self.path.split(':').next().unwrap_or_default();
        Path::new(folder).join("brew")
    }
}

/// Splits a command the way a shell does. The only variable it accepts is `$PATH`, which it leaves.
fn split_words(command: &str) -> Result<Vec<String>, String> {
    let unknown = |c: char| format!("tack does not know {c:?} in how this system runs Homebrew");
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut quote = None;
    let mut rest = command;
    while let Some(c) = rest.chars().next() {
        let here = rest;
        rest = &rest[c.len_utf8()..];
        match (quote, c) {
            (Some(open), _) if c == open => quote = None,
            (Some('\''), _) => word.get_or_insert_default().push(c),
            (_, '$') if here.starts_with("$PATH") => word.get_or_insert_default().push(c),
            (_, '$' | '`' | '\\') => return Err(unknown(c)),
            (Some(_), _) => word.get_or_insert_default().push(c),
            (None, '\'' | '"') => {
                quote = Some(c);
                word.get_or_insert_default();
            }
            (None, _) if c.is_whitespace() => words.extend(word.take()),
            (None, '|' | '&' | ';' | '<' | '>' | '(' | ')' | '*' | '?' | '#') => {
                return Err(unknown(c));
            }
            (None, _) => word.get_or_insert_default().push(c),
        }
    }
    if let Some(open) = quote {
        return Err(unknown(open));
    }
    words.extend(word);
    Ok(words)
}

/// Homebrew's own settings files. They win over the environment, and a later one wins over an
/// earlier one.
pub fn read_env_files(
    system_file: &Path,
    prefix: &Path,
    home: &Path,
) -> Result<BTreeMap<String, String>, String> {
    let mut settings = read_env_file(system_file)?;
    let system_wins = settings
        .get("HOMEBREW_SYSTEM_ENV_TAKES_PRIORITY")
        .is_some_and(|value| !value.is_empty());
    settings.extend(read_env_file(&prefix.join("etc/homebrew/brew.env"))?);
    settings.extend(read_env_file(&home.join(".homebrew/brew.env"))?);
    if system_wins {
        settings.extend(read_env_file(system_file)?);
    }
    Ok(settings)
}

fn read_env_file(path: &Path) -> Result<BTreeMap<String, String>, String> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => return Err(format!("cannot read {}: {error}", path.display())),
    };
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("HOMEBREW_"))
        .filter_map(|line| line.split_once('='))
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const INSTALL: &str = r#"PATH="/opt/homebrew/bin:/nix/store/x-mas/bin:$PATH" sudo --preserve-env=PATH --user=me --set-home env"#;

    fn script(command: &str) -> String {
        format!(
            "# Homebrew Bundle\necho >&2 \"Homebrew bundle...\"\n\
             if [ -f \"/opt/homebrew/bin/brew\" ]; then\n  {command}\nelse\n  echo no\nfi\n"
        )
    }

    fn parse(end: &str) -> Result<Option<Settings>, String> {
        Settings::parse(&script(&format!("{INSTALL} {end}")))
    }

    #[test]
    fn what_activation_does_is_read_from_its_script() {
        let settings =
            parse("brew bundle --file='/nix/store/x-Brewfile' --zap --force-cleanup --verbose")
                .unwrap()
                .unwrap();
        assert_eq!(settings.user, "me");
        assert_eq!(settings.brew(), Path::new("/opt/homebrew/bin/brew"));
        assert_eq!(
            settings.path,
            "/opt/homebrew/bin:/nix/store/x-mas/bin:$PATH"
        );
        assert_eq!(settings.brewfile, Path::new("/nix/store/x-Brewfile"));
        assert!(settings.upgrade && settings.env.is_empty());
        assert_eq!(settings.cleanup, Cleanup::Zap);

        let settings = parse(
            "HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_X='a b' brew bundle --file='/b' --no-upgrade",
        )
        .unwrap()
        .unwrap();
        assert_eq!(settings.env["HOMEBREW_NO_AUTO_UPDATE"], "1");
        assert_eq!(settings.env["HOMEBREW_X"], "a b");
        assert!(!settings.upgrade);
        assert_eq!(settings.cleanup, Cleanup::Keep);

        let settings = parse("brew bundle --file='/b' --cleanup").unwrap().unwrap();
        assert_eq!(settings.cleanup, Cleanup::Uninstall);
    }

    #[test]
    fn a_check_for_extra_packages_is_noticed() {
        let install = format!("{INSTALL} brew bundle --file='/b' --no-upgrade");
        let check = |file| {
            format!(
                "homebrewCleanupResult=$({INSTALL} HOMEBREW_NO_AUTO_UPDATE=1 \
                 brew bundle --file='{file}' cleanup 2>&1) || homebrewCleanupExitCode=$?\n"
            )
        };
        let settings = Settings::parse(&(check("/b") + &script(&install)));
        assert_eq!(settings.unwrap().unwrap().cleanup, Cleanup::Refuse);

        assert!(Settings::parse(&(check("/other") + &script(&install))).is_err());
    }

    #[test]
    fn a_system_without_homebrew_has_no_settings() {
        assert_eq!(Settings::parse("echo hello\n"), Ok(None));
        assert_eq!(Settings::parse("# brew bundle --file=/b\n"), Ok(None));
    }

    #[test]
    fn a_command_that_tack_does_not_know_is_an_error() {
        for end in [
            "brew bundle --file='/b' --force",
            "brew bundle --file='/b' --zap",
            "brew bundle --file='/b' $(rm x)",
            "brew bundle --file='/b' && rm x",
            "brew bundle --file='/b",
            "brew bundle --file='b'",
            "brew bundle --file=\"$HOME/b\"",
            "nice brew bundle --file='/b'",
        ] {
            assert!(parse(end).is_err(), "{end}");
        }
        assert!(Settings::parse(&script("exec brew bundle --file='/b'")).is_err());
        assert!(Settings::parse(&script("brew something-new")).is_err());
    }
}
