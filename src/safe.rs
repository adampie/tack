//! Makes text from outside tack safe to print: names, paths, and what Nix says. It hides what looks
//! like a secret, and escapes characters that could hide or fake a line of the plan.
//!
//! The lines inside files go through `redact` instead, which knows more about the formats of files.

use std::ops::Range;
use std::path::Path;

use crate::redact::{hide_shapes, redact};

#[cfg(test)]
mod properties;

const HIDDEN: &str = "(sensitive value)";

/// The settings in the URL of a flake that never hold a secret. Any other could, such as `sig`.
const PUBLIC_SETTINGS: &[&str] = &[
    "allRefs",
    "dir",
    "dirtyRev",
    "dirtyShortRev",
    "exportIgnore",
    "host",
    "lastModified",
    "lastModifiedDate",
    "lfs",
    "name",
    "narHash",
    "ref",
    "rev",
    "revCount",
    "shallow",
    "submodules",
    "type",
    "unpack",
    "verifyCommit",
];

/// Escapes the characters that a terminal acts on or does not show, so that text cannot erase a
/// line, start one, or change the order in which another is read.
pub fn escape(text: &str) -> String {
    let mut escaped = String::new();
    for c in text.chars() {
        if c != '\t' && is_unsafe(c) {
            escaped.extend(c.escape_default());
        } else {
            escaped.push(c);
        }
    }
    escaped
}

fn is_unsafe(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{ad}'
                | '\u{61c}'
                | '\u{180e}'
                | '\u{200b}'
                // Left out: the joiners at 200C and 200D, which some languages and emoji need.
                | '\u{200e}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{feff}'
                | '\u{fff9}'..='\u{fffb}'
                | '\u{e0000}'..='\u{e007f}'
        )
}

/// A path for one of tack's messages.
pub fn path(path: &Path) -> String {
    escape(&path.display().to_string()).replace('\t', "\\t")
}

/// The name or version of a package, or both, in quotes.
pub fn package(text: &str) -> String {
    // Packages are often named after the Git revision they were made from.
    quoted(&hide_name(text, &revisions(text)))
}

/// The version of a package, in quotes. A secret can start in the name and go on in the version.
pub fn version(name: &str, version: &str) -> String {
    let full_name = format!("{name}-{version}");
    let hidden = hide_name(&full_name, &revisions(&full_name));
    match hidden.strip_prefix(name) {
        Some(rest) if rest.starts_with('-') => quoted(&rest[1..]),
        _ if hide_name(name, &revisions(name)) == name => quoted(HIDDEN),
        // The name has a secret of its own.
        _ => package(version),
    }
}

/// The path of a file or a folder, in quotes.
pub fn file(name: &str) -> String {
    quoted(&hide_name(name, &store_hashes(name)))
}

/// Where the link called `name` goes to, in quotes. A link can hold any text, not only a path.
pub fn link_target(name: &str, target: &str) -> String {
    let setting = format!("{} = {target}", name.rsplit('/').next().unwrap_or(name));
    let is_text = !target.contains('/') && !matches!(target, "." | "..");
    if is_text && redact("", std::slice::from_ref(&setting)) != [setting] {
        return quoted(HIDDEN);
    }
    file(target)
}

fn quoted(text: &str) -> String {
    escape(&format!("{text:?}"))
}

/// Hides what looks like a secret in a name. A sensitive word in one is usually harmless, as in
/// `libsecret`, unless a value is assigned to it.
fn hide_name(name: &str, public: &[Range<usize>]) -> String {
    keep(name, public, |name| {
        let name = if name.contains('=') {
            redact("", &[name.to_owned()]).concat()
        } else {
            name.to_owned()
        };
        hide_shapes(&name)
    })
}

/// A message of tack or Nix, which can have several lines. These must stay useful to someone who has
/// to fix what is wrong, so they are hidden less than files are.
pub fn message(text: &str) -> String {
    let lines: Vec<String> = text.lines().map(message_line).collect();
    lines.join("\n")
}

fn message_line(line: &str) -> String {
    let mut public = store_hashes(line);
    public.extend(content_hashes(line));
    public.extend(locked_revisions(line));
    public.sort_by_key(|range| range.start);
    let hidden = keep(line, &public, |line| {
        if is_quoted_code(line) {
            return redact("", &[line.to_owned()]).concat();
        }
        hide_shapes(&hide_assigned(line))
    });
    escape(&hidden)
}

/// Whether Nix shows this line from a file, as in `  12| password = "x";`, or from the log of a
/// build, as in `  > password: x`.
fn is_quoted_code(line: &str) -> bool {
    let text = line.trim_start();
    text.starts_with('>')
        || text
            .trim_start_matches(|c: char| c.is_ascii_digit())
            .starts_with('|')
}

/// Hides what a message assigns to a sensitive name, and the settings in URLs.
fn hide_assigned(line: &str) -> String {
    let mut shown = String::new();
    let mut rest = line;
    while !rest.is_empty() {
        let start = rest.len() - rest.trim_start().len();
        shown.push_str(&rest[..start]);
        rest = &rest[start..];
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        let word = &rest[..end];
        match word.split_once('?') {
            Some((url, settings)) if url.contains(':') && settings.contains('=') => {
                shown.push_str(&format!("{url}?{}", hide_settings(settings)));
            }
            _ if word.contains('=') && redact("", &[word.to_owned()]) != [word] => {
                // The value can have spaces.
                return shown + &redact("", &[rest.to_owned()]).concat();
            }
            _ => shown.push_str(word),
        }
        rest = &rest[end..];
    }
    shown
}

fn hide_settings(settings: &str) -> String {
    let hide = |setting: &str| {
        let Some((name, value)) = setting.split_once('=') else {
            return setting.to_owned();
        };
        if PUBLIC_SETTINGS.contains(&name) {
            return setting.to_owned();
        }
        // What closes the URL in a sentence is not part of the value.
        let is_end = |c: char| matches!(c, '\'' | '"' | '`' | ')' | ',' | ':' | '.' | '’' | '”');
        format!(
            "{name}={HIDDEN}{}",
            &value[value.trim_end_matches(is_end).len()..]
        )
    };
    settings.split('&').map(hide).collect::<Vec<_>>().join("&")
}

/// Changes a text except for the given parts of it, which look like secrets and are not.
fn keep(text: &str, public: &[Range<usize>], change: impl Fn(&str) -> String) -> String {
    // Characters for private use stand in for them.
    let stand_in = |index: usize| char::from_u32(0xf_0000 + u32::try_from(index).ok()?);
    let is_stand_in = |c: char| ('\u{f0000}'..='\u{ffffd}').contains(&c);
    if text.contains(is_stand_in) || public.len() > 0xffff {
        return change(text);
    }
    let mut kept = Vec::new();
    let mut changed = String::new();
    let mut end = 0;
    for (index, range) in public.iter().enumerate() {
        if let Some(c) = stand_in(index).filter(|_| range.start >= end) {
            changed.push_str(&text[end..range.start]);
            changed.push(c);
            kept.push((c, &text[range.clone()]));
            end = range.end;
        }
    }
    changed.push_str(&text[end..]);
    let mut shown = String::new();
    for c in change(&changed).chars() {
        match kept.binary_search_by_key(&c, |(stand_in, _)| *stand_in) {
            Ok(at) => shown.push_str(kept[at].1),
            Err(_) => shown.push(c),
        }
    }
    shown
}

/// The hashes in store paths, as in `/nix/store/<hash>-hello`.
fn store_hashes(text: &str) -> Vec<Range<usize>> {
    let is_hash = |c: char| c.is_ascii_digit() || c.is_ascii_lowercase();
    runs_after(text, "/store/", is_hash, &[32])
        .into_iter()
        .filter(|range| text[range.end..].starts_with('-'))
        .collect()
}

/// The hashes that Nix gives for what it downloads, such as `sha256-<hash>=`.
fn content_hashes(text: &str) -> Vec<Range<usize>> {
    let is_base64 = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '%');
    let is_base32 = |c: char| c.is_ascii_alphanumeric();
    let mut hashes = Vec::new();
    for (start, length) in [("sha1-", 27), ("sha256-", 43), ("sha512-", 86)] {
        let is_full = |range: &Range<usize>| {
            // In a URL, `+` is `%2B`, and `=` at the end is `%3D`.
            let hash = text[range.clone()].replace("%3D", "");
            hash.len() == length + 2 * hash.matches('%').count()
        };
        let found = runs_after(text, start, is_base64, &[]);
        hashes.extend(found.into_iter().filter(is_full));
    }
    hashes.extend(runs_after(text, "sha256:", is_base32, &[52, 64]));
    hashes
}

/// The Git revisions in the URLs of flakes, such as `github:NixOS/nixpkgs/<revision>`.
fn locked_revisions(text: &str) -> Vec<Range<usize>> {
    let is_named = |range: &Range<usize>| {
        let before = &text[..range.start];
        let is_outside = |c: char| c.is_whitespace() || matches!(c, '\'' | '"');
        let word = before.rsplit(is_outside).next().unwrap_or(before);
        let is_hosted = ["github:", "gitlab:", "sourcehut:"]
            .iter()
            .any(|host| word.starts_with(host) && word.matches('/').count() >= 2);
        ["rev=", "/archive/"].iter().any(|end| word.ends_with(end))
            || (is_hosted && word.ends_with('/') && !word.contains('?'))
    };
    revisions(text).into_iter().filter(is_named).collect()
}

/// Everything that has the length and digits of a Git revision.
fn revisions(text: &str) -> Vec<Range<usize>> {
    let is_digit = |c: char| c.is_ascii_digit() || ('a'..='f').contains(&c);
    let mut found = Vec::new();
    let mut from = 0;
    while let Some(at) = text[from..].find(|c: char| c.is_ascii_alphanumeric()) {
        let start = from + at;
        let rest = &text[start..];
        let length = rest
            .find(|c: char| !c.is_ascii_alphanumeric())
            .unwrap_or(rest.len());
        if length == 40 && rest[..length].chars().all(is_digit) {
            found.push(start..start + length);
        }
        from = start + length;
    }
    found
}

/// The runs of some characters that directly follow `before`, if they have one of the lengths.
fn runs_after(
    text: &str,
    before: &str,
    is_part: impl Fn(char) -> bool,
    lengths: &[usize],
) -> Vec<Range<usize>> {
    text.match_indices(before)
        .map(|(at, _)| {
            let start = at + before.len();
            let rest = &text[start..];
            start..start + rest.find(|c| !is_part(c)).unwrap_or(rest.len())
        })
        .filter(|range| lengths.is_empty() || lengths.contains(&range.len()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "ij4235n956a0iq28wy9snnid1jv54z0n";
    const REVISION: &str = "3ce51765a1e69f25590e2831fc5f7f289ba55da2";

    #[test]
    fn secrets_in_messages_are_hidden() {
        for line in [
            "  'git+file:///x?access_token=hunter2&ref=main' (2026-12-24)",
            "error: Failed to fetch git repository 'https://bob:hunter2@example.org/x.git'",
            "error: cannot download 'https://example.org/a?sv=1&sig=ab%2Bhunter2%3D'",
            "error: API_KEY=\"hunter2 hunter2\" does not work",
            "        2|   password = \"hunter2\";",
            "       > db password: hunter2",
        ] {
            let shown = message(line);
            assert!(!shown.contains("hunter2"), "{shown}");
            assert!(shown.contains(HIDDEN), "{shown}");
        }
        assert_eq!(
            message("'git+https://a/b?token=hunter2&ref=main'"),
            "'git+https://a/b?token=(sensitive value)&ref=main'"
        );
    }

    #[test]
    fn messages_keep_what_helps_to_fix_a_problem() {
        for line in [
            format!("error: hash mismatch in '/nix/store/{HASH}-secrets.drv':"),
            "  got:    sha256-YWNIHXWjAmJWjccwfeIYLyHBrdvX8SKlo++T8YwPC90=".to_owned(),
            format!(
                "  'github:NixOS/nixpkgs/{REVISION}?narHash=sha256-YWNIHXWjAmJWjccwfeIYLyHBrdvX8SKlo%2B%2BT8YwPC90%3D' (2026-12-24)"
            ),
            format!("  'git+ssh://git@example.org/x?ref=main&rev={REVISION}'"),
            "error: attribute 'password' missing".to_owned(),
            // The space is one that has more than one byte.
            format!("\u{a0}github:NixOS/nixpkgs/{REVISION}"),
            "- Set users.users.a.hashedPassword or users.users.a.passwordFile.".to_owned(),
            "error: path '/etc/nixos/secrets/tokens.nix' does not exist".to_owned(),
        ] {
            assert_eq!(message(&line), line);
        }
    }

    #[test]
    fn names_stay_readable() {
        for name in [
            "libsecret",
            "gnome-keyring",
            "perl5.40.0-Function-Parameters",
            "xf86-video-nouveau-3ee7cbca8f9144a3bb5be7f71ce70558f548d268",
        ] {
            assert_eq!(package(name), format!("{name:?}"));
        }
        assert_eq!(version("secrets", "1.0"), "\"1.0\"");
        assert_eq!(
            version("perl5.40.0-Function-Parameters", "2.002004"),
            "\"2.002004\""
        );
        assert_eq!(version("a", REVISION), format!("{REVISION:?}"));
        for name in [
            "etc/ssh/ssh_known_hosts",
            "secrets.yaml",
            "etc/pki/tls/certs/ca-bundle.crt",
            "etc/systemd/system/getty@tty1.service",
        ] {
            assert_eq!(file(name), format!("{name:?}"));
        }
        let path = format!("/nix/store/{HASH}-hello-1.0/bin/hello");
        assert_eq!(link_target("bin/hello", &path), format!("{path:?}"));
        assert_eq!(link_target("etc/token", "../run/x"), "\"../run/x\"");
        assert_eq!(link_target("etc/localtime", "UTC"), "\"UTC\"");
    }

    #[test]
    fn secrets_in_names_are_hidden() {
        let token = "k3J9xQ2mZ8vB4nL7tR1wY6pD5sF0";
        for shown in [
            package(&format!("app-{token}")),
            version("app", &format!("{token}-1")),
            file(&format!("etc/{token}/x")),
            link_target("a", &format!("/srv/{token}")),
        ] {
            assert!(!shown.contains("mZ8vB4nL7"), "{shown}");
        }
        assert_eq!(
            file("etc/password=hunter2"),
            "\"etc/password=(sensitive value)\""
        );
        assert_eq!(link_target("etc/token", "hunter2"), quoted(HIDDEN));
        assert_eq!(
            link_target("a", "https://a:hunter2@b/"),
            "\"https://a:(sensitive value)@b/\""
        );
    }

    #[test]
    fn characters_that_change_the_terminal_are_escaped() {
        assert_eq!(escape("a\tb é 👩‍👧"), "a\tb é 👩‍👧");
        assert_eq!(escape("a\x1b[2K\r\u{9b}1A"), "a\\u{1b}[2K\\r\\u{9b}1A");
        assert_eq!(escape("\u{202e}dda ot 0"), "\\u{202e}dda ot 0");
        assert_eq!(path(Path::new("a\nPlan: 0 to add")), "a\\nPlan: 0 to add");
        assert_eq!(message("a\x1bb\nc"), "a\\u{1b}b\nc");
    }
}
