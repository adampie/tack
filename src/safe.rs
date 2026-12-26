//! Makes text from outside tack safe to print: names, paths, lines of files, and what Nix says. It
//! escapes characters that could hide or fake a line of the plan.

use std::path::Path;

#[cfg(test)]
mod properties;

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

/// A name, a version or the target of a link, in quotes.
pub fn quoted(text: &str) -> String {
    escape(&format!("{text:?}"))
}

/// A message of tack or Nix, which can have several lines.
pub fn message(text: &str) -> String {
    text.lines().map(escape).collect::<Vec<_>>().join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn characters_that_change_the_terminal_are_escaped() {
        assert_eq!(escape("a\tb é 👩‍👧"), "a\tb é 👩‍👧");
        assert_eq!(escape("a\x1b[2K\r\u{9b}1A"), "a\\u{1b}[2K\\r\\u{9b}1A");
        assert_eq!(escape("\u{202e}dda ot 0"), "\\u{202e}dda ot 0");
        assert_eq!(path(Path::new("a\nPlan: 0 to add")), "a\\nPlan: 0 to add");
        assert_eq!(message("a\x1bb\nc"), "a\\u{1b}b\nc");
    }
}
