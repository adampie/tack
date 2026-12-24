//! Finds secrets that are cut into pieces or written as escapes, so that no word on a line looks
//! random by itself.

use std::ops::Range;

use super::HIDDEN;
use super::shapes::{is_generated, oddness_of_all};

/// How short a line of a wrapped text can be.
const MIN_WIDTH: usize = 8;

/// How many escapes in a row are more than a stray one, such as systemd's `\x2d` for `-`.
const MIN_ESCAPES: usize = 8;

/// Where a piece is: the line, and the bytes in it.
type Piece = (usize, Range<usize>);

/// Hides the pieces, and leaves everything around them for the other rules to read.
pub fn hide_pieces(lines: &[String]) -> Vec<String> {
    let mut found = joined(lines);
    found.extend(wrapped(lines));
    for (at, line) in lines.iter().enumerate() {
        found.extend(escaped(line).into_iter().map(|range| (at, range)));
    }
    found.sort_by_key(|(at, range)| (*at, range.start));
    // Two rules can find the same text.
    found.dedup_by(|(at, range), (last_at, last)| {
        let is_same = at == last_at && range.start < last.end;
        if is_same {
            last.end = last.end.max(range.end);
        }
        is_same
    });
    let mut shown = lines.to_vec();
    // From the last to the first, so that the places of the others stay right.
    for (at, range) in found.into_iter().rev() {
        shown[at].replace_range(range, HIDDEN);
    }
    shown
}

fn is_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '_' | '-' | '.' | '=' | '~' | '$')
}

fn is_quote(c: char) -> bool {
    matches!(c, '"' | '\'')
}

/// The pieces of values such as `"abc" + "def"`, and of words that go on after a `\` at the end of a
/// line.
fn joined(lines: &[String]) -> Vec<Piece> {
    let mut found = Vec::new();
    let mut value: Vec<Piece> = Vec::new();
    let mut finish = |value: &mut Vec<Piece>| {
        if value.len() > 1 {
            let piece = |(at, range): &Piece| &lines[*at][range.clone()];
            let text: String = value.iter().map(piece).collect();
            if is_generated(&text) {
                found.append(value);
            }
        }
        value.clear();
    };
    for (at, line) in lines.iter().enumerate() {
        for word in words(line) {
            let goes_on = value.last().is_some_and(|(last_at, last)| {
                let last_line = &lines[*last_at];
                if *last_at == at {
                    is_join(&line[last.end..word.start], None)
                } else {
                    *last_at + 1 == at && is_join(&last_line[last.end..], Some(&line[..word.start]))
                }
            });
            if !goes_on {
                finish(&mut value);
            }
            value.push((at, word));
        }
    }
    finish(&mut value);
    found
}

/// Whether what is between two pieces joins them. `below` is what is before the second one when it is on the next line.
fn is_join(after: &str, below: Option<&str>) -> bool {
    let mut between = after
        .chars()
        .chain(below.unwrap_or_default().chars())
        .filter(|c| !c.is_whitespace());
    // Everything longer is something else, so there is no need to read it.
    let between: String = between.by_ref().take(5).collect();
    let is_quoted =
        ["\"+\"", "'+'", "\"..\"", "'..'", "\"\\\"", "'\\'"].contains(&between.as_str());
    is_quoted || (after == "\\" && below.is_some_and(|below| below.trim().is_empty()))
}

/// Where the words of a line are. The name in `id=abc` is not part of the word.
fn words(line: &str) -> impl Iterator<Item = Range<usize>> {
    let mut from = 0;
    std::iter::from_fn(move || {
        loop {
            let start = from + line[from..].find(is_word)?;
            from = end_of_word(line, start);
            let word = &line[start..from];
            // Others are what joins two words, such as `+`.
            if word.contains(|c: char| c.is_ascii_alphanumeric()) {
                let name = word.trim_end_matches('=').rfind('=');
                return Some(start + name.map_or(0, |at| at + 1)..from);
            }
        }
    })
}

fn end_of_word(line: &str, start: usize) -> usize {
    line[start..]
        .find(|c| !is_word(c))
        .map_or(line.len(), |length| start + length)
}

/// The lines of a text that was wrapped to a width, such as Base64 in YAML. Each line is one word,
/// and all but the last are equally long.
fn wrapped(lines: &[String]) -> Vec<Piece> {
    let mut found = Vec::new();
    let mut at = 0;
    while at < lines.len() {
        let Some(first) = lone_word(&lines[at]) else {
            at += 1;
            continue;
        };
        let next_words = lines[at + 1..].iter().map_while(|line| lone_word(line));
        let same = next_words
            .take_while(|word| word.len() == first.len() && word.start == first.start)
            .count();
        let start = at;
        at += same + 1;
        let word = |at: usize| lone_word(&lines[at]).map(|range| (at, range));
        let mut pieces: Vec<Piece> = (start..at).filter_map(word).collect();
        let text = |(at, range): &Piece| &lines[*at][range.clone()];
        let is_long_hex = |pieces: &[Piece]| {
            let is_hex = |piece| text(piece).bytes().all(|byte| byte.is_ascii_hexdigit());
            pieces.len() * first.len() >= 24 && pieces.iter().all(is_hex)
        };
        let is_odd = |piece: &Piece| {
            let (odd, all) = oddness_of_all(text(piece));
            odd * 10 >= all * 3
        };
        // The end of a shell script's text, such as `EOF`, can follow too, but it is a word.
        let last = lines
            .get(at)
            .and_then(|_| word(at))
            .filter(|(_, range)| range.start == first.start && range.len() < first.len());
        pieces.extend(last.filter(|last| is_odd(last)));
        let (mut odd, mut all) = (0, 0);
        for piece in &pieces {
            let sum = oddness_of_all(text(piece));
            odd += sum.0;
            all += sum.1;
        }
        let has_digits = pieces
            .iter()
            .any(|piece| text(piece).contains(|c: char| c.is_ascii_digit()));
        // How the pieces meet says nothing here, because they can be the items of a list. Those can
        // be equally long by chance, but then few of them are odd.
        let odd_pieces = pieces.iter().filter(|piece| is_odd(piece)).count();
        let is_random = odd >= 8 && odd * 20 >= all * 9 && odd_pieces * 4 >= pieces.len() * 3
            || pieces.len() > 2 && odd * 2 >= all && odd_pieces * 3 >= pieces.len() * 2;
        if pieces.len() > 1
            && first.len() >= MIN_WIDTH
            && has_digits
            && (is_random || (odd > 0 && is_long_hex(&pieces)))
        {
            found.extend(pieces);
        }
    }
    found
}

/// Where the word is in a line that has nothing else but quotes, a comma and the dash of a list.
fn lone_word(line: &str) -> Option<Range<usize>> {
    let text = line.trim_start();
    let text = text.strip_prefix("- ").unwrap_or(text);
    let text = text.strip_prefix(is_quote).unwrap_or(text);
    let start = line.len() - text.len();
    let end = end_of_word(line, start);
    let is_alone = line[end..]
        .chars()
        .all(|c| is_quote(c) || matches!(c, ',' | ' ' | '\\'));
    (end > start && is_alone).then_some(start..end)
}

/// Where a line has plain letters written as escapes, such as `\x61`, `\u0061`, `%61` or `&#97;`.
/// Nobody writes a whole word that way for people to read.
fn escaped(line: &str) -> Vec<Range<usize>> {
    let mut found = Vec::new();
    let mut at = 0;
    while let Some(start) = line[at..].find(['\\', '%', '&']).map(|length| at + length) {
        let mut end = start;
        let mut count = 0;
        while let Some(length) = plain_escape(&line[end..]) {
            end += length;
            count += 1;
        }
        if count >= MIN_ESCAPES {
            found.push(start..end);
        }
        at = end.max(start + 1);
    }
    found
}

/// How long the escape is that a text starts with, if it stands for a letter, a digit or a symbol.
fn plain_escape(text: &str) -> Option<usize> {
    let hex = |start: &str, digits: usize| {
        let code = text.strip_prefix(start)?.get(..digits)?;
        let code = u32::from_str_radix(code, 16).ok()?;
        Some((code, start.len() + digits))
    };
    let entity = || {
        let (code, _) = text.strip_prefix("&#")?.split_once(';')?;
        let number = match code.strip_prefix(['x', 'X']) {
            Some(code) => u32::from_str_radix(code, 16),
            None => code.parse(),
        };
        Some((number.ok()?, code.len() + 3))
    };
    let (code, length) = hex("\\\\x", 2)
        .or_else(|| hex("\\x", 2))
        .or_else(|| hex("\\\\u", 4))
        .or_else(|| hex("\\u", 4))
        .or_else(|| hex("%", 2))
        .or_else(entity)?;
    (0x21..0x7f).contains(&code).then_some(length)
}

#[cfg(test)]
mod tests {
    use super::super::redact;
    use super::*;

    /// Built from pieces, so that no scanner takes it for a real one.
    fn secret() -> String {
        ["q7Zp2Xv9", "Kd4Wb8Rj", "x3Nq6Tf1", "Lm5Hs0Gc"].concat()
    }

    fn redact_text(text: &str) -> String {
        let lines: Vec<String> = text.lines().map(str::to_owned).collect();
        redact("app.conf", &lines).join("\n")
    }

    #[test]
    fn a_secret_in_pieces_is_hidden() {
        let secret = secret();
        let (a, b) = secret.split_at(9);
        let (b, c) = b.split_at(9);
        for text in [
            format!("id = \"{a}\" + \"{b}\" + \"{c}\"\nport = 1"),
            format!("id = '{a}' .. '{b}' .. '{c}'\nport = 1"),
            format!("id = \"{a}\"\n  + \"{b}\"\n  + \"{c}\"\nport = 1"),
            format!("id = \"{a}\" +\n  \"{b}\" +\n  \"{c}\"\nport = 1"),
            format!("id={a}\\\n{b}\\\n{c}\nport = 1"),
            format!("id: >\n  {a}\n  {b}\n  {c}\nport: 1"),
            format!("[\n  \"{a}\",\n  \"{b}\",\n  \"{c}\"\n]\nport"),
        ] {
            let shown = redact_text(&text);
            for piece in [a, b, c] {
                assert!(!shown.contains(piece), "{text}\n{shown}");
            }
            assert!(shown.contains("port"), "{shown}");
        }
    }

    #[test]
    fn an_escaped_secret_is_hidden() {
        type Escape = fn(u8) -> String;
        let escapes: [Escape; 5] = [
            |byte| format!("\\x{byte:02x}"),
            |byte| format!("\\u{byte:04x}"),
            |byte| format!("%{byte:02X}"),
            |byte| format!("&#{byte};"),
            |byte| format!("&#x{byte:x};"),
        ];
        for escape in escapes {
            let text: String = secret().bytes().map(escape).collect();
            assert_eq!(
                redact_text(&format!("id = \"{text}\"")),
                format!("id = \"{HIDDEN}\"")
            );
        }
    }

    #[test]
    fn ordinary_text_in_pieces_is_shown() {
        for text in [
            "x = \"hello \" + \"world\"\ny = \"configuration\" + \"directory\"",
            "exec /bin/server\\\n  --verbose \\\n  --listen 127.0.0.1",
            "packages:\n  - networkmanager\n  - gnome-terminal\n  - gnome-calendar",
            "[\n  \"x86_64-linux\",\n  \"i686-windows\",\n  \"armv7l-linux\"\n]",
            "[\n  libcxml,\n  libdcp,\n  pnpm_12,\n  fetchPnpmDeps,\n  pnpmConfigHook,\n]",
            "cat <<EOF\nhello\nEOF\necho done",
            "What=dev-disk-by\\x2dlabel-my\\x2droot.device",
            "title = \"\\u65e5\\u672c\\u8a9e\\u65e5\\u672c\\u8a9e\\u65e5\\u672c\\u8a9e\"",
            "url = https://example.org/a%20b%2Fc%3Fd",
            "é\\é%é&é\"é + \"é\n\"é\" + \"é\"\\",
        ] {
            assert_eq!(redact_text(text), text);
        }
    }
}
