//! Follows brackets, quotes and tags over the lines of a text, to know where a value ends.

/// The quotes that can hold more than one line, the longest first.
const QUOTES: [&str; 5] = [r#"""""#, "'''", "\"", "'", "`"];
/// What ends a comment that starts with `/*`. It is followed like a quote.
const COMMENT_END: &str = "*/";

/// Where a text is inside brackets and quotes.
#[derive(Default)]
pub struct Nesting {
    pub brackets: usize,
    /// The quote that is still open.
    pub quote: Option<&'static str>,
}

impl Nesting {
    pub fn is_open(&self) -> bool {
        self.brackets > 0 || self.quote.is_some()
    }

    /// Reads on from where the last text ended. Brackets inside quotes do not count.
    pub fn read(&mut self, text: &str) {
        let mut rest = text;
        let mut last = ' ';
        // The last character that is not a space.
        let mut last_sign = '=';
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
            } else if last.is_whitespace() && (rest.starts_with("# ") || rest.starts_with("// ")) {
                return;
            } else if last.is_whitespace() && rest.starts_with("/*") {
                self.quote = Some(COMMENT_END);
                length = 2;
            } else {
                // An apostrophe is more often part of a word, as in "don't".
                let quote = QUOTES
                    .into_iter()
                    .find(|quote| rest.starts_with(quote))
                    .filter(|_| c == '"' || !last.is_alphanumeric())
                    // In a text, a backtick is more often around a word, or the start of `this'.
                    .filter(|_| c != '`' || "=(:,[+".contains(last_sign));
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
            if !c.is_whitespace() {
                last_sign = c;
            }
            rest = &rest[length..];
        }
    }
}

/// The names of the XML tags that are still open.
#[derive(Default)]
pub struct Tags(pub Vec<String>);

impl Tags {
    /// Reads on from where the last text ended. A tag can go on after the text, so it counts as soon
    /// as it starts.
    pub fn read(&mut self, text: &str) {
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
    pub fn are_all_closed_by(&self, line: &str) -> bool {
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

/// Leaves out the end of a string that started on an earlier line, as in `last words", key = "`.
/// Its quote would make the others on the line pair up wrongly.
pub fn skip_end_of_string(text: &str) -> &str {
    let is_text = |at: usize| {
        let slashes = at - text[..at].trim_end_matches('\\').len();
        slashes % 2 == 1
            || (text[..at].ends_with(char::is_alphanumeric)
                && text[at + 1..].starts_with(char::is_alphanumeric))
    };
    let mut quotes = text.match_indices(['"', '\'', '`']);
    let Some((at, _)) = quotes.find(|(at, _)| !is_text(*at)) else {
        return text;
    };
    let (before, rest) = text.split_at(at);
    let after = rest.trim_start_matches(['"', '\'', '`']);
    let follows_text = before.ends_with(|c: char| !c.is_whitespace() && c != '=' && c != ':');
    let is_end = after.trim_start().starts_with([',', ';', ')', ']', '}'])
        || (follows_text && after.starts_with(char::is_whitespace));
    if is_end { after } else { text }
}
