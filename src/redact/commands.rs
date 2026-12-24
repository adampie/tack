//! Hides secrets that are known by their place in a command, such as `mysql -phunter2`.

use super::values::{is_path, is_safe};
use super::{HIDDEN, names};

/// What a flag of a command takes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Takes {
    /// A secret in the next word, or in the same one.
    Secret,
    /// A secret in the same word only. Alone, the command asks for it.
    Joined,
    /// `user:secret`, or `user%secret`.
    Login,
    /// `name=secret`. Without a `=` it is the name of a file.
    Cookie,
}

const COMMANDS: &[(&[&str], &str, Takes)] = &[
    (
        &[
            "mysql",
            "mysqldump",
            "mysqladmin",
            "mysqlimport",
            "mariadb",
            "mariadb-dump",
            "7z",
            "7za",
        ],
        "-p",
        Takes::Joined,
    ),
    (
        &[
            "sshpass",
            "mongosh",
            "mongo",
            "mongodump",
            "mongorestore",
            "rabbitmqadmin",
            "useradd",
            "usermod",
            "security",
            // Such as `docker login`.
            "login",
        ],
        "-p",
        Takes::Secret,
    ),
    (&["redis-cli"], "-a", Takes::Secret),
    (
        &[
            "ldapsearch",
            "ldapmodify",
            "ldapadd",
            "ldapdelete",
            "ldapwhoami",
            "ldappasswd",
        ],
        "-w",
        Takes::Secret,
    ),
    (
        &["mosquitto_pub", "mosquitto_sub", "zip", "unzip", "ipmitool"],
        "-P",
        Takes::Secret,
    ),
    (&["openssl"], "-k", Takes::Secret),
    (&["openssl"], "-K", Takes::Secret),
    (
        &["snmpget", "snmpwalk", "snmpset", "snmpbulkwalk"],
        "-c",
        Takes::Secret,
    ),
    (
        &["snmpget", "snmpwalk", "snmpset", "snmpbulkwalk"],
        "-A",
        Takes::Secret,
    ),
    (
        &["snmpget", "snmpwalk", "snmpset", "snmpbulkwalk"],
        "-X",
        Takes::Secret,
    ),
    (
        &["xfreerdp", "xfreerdp3", "wlfreerdp"],
        "/p:",
        Takes::Joined,
    ),
    (&["curl", "wget"], "-u", Takes::Login),
    (&["curl"], "-U", Takes::Login),
    (&["curl"], "-b", Takes::Cookie),
    (&["curl"], "--cert", Takes::Login),
    (&["curl"], "-E", Takes::Login),
    (&["http", "https", "xh", "xhs"], "-a", Takes::Login),
    (&["smbclient", "rpcclient"], "-U", Takes::Login),
];

/// Commands that write what they are given.
const WRITERS: &[&str] = &["echo", "printf", "print", "yes", "cat"];

/// Commands that read a secret from what is piped into them.
const READERS: &[&str] = &[
    "passwd",
    "kinit",
    "sudo -S",
    "su -c",
    "cryptsetup",
    "base64 -d",
    "base64 --decode",
    "xxd -r",
    "-stdin",
    "--with-token",
    "systemd-creds encrypt",
    "secret-tool store",
    "pass insert",
    "wg pubkey",
    "private-key /dev/stdin",
    "--passphrase-fd",
    "-passin stdin",
    "password-file /dev/stdin",
    "zfs load-key",
];

/// How many lines one command can go on for.
const MAX_LINES: usize = 50;

/// Whether hiding the commands could have hidden a name or a quote that lines below depend on.
pub type HidName = bool;

/// Hides the secrets in every command, including those that go on over several lines.
pub fn hide_all(lines: &[String]) -> (Vec<String>, HidName) {
    let mut hid_name = false;
    let mut shown = Vec::with_capacity(lines.len());
    while let Some(first) = lines.get(shown.len()) {
        let rest = &lines[shown.len()..];
        let goes_on = |line: &&String| {
            line.trim_end().ends_with(['\\', '|']) || line.trim_end().ends_with("&&")
        };
        let count = rest.iter().take(MAX_LINES).take_while(goes_on).count() + 1;
        if count > 1 {
            let command = &rest[..count.min(rest.len())];
            let (hidden, goes_on) = hide_in(command, |line| {
                // A command that is commented out has the sign on every line.
                let text = line.trim_start_matches([' ', '\t', '#']);
                let start = line.len() - text.len();
                start..start + text.trim_end().trim_end_matches('\\').len()
            });
            shown.extend(hidden);
            hid_name |= goes_on;
            continue;
        }
        // Such as the arguments of a launchd service, one on each line.
        let items = rest.iter().take(MAX_LINES).map_while(|line| item(line));
        let count = items.count();
        if count > 1 {
            let (hidden, goes_on) =
                hide_in(&rest[..count], |line| item(line).unwrap_or(0..line.len()));
            shown.extend(hidden);
            hid_name |= goes_on;
            continue;
        }
        shown.push(hide(first));
    }
    (shown, hid_name)
}

/// Where the text is in `<string>text</string>`, `"text",` and `- text`.
fn item(line: &str) -> Option<std::ops::Range<usize>> {
    let text = line.trim();
    let start = line.len() - line.trim_start().len();
    for (open, close) in [
        ("<string>", "</string>"),
        ("\"", "\","),
        ("\"", "\""),
        ("'", "',"),
        ("'", "'"),
        ("- \"", "\""),
        ("- ", ""),
        // Such as the lines of `command=(…)` in a shell script.
        ("", ""),
    ] {
        let inside = text
            .strip_prefix(open)
            .and_then(|text| text.strip_suffix(close));
        if let Some(inside) = inside
            && !inside.is_empty()
            && (!open.is_empty() || !inside.contains([' ', '\t', '=', '(', ')', '{', '}']))
            && !inside.contains(['"', '\'', '<'])
        {
            let start = start + open.len();
            return Some(start..start + inside.len());
        }
    }
    None
}

/// Hides secrets in lines that are one command together. `part` is what a line adds to it.
fn hide_in(
    lines: &[String],
    part: impl Fn(&str) -> std::ops::Range<usize>,
) -> (Vec<String>, HidName) {
    let mut command = String::new();
    let mut starts = Vec::new();
    for line in lines {
        starts.push(command.len());
        command.push_str(&line[part(line)]);
        command.push(' ');
    }
    let secrets = find(&command);
    // On the last line, a name or a quote can be hidden that says something about the lines below.
    let last = starts.last().copied().unwrap_or(0);
    let hid_name = secrets
        .iter()
        .any(|(from, to)| *to > last || starts.iter().any(|start| from <= start && to > start));
    let shown = lines
        .iter()
        .zip(starts)
        .map(|(line, start)| {
            let part = part(line);
            let own: Vec<_> = secrets
                .iter()
                .filter(|(from, to)| *from < start + part.len() && *to > start)
                .map(|(from, to)| {
                    let from = from.saturating_sub(start) + part.start;
                    (from, (to - start + part.start).min(part.end))
                })
                .collect();
            hide_ranges(line, &own)
        })
        .collect();
    (shown, hid_name)
}

pub fn hide(line: &str) -> String {
    hide_ranges(line, &find(line))
}

fn hide_ranges(line: &str, secrets: &[(usize, usize)]) -> String {
    let mut shown = String::new();
    let mut from = 0;
    for (start, end) in secrets {
        if *start >= from && start < end {
            shown.push_str(&line[from..*start]);
            shown.push_str(HIDDEN);
            from = *end;
        }
    }
    shown + &line[from..]
}

fn find(line: &str) -> Vec<(usize, usize)> {
    let mut secrets = Vec::new();
    // Tags on one line stand between arguments like spaces.
    let without_tags = line.contains("</string><string>").then(|| {
        line.replace("<string>", "        ")
            .replace("</string>", "         ")
    });
    let line = without_tags.as_deref().unwrap_or(line);
    let without_escapes = line.contains("&gt;").then(|| line.replace("&gt;", ">   "));
    let line = without_escapes.as_deref().unwrap_or(line);
    find_in(line, 0, line.len(), 0, &mut secrets);
    find_written(line, &mut secrets);
    secrets.sort_unstable();
    secrets
}

/// A word of a command, or what stands between two commands.
struct Word {
    start: usize,
    end: usize,
    kind: WordKind,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WordKind {
    /// Its quotes are left out when they are around all of it.
    Word,
    /// `|`
    Pipe,
    /// `;`, `&&`, `||` and brackets around a command.
    End,
    /// `>` and `<`. The word after it is a file, or a text after `<<<`.
    Redirect,
}

fn words(line: &str, from: usize, to: usize) -> Vec<Word> {
    let text = &line[from..to];
    let mut words = Vec::new();
    let mut start = None;
    let mut quote = None;
    let mut is_escaped = false;
    let mut push = |start: &mut Option<usize>, end: usize| {
        if let Some(start) = start.take() {
            let word = &text[start..end];
            let is_quoted =
                |quote: char| word.len() > 1 && word.starts_with(quote) && word.ends_with(quote);
            let quotes = usize::from(is_quoted('"') || is_quoted('\''));
            words.push(Word {
                start: from + start + quotes,
                end: from + end - quotes,
                kind: WordKind::Word,
            });
        }
        words.len()
    };
    let mut signs = Vec::new();
    for (at, c) in text.char_indices() {
        if std::mem::take(&mut is_escaped) {
            continue;
        }
        if let Some(open) = quote {
            if c == open {
                quote = None;
            } else {
                is_escaped = c == '\\' && open == '"';
            }
            continue;
        }
        let next = text[at + c.len_utf8()..].chars().next();
        // In a list such as `["-p", "a"]`, but not in `-pa,b`.
        let is_list = matches!(c, ',' | '[' | ']' | '{' | '}')
            && (text[..at].ends_with(['"', '\'']) || next.is_none_or(|c| "\"' ,".contains(c)))
            && (start.is_none() || text[..at].ends_with(['"', '\'']));
        let kind = match c {
            '|' if text[..at].ends_with('>') => WordKind::Redirect,
            '|' if next == Some('|') || text[..at].ends_with('|') => WordKind::End,
            '|' => WordKind::Pipe,
            // A single `&` in a word is more often part of a password outside a shell.
            '&' if text[..at].ends_with('>') || !next.is_none_or(|c| c == '&' || c == ' ') => {
                start.get_or_insert(at);
                continue;
            }
            ';' | '&' | '(' | ')' | '`' => WordKind::End,
            '<' | '>' => WordKind::Redirect,
            _ if c.is_whitespace() || is_list => {
                push(&mut start, at);
                continue;
            }
            _ => {
                match c {
                    '"' | '\'' => quote = Some(c),
                    '\\' => is_escaped = true,
                    _ => {}
                }
                start.get_or_insert(at);
                continue;
            }
        };
        let position = push(&mut start, at);
        signs.push((position, from + at, kind));
    }
    push(&mut start, text.len());
    for (position, at, kind) in signs.into_iter().rev() {
        let word = Word {
            start: at,
            end: at + 1,
            kind,
        };
        words.insert(position, word);
    }
    words
}

/// The name of a command without its folder and what Nix puts around it.
fn command_name(word: &str) -> String {
    let name = word.rsplit(['/', '=']).next().unwrap_or(word);
    let name = name.trim_start_matches(['$', '{', '.', '@', '#', '!']);
    let name = name.trim_end_matches('}');
    name.strip_suffix("-wrapped")
        .unwrap_or(name)
        .to_ascii_lowercase()
}

fn find_in(line: &str, from: usize, to: usize, depth: usize, secrets: &mut Vec<(usize, usize)>) {
    let words = words(line, from, to);
    find_echoed(line, words.iter().collect(), secrets);
    // Such as `{ echo a; echo b; } > /run/secrets/db`.
    let is_group = [") >", "} >", ") |", "} |"]
        .iter()
        .any(|end| line[from..to].contains(end));
    if is_group {
        let is_inside = |word: &&Word| word.kind != WordKind::End;
        find_echoed(line, words.iter().filter(is_inside).collect(), secrets);
    }
    let text = |word: &Word| &line[word.start..word.end];
    let mut command = String::new();
    let mut has_user = false;
    for (at, word) in words.iter().enumerate() {
        if word.kind != WordKind::Word {
            if word.kind != WordKind::Redirect {
                command.clear();
                has_user = false;
            }
            continue;
        }
        let this = text(word);
        if depth < 4 {
            // A whole command in quotes, as in `sh -c "…"` and `alias m='…'`.
            let quote = this.find(['"', '\'', '`']).filter(|_| this.contains(' '));
            let is_quoted = line[..word.start].ends_with(['"', '\'']);
            if is_quoted && this.contains([' ', '(']) {
                find_in(line, word.start, word.end, depth + 1, secrets);
            } else if let Some(quote) = quote {
                let end = word.end - usize::from(this.ends_with(['"', '\'', '`']));
                if word.start + quote + 1 < end {
                    find_in(line, word.start + quote + 1, end, depth + 1, secrets);
                }
            }
        }
        let next = words
            .get(at + 1)
            .filter(|next| next.kind == WordKind::Word)
            .map(|next| (next.start, next.end));
        let name = command_name(this);
        if COMMANDS
            .iter()
            .any(|(names, ..)| names.contains(&name.as_str()))
        {
            command = name;
            has_user = false;
        }
        for (names, flag, takes) in COMMANDS {
            if !names.contains(&command.as_str()) {
                continue;
            }
            let joined = this.strip_prefix(flag).or_else(|| {
                // Several flags in one word, such as `curl -fsSu`.
                let short = flag.strip_prefix('-').filter(|short| short.len() == 1)?;
                let is_bundle = this.starts_with('-')
                    && this.len() > 2
                    && this.ends_with(short)
                    && this[1..].bytes().all(|byte| byte.is_ascii_alphabetic());
                (is_bundle && command == "curl").then_some("")
            });
            let Some(joined) = joined else {
                continue;
            };
            let (start, end) = match (joined.is_empty(), next) {
                (false, _) => (word.end - joined.len(), word.end),
                (true, Some(next)) if *takes != Takes::Joined => next,
                _ => continue,
            };
            // `sshpass -p'x'` has its value in quotes inside the word.
            let value = &line[start..end];
            let start = start + usize::from(value.starts_with(['"', '\'']));
            match takes {
                Takes::Cookie if !value.contains('=') => {}
                Takes::Cookie | Takes::Login => hide_login(line, start, end, secrets),
                _ => hide(line, start, end, secrets),
            }
        }
        match (this, next) {
            ("--user" | "--proxy-user" | "auth", Some((start, end))) => {
                hide_login(line, start, end, secrets);
            }
            ("-u" | "--username", Some(_)) => has_user = true,
            ("-p", Some((start, end))) if has_user && !line[start..end].contains(':') => {
                let is_port = line[start..end].bytes().all(|byte| byte.is_ascii_digit());
                if !is_port {
                    hide(line, start, end, secrets);
                }
            }
            _ => {}
        }
        for flag in ["--user=", "--proxy-user=", "user="] {
            if this.starts_with(flag) {
                hide_login(line, word.start + flag.len(), word.end, secrets);
            }
        }
        hide_login_at_host(line, word, secrets);
    }

    fn hide(line: &str, start: usize, end: usize, secrets: &mut Vec<(usize, usize)>) {
        if !is_safe(&line[start..end]) {
            secrets.push((start, end));
        }
    }

    fn hide_login(line: &str, start: usize, end: usize, secrets: &mut Vec<(usize, usize)>) {
        let login = &line[start..end];
        let Some(at) = login.find([':', '%', '=']) else {
            return;
        };
        let (user, secret) = (&login[..at], &login[at + 1..]);
        // Such as `docker run --user 1000:1000`.
        let is_group = secret == user || secret.bytes().all(|byte| byte.is_ascii_digit());
        if !secret.is_empty() && !is_group && !is_safe(secret) {
            secrets.push((start + at + 1, end));
        }
    }
}

/// Hides the secret in `user:secret@host`, which some settings have without `scheme://`.
fn hide_login_at_host(line: &str, word: &Word, secrets: &mut Vec<(usize, usize)>) {
    const SCHEMES: &[&str] = &[
        "mailto",
        "sip",
        "sips",
        "xmpp",
        "acct",
        "npm",
        "jsr",
        "workspace",
        "file",
        "tel",
        "http",
        "https",
        "path",
    ];
    /// Where what follows is more often `owner/repository@version`.
    const FORGES: &[&str] = &["github", "gitlab", "sourcehut", "git", "ssh"];
    let text = &line[word.start..word.end];
    let Some((before, host)) = text.rsplit_once('@') else {
        return;
    };
    let login = before.rsplit(['=', '"', '\'']).next().unwrap_or(before);
    let Some((user, secret)) = login.split_once(':') else {
        return;
    };
    let is_user = |c: char| c.is_ascii_alphanumeric() || "._-@".contains(c);
    let is_host = |c: char| c.is_ascii_alphabetic() || c == '[' || c == '/';
    let is_address = host.starts_with(|c: char| c.is_ascii_digit())
        && host.bytes().filter(|byte| *byte == b'.').count() >= 3;
    let is_login = !user.is_empty()
        && user.chars().all(is_user)
        && !SCHEMES.contains(&user)
        && !(FORGES.contains(&user) && secret.contains('/'))
        && !secret.is_empty()
        && !secret.contains("//")
        && !secret.contains(char::is_whitespace)
        && (host.starts_with(is_host) || is_address)
        && !host.starts_with("sha256");
    if is_login && !is_safe(secret) {
        let end = word.start + before.len();
        secrets.push((end - secret.len(), end));
    }
}

/// Hides what `echo` and the like write to a secret file, or to a command that reads a password.
fn find_echoed(line: &str, words: Vec<&Word>, secrets: &mut Vec<(usize, usize)>) {
    for command in words.split(|word| word.kind == WordKind::End) {
        let (Some(first), Some(last)) = (command.first(), command.last()) else {
            continue;
        };
        let text = |word: &Word| &line[word.start..word.end];
        let is_writer = |word: &Word| WRITERS.contains(&command_name(text(word)).as_str());
        let stages: Vec<&[&Word]> = command.split(|word| word.kind == WordKind::Pipe).collect();
        let writes = stages.iter().position(|stage| {
            stage
                .iter()
                .any(|word| word.kind == WordKind::Word && is_writer(word))
        });
        let Some(stage) = writes else {
            continue;
        };
        let whole = &line[first.start..last.end];
        let is_file = |word: &Word| {
            word.kind == WordKind::Word
                && names::is_sensitive(text(word))
                && !text(word).contains(' ')
        };
        let to_file = command.windows(2).any(|pair| {
            pair[0].kind == WordKind::Redirect
                && line[pair[0].start..].starts_with(['>', '|'])
                && is_file(pair[1])
        }) || stages[stage + 1..].iter().any(|stage| {
            // The first word can also be what runs the command as another user.
            let writes = stage
                .iter()
                .take(2)
                .any(|word| ["tee", "dd", "sponge", "install"].contains(&text(word)));
            writes && stage.iter().any(|word| is_file(word))
        });
        let to_reader = stages.len() > stage + 1 && is_read(whole);
        if !to_file && !to_reader {
            continue;
        }
        let mut words = stages[stage].iter().skip_while(|word| !is_writer(word));
        let is_cat = words
            .next()
            .is_some_and(|word| command_name(text(word)) == "cat");
        let mut signs = 0;
        for word in words {
            if word.kind == WordKind::Redirect {
                signs += 1;
                continue;
            }
            // The file after `>`, and the text after `<<<`.
            let is_file = signs > 0 && signs < 3;
            let is_text = signs == 3 || !is_cat;
            signs = 0;
            let word_text = text(word);
            let is_format = word_text.starts_with('%') && word_text.len() < 9 && {
                let rest = word_text.replace("%s", "").replace("\\n", "");
                rest.is_empty()
            };
            let is_flag = word_text.starts_with('-') && word_text.len() <= 2;
            let is_number = word_text == "2" || word_text == "1";
            if !is_file && is_text && !is_format && !is_flag && !is_number && !is_safe(word_text) {
                secrets.push((word.start, word.end));
            }
        }
    }
}

/// Hides what a line of systemd's tmpfiles.d writes to a secret file, what a command that decodes or
/// writes a secret gets after `<<<`, and some passwords with a sign of their own.
fn find_written(line: &str, secrets: &mut Vec<(usize, usize)>) {
    let mut fields = line.split_whitespace();
    let writes = fields
        .next()
        .is_some_and(|kind| kind.starts_with(['f', 'F', 'w']) && kind.len() <= 4);
    let to_secret = fields
        .next()
        .is_some_and(|path| path.contains('/') && names::is_sensitive(path));
    if writes
        && to_secret
        && let Some(value) = fields.nth(4)
        && let Some(start) = line.rfind(value)
        && !is_safe(value)
    {
        secrets.push((start, line.len()));
    }
    // The users of Redis, and those of IPsec.
    let is_user =
        line.starts_with("user ") && [" on ", " ~", " +@"].iter().any(|word| line.contains(word));
    for (at, _) in line.match_indices(" >").filter(|_| is_user) {
        let end = line[at + 2..]
            .find(' ')
            .map_or(line.len(), |length| at + 2 + length);
        secrets.push((at + 2, end));
    }
    for kind in [": EAP \"", ": XAUTH \"", ": PIN \"", ": NTLM \""] {
        if let Some(start) = line.find(kind) {
            let end = line.trim_end().trim_end_matches('"').len();
            secrets.push((start + kind.len(), end));
        }
    }
    if let Some((before, value)) = line.split_once("<<<") {
        let is_secret = is_read(line)
            || before
                .split_whitespace()
                .any(|word| word.contains(['/', '.', '_']) && names::is_sensitive(word));
        if is_secret && let Some(word) = words(value, 0, value.len()).first() {
            let start = line.len() - value.len();
            if !is_safe(&value[word.start..word.end]) {
                secrets.push((start + word.start, start + word.end));
            }
        }
    }
    // Such as `open("/run/secrets/db", "w").write("…")`.
    for write in [".write(", ".write_text("] {
        if let Some(at) = line.find(write)
            && line[..at]
                .split(['"', '\''])
                .any(|word| is_path(word) && names::is_sensitive(word))
        {
            secrets.push((at + write.len(), line.len()));
        }
    }
}

/// Whether a command reads a secret from what it is given.
pub fn is_read(line: &str) -> bool {
    let line: Vec<&str> = line.split_whitespace().collect();
    let line = line.join(" ");
    READERS.iter().any(|reader| line.contains(reader))
}
