//! Hides secrets that are known by their place in a command, such as `mysql -phunter2`.

use super::values::is_safe;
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
        ],
        "-p",
        Takes::Secret,
    ),
    (&["login"], "-p", Takes::Secret),
    (&["useradd", "usermod", "security"], "-p", Takes::Secret),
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
    (&["curl", "wget", "http", "https"], "-u", Takes::Login),
    (&["curl"], "-U", Takes::Login),
    (&["curl"], "-b", Takes::Cookie),
    (&["curl"], "--cert", Takes::Login),
    (&["curl"], "-E", Takes::Login),
    (&["curl"], "-sSu", Takes::Login),
    (&["curl"], "-su", Takes::Login),
    (&["smbclient", "rpcclient"], "-U", Takes::Login),
];

/// Commands that read a secret from what is piped into them.
const READERS: &[&str] = &[
    "passwd",
    "kinit",
    "sudo -S",
    "cryptsetup",
    "base64 -d",
    "base64 --decode",
    "xxd -r",
    "-stdin",
    "--with-token",
];

/// A word of a line, by position and without its quotes.
struct Word {
    start: usize,
    end: usize,
}

pub fn hide(line: &str) -> String {
    let mut secrets = Vec::new();
    find_in(line, 0, line.len(), &mut secrets);
    find_echoed(line, &mut secrets);
    find_written(line, &mut secrets);
    secrets.sort_unstable();
    let mut shown = String::new();
    let mut from = 0;
    for (start, end) in secrets {
        if start >= from && start < end {
            shown.push_str(&line[from..start]);
            shown.push_str(HIDDEN);
            from = end;
        }
    }
    shown + &line[from..]
}

fn words(line: &str, from: usize, to: usize) -> Vec<Word> {
    let mut words = Vec::new();
    let mut at = from;
    while let Some(start) = line[at..to]
        .find(|c: char| !(c.is_whitespace() || matches!(c, ',' | '[' | ']' | '(' | ')')))
        .map(|start| at + start)
    {
        let rest = &line[start..to];
        let quote = rest.chars().next().filter(|c| matches!(c, '"' | '\''));
        let (word, next) = match quote {
            Some(quote) => {
                let length = rest[1..].find(quote).unwrap_or(rest.len() - 1);
                let end = start + 1 + length;
                (
                    Word {
                        start: start + 1,
                        end,
                    },
                    (end + 1).min(to),
                )
            }
            None => {
                let length = rest
                    .find(|c: char| c.is_whitespace() || matches!(c, ',' | ']' | ')'))
                    .unwrap_or(rest.len());
                let end = start + length;
                (Word { start, end }, end)
            }
        };
        words.push(word);
        at = next;
    }
    words
}

fn find_in(line: &str, from: usize, to: usize, secrets: &mut Vec<(usize, usize)>) {
    let words = words(line, from, to);
    let text = |word: &Word| &line[word.start..word.end];
    let mut command = "";
    let mut has_user = false;
    for (at, word) in words.iter().enumerate() {
        let this = text(word);
        let next = words.get(at + 1);
        if this.contains(' ') && this.len() < to - from {
            // A whole command in quotes, as in `sh -c "…"`.
            find_in(line, word.start, word.end, secrets);
            continue;
        }
        let base = this.rsplit(['/', '=']).next().unwrap_or(this);
        if COMMANDS.iter().any(|(names, ..)| names.contains(&base)) {
            command = base;
            has_user = false;
        } else if matches!(this, "|" | "||" | "&&" | ";") || this.ends_with(';') {
            command = "";
            has_user = false;
        }
        for (names, flag, takes) in COMMANDS {
            if !names.contains(&command) {
                continue;
            }
            let Some(joined) = this.strip_prefix(flag) else {
                continue;
            };
            let value = match (joined.is_empty(), next) {
                (false, _) => word.end - joined.len()..word.end,
                (true, Some(next)) if *takes != Takes::Joined => next.start..next.end,
                _ => continue,
            };
            // `sshpass -p'x'` has its value in quotes inside the word.
            let quotes = line[value.clone()].len()
                - line[value.clone()].trim_start_matches(['"', '\'']).len();
            let value = value.start + quotes..value.end;
            match takes {
                Takes::Cookie if !line[value.start..value.end].contains('=') => {}
                Takes::Login => hide_login(line, value.start, value.end, secrets),
                _ => hide(line, value.start, value.end, secrets),
            }
        }
        match (this, next) {
            ("--user" | "--proxy-user" | "auth", Some(next)) => {
                hide_login(line, next.start, next.end, secrets);
            }
            ("-u" | "--username", Some(_)) => has_user = true,
            ("-p", Some(next)) if has_user && !text(next).contains(':') => {
                let is_port = text(next).bytes().all(|byte| byte.is_ascii_digit());
                if !is_port {
                    hide(line, next.start, next.end, secrets);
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
        let is_flag = line[start..end].starts_with('-');
        if !is_flag && !is_safe(&line[start..end]) {
            secrets.push((start, end));
        }
    }

    fn hide_login(line: &str, start: usize, end: usize, secrets: &mut Vec<(usize, usize)>) {
        let login = &line[start..end];
        let Some(at) = login.find([':', '%']) else {
            return;
        };
        let (user, secret) = (&login[..at], &login[at + 1..]);
        // Such as `docker run --user 1000:1000`.
        let is_group = secret == user || secret.bytes().all(|byte| byte.is_ascii_digit());
        if !secret.is_empty() && !is_group && !secret.starts_with(['/', '%']) && !is_safe(secret) {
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
        "github",
        "gitlab",
        "docker",
        "file",
        "tel",
        "http",
        "https",
        "ssh",
        "git",
        "path",
        "image",
    ];
    let text = &line[word.start..word.end];
    let Some((before, host)) = text.rsplit_once('@') else {
        return;
    };
    let login = before.rsplit(['=', '"', '\'']).next().unwrap_or(before);
    let Some((user, secret)) = login.split_once(':') else {
        return;
    };
    let is_user = |c: char| c.is_ascii_alphanumeric() || "._-".contains(c);
    let is_login = !user.is_empty()
        && user.chars().all(is_user)
        && !SCHEMES.contains(&user)
        && !secret.is_empty()
        && !secret.contains("//")
        && !secret.contains(char::is_whitespace)
        && host.starts_with(|c: char| c.is_ascii_alphabetic() || c == '[' || c == '/')
        && !host.starts_with("sha256");
    if is_login && !is_safe(secret) {
        let end = word.start + before.len();
        secrets.push((end - secret.len(), end));
    }
}

/// Hides what `echo` and `printf` write to a secret file, or to a command that reads a password.
fn find_echoed(line: &str, secrets: &mut Vec<(usize, usize)>) {
    for command in ["echo ", "printf "] {
        let Some(start) = line.find(command) else {
            continue;
        };
        if line[..start].ends_with(|c: char| c.is_alphanumeric() || c == '-') {
            continue;
        }
        let start = start + command.len();
        let mut quote = None;
        let end = line[start..].find(|c: char| {
            match quote {
                Some(open) if c == open => quote = None,
                Some(_) => {}
                None if matches!(c, '"' | '\'') => quote = Some(c),
                None => return matches!(c, '|' | '>'),
            }
            false
        });
        let Some(end) = end.map(|length| start + length) else {
            continue;
        };
        let target = &line[end..];
        let goes_to_reader =
            target.starts_with('|') && READERS.iter().any(|reader| target.contains(reader));
        let words_after =
            target.split(|c: char| c.is_whitespace() || matches!(c, '>' | '"' | '\''));
        let goes_to_secret = (target.starts_with('>') || target.contains("tee "))
            && !target.starts_with(">&")
            && words_after
                .filter(|word| word.contains(['/', '.', '$', '_']))
                .any(names::is_sensitive);
        if !goes_to_reader && !goes_to_secret {
            continue;
        }
        for word in words(line, start, end) {
            let text = &line[word.start..word.end];
            if !text.starts_with('-') && !text.starts_with('%') && !is_safe(text) {
                secrets.push((word.start, word.end));
            }
        }
    }
}

/// Hides what a line of systemd's tmpfiles.d writes to a secret file, and what a command that decodes
/// or writes a secret gets after `<<<`.
fn find_written(line: &str, secrets: &mut Vec<(usize, usize)>) {
    let mut fields = line.split_whitespace();
    let writes = fields
        .next()
        .is_some_and(|kind| kind.starts_with(['f', 'F', 'w']) && kind.len() <= 4);
    let to_secret = fields
        .next()
        .is_some_and(|path| path.starts_with('/') && names::is_sensitive(path));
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
    for word in words(line, 0, line.len()) {
        if is_user && line[word.start..word.end].starts_with('>') {
            secrets.push((word.start + 1, word.end));
        }
    }
    for kind in [": EAP \"", ": XAUTH \"", ": PIN \"", ": NTLM \""] {
        if let Some(start) = line.find(kind) {
            secrets.push((
                start + kind.len(),
                line.trim_end().trim_end_matches('"').len(),
            ));
        }
    }
    if let Some((before, value)) = line.split_once("<<<") {
        let is_secret = READERS.iter().any(|reader| line.contains(reader))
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
}
