//! Finds the names of secrets, such as `password` and `dbPass`.

use std::ops::Range;

/// Sensitive anywhere, even inside another word.
const WORDS: &[&str] = &[
    "password",
    "passwd",
    "passwort",
    "passphrase",
    "passcode",
    "secret",
    "token",
    "credential",
    "creds",
    "authorization",
    "bearer",
    "cookie",
    "webhook",
    "mnemonic",
    "authtok",
    "basicauth",
    "basic_auth",
    "basic-auth",
    "presharedkey",
    "preshared",
    "pre_shared",
    "pre-shared",
    "psk",
    "apikey",
    "api_key",
    "api-key",
    "privatekey",
    "private_key",
    "private-key",
    "accesskey",
    "access_key",
    "access-key",
    "signingkey",
    "signing_key",
    "signing-key",
    "encryptionkey",
    "encryption_key",
    "encryption-key",
    "authkey",
    "auth_key",
    "auth-key",
    "masterkey",
    "sharedkey",
    "recovery_code",
    "recovery-code",
    "recoverycode",
    "recovery_phrase",
    "recovery-phrase",
    "backup_code",
    "backup-code",
    "rocommunity",
    "rwcommunity",
    "tls-crypt",
    "tls-auth",
    "auth-user-pass",
    "private-lines",
    "identified by",
    "b64decode",
    "atob(",
    "fernet(",
    "convertto-securestring",
    "standardinputdata",
    "standardinputtext",
    ".pgpass",
    ".netrc",
    "id_rsa",
    "id_ed25519",
];

/// Ordinary words that start with a sensitive one.
const LONGER_WORDS: &[&str] = &[
    "secretary",
    "secretariat",
    "tokeniz",
    "tokenise",
    "tokenisation",
    "tokenising",
    "cookiecutter",
];

/// Sensitive only right before a value, because they are ordinary words in a sentence or a path.
const SPACED_WORDS: &[&str] = &[
    "api key",
    "api.key",
    "private key",
    "private.key",
    "access key",
    "access.key",
    "secret key",
    "pre shared key",
    "pass phrase",
    "pass.phrase",
    "master key",
    "encryption key",
    "auth key",
];

/// The first letters of the words above, because looking for each word everywhere is slow.
const STARTS: &[u8] = b"abcefimprstw.";

/// What `kind_of` looks for, for the same reason.
const SHORT_WORDS: &[&str] = &[
    "pass",
    "pw",
    "pswd",
    "cred",
    "key",
    "auth",
    "jwt",
    "pin",
    "community",
    "otp",
    "pat",
    "salt",
    "seed",
    "sig",
];

/// Names that end in `pass` and hold no password.
const OTHER_PASS: &[&str] = &[
    "bypass",
    "compass",
    "encompass",
    "trespass",
    "surpass",
    "overpass",
    "underpass",
    "lowpass",
    "highpass",
    "bandpass",
    "allpass",
    "multipass",
    "keepass",
    "lastpass",
    "gopass",
    "sshpass",
    "subpass",
    "renderpass",
    "onepass",
    "twopass",
    "singlepass",
    "oldpwd",
];
/// What can come after the part that says what a name holds, as in `client-key-data`, `seed_phrase`
/// and `DB_PASS_RO`.
const PARTS_AFTER: &[&str] = &[
    "data", "base", "hash", "hex", "b64", "base64", "phrase", "code", "material", "old", "new",
    "ro", "rw", "value", "string", "text", "plain", "prod", "dev", "staging", "test",
];

/// What comes before `_pass` in nginx, where it names a server.
const NGINX_PASS: &[&str] = &[
    "proxy",
    "fastcgi",
    "uwsgi",
    "scgi",
    "grpc",
    "memcached",
    "js",
];

/// What comes before `key` when it opens nothing.
const OTHER_KEYS: &[&str] = &[
    "public",
    "multi",
    "dead",
    "pub",
    "host",
    "hosts",
    "known",
    "authorized",
    "trusted",
    "primary",
    "foreign",
    "sort",
    "partition",
    "group",
    "cache",
    "index",
    "lookup",
    "map",
    "object",
    "json",
    "dict",
    "order",
    "row",
    "column",
    "unique",
    "bind",
    "hot",
    "short",
    "shortcut",
    "compose",
    "modifier",
    "mod",
    "leader",
    "prefix",
    "meta",
    "super",
    "menu",
    "arrow",
    "function",
    "fn",
    "repeat",
    "any",
    "press",
    "next",
    "prev",
    "previous",
    "toggle",
    "switch",
    "select",
    "down",
    "up",
    "left",
    "right",
    "enter",
    "escape",
    "tab",
    "home",
    "end",
    "delete",
    "copy",
    "paste",
    "quit",
    "exit",
    "help",
    "search",
    "registry",
    "config",
    "settings",
    "by",
    "on",
    "no",
    "is",
    "has",
    "get",
    "set",
    "the",
    "last",
    "first",
    "certificate",
    "cert",
    "extended",
    "translation",
    "i18n",
    "label",
];

/// How sure it is that a name holds a secret, and what its value can look like.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Everything nested under the name is secret.
    Secret,
    /// The value is a secret when it is a single one, as after `auth` and `signing_key`.
    Single,
}

/// A sensitive name in a line, by position.
#[derive(Clone, Copy, Debug)]
pub struct Name {
    pub start: usize,
    pub end: usize,
    pub kind: Kind,
}

/// The names that count as sensitive only near something else.
#[derive(Clone, Copy, Default)]
pub struct Context {
    /// Next to a sensitive name, `value` holds the secret.
    pub is_named: bool,
    /// In a Kubernetes `Secret`, `data` holds the secrets.
    pub is_kubernetes_secret: bool,
}

/// How many names to pass over on one line before hiding the rest. Each one reads the line again, and
/// a file can be one long line.
pub const MAX_MENTIONS: usize = 200;

/// The first sensitive name in the text from `from` on.
pub fn find(line: &str, from: usize, context: Context) -> Option<Name> {
    // Lowercasing only ASCII keeps every byte position the same.
    let lower = line.to_ascii_lowercase();
    let mut at = from;
    for mentions in 0.. {
        let word = find_word(line, &lower, at);
        let until = word.map_or(line.len(), |word| word.start + 1);
        let identifier = find_identifier(line, &lower, at..until, context);
        let name = match (word, identifier) {
            // The same name both ways, such as `apiKey_1`.
            (Some(word), Some(identifier)) if word.start == identifier.start => Name {
                end: word.end.max(identifier.end),
                ..word
            },
            (word, identifier) => word
                .into_iter()
                .chain(identifier)
                .min_by_key(|name| name.start)?,
        };
        match end_of_mention(line, name) {
            Some(end) if end > at && mentions < MAX_MENTIONS => at = end,
            _ => {
                return Some(Name {
                    end: end_of_key(line, name).unwrap_or(name.end),
                    ..name
                });
            }
        }
    }
    None
}

/// Where a key in quotes ends that goes on after the name, as in `"token-counter@example": true`.
/// Otherwise the rest of the key would count as the value.
fn end_of_key(line: &str, name: Name) -> Option<usize> {
    let is_key = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '@' | '/');
    let before = line[..name.start].trim_end_matches(is_key);
    let quote = before.chars().next_back()?;
    let rest = &line[name.end..];
    let after = rest.trim_start_matches(is_key);
    let end = line.len() - after.len();
    (matches!(quote, '"' | '\'') && after.starts_with(quote) && is_assigned(line, end))
        .then_some(end)
}

pub fn has_any(line: &str) -> bool {
    find(line, 0, Context::default()).is_some()
}

/// Whether a text is a sensitive name itself, as in `"name": "DB_PASSWORD"`.
pub fn is_sensitive(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let has_word = WORDS.iter().any(|word| {
        lower
            .match_indices(word)
            .any(|(start, _)| !is_in_ordinary_word(name, &lower, start))
    });
    has_word
        || SPACED_WORDS.iter().any(|word| lower.contains(word))
        || name
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
            .filter_map(kind_of)
            .any(|(_, is_vague)| !is_vague)
}

/// Whether a word from `WORDS` is only a piece of an ordinary word, such as `psk` in `upskill` and
/// `httpSkipVerify`, and `token` in `tokenizer`.
fn is_in_ordinary_word(text: &str, lower: &str, start: usize) -> bool {
    let rest = &lower[start..];
    if LONGER_WORDS.iter().any(|word| rest.starts_with(word)) {
        return true;
    }
    let Some(after) = rest.strip_prefix("psk") else {
        return false;
    };
    // `psk` is in many words because `skill`, `skip` and `sky` can follow a `p`. A key is at the start
    // or the end of a word, as in `pskFile` and `wifipsk`, or capitals set it apart, as in
    // `wifiPskId` and `wifipskId`.
    let bytes = text.as_bytes();
    let before = start.checked_sub(1).map(|at| bytes[at]);
    let starts_with_capital = bytes[start].is_ascii_uppercase()
        && (bytes[start + 1].is_ascii_lowercase()
            || before.is_some_and(|before| before.is_ascii_lowercase()));
    let ends_before_capital = bytes[start + 2].is_ascii_lowercase()
        && bytes
            .get(start + 3)
            .is_some_and(|next| next.is_ascii_uppercase());
    before.is_some_and(|before| before.is_ascii_alphabetic())
        && after.starts_with(['a', 'e', 'i', 'u', 'y'])
        && !starts_with_capital
        && !ends_before_capital
}

fn find_word(line: &str, lower: &str, from: usize) -> Option<Name> {
    let at_start = |start: usize| {
        let rest = &lower.as_bytes()[start..];
        let length_of = |words: &[&str]| {
            words
                .iter()
                .filter(|word| rest.starts_with(word.as_bytes()))
                .map(|word| word.len())
                .max()
        };
        let spaced = || length_of(SPACED_WORDS).filter(|length| is_assigned(line, start + length));
        let length = length_of(WORDS)
            .filter(|_| !is_in_ordinary_word(line, lower, start))
            .or_else(spaced)?;
        Some((start, start + length))
    };
    (from..lower.len())
        .filter(|start| STARTS.contains(&lower.as_bytes()[*start]))
        .find_map(at_start)
        .map(|(start, end)| {
            let is_name = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
            let rest = &line[end..];
            let length = rest.find(|c: char| !is_name(c)).unwrap_or(rest.len());
            Name {
                start,
                end: end + length,
                kind: Kind::Secret,
            }
        })
}

/// Finds a short word such as `pass` or `key` as a whole part of a name that gets a value.
fn find_identifier(line: &str, lower: &str, range: Range<usize>, context: Context) -> Option<Name> {
    let is_name = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    let mut at = range.start;
    while let Some(start) = line[at..].find(is_name).map(|start| at + start)
        && start < range.end
    {
        let end = line[start..]
            .find(|c: char| !is_name(c))
            .map_or(line.len(), |length| start + length);
        at = end;
        let dashes = line[start..end].len() - line[start..end].trim_start_matches('-').len();
        let name = &line[start + dashes..end];
        let is_flag = dashes > 0 && !line[..start].ends_with(|c: char| c.is_alphanumeric());
        let in_query = line[..start].ends_with(['?', '&']);
        let assigned = is_assigned(line, end) || (is_flag && is_flag_value(&line[end..]));

        // Shells keep the current folder in `PWD`.
        let is_folder = matches!(name, "PWD" | "OLDPWD")
            && !line[end..]
                .strip_prefix('=')
                .is_some_and(|value| value.starts_with(|c: char| c.is_alphanumeric()));
        let has_word = !is_folder
            && SHORT_WORDS
                .iter()
                .any(|word| lower[start + dashes..end].contains(word));
        let kind =
            match has_word.then(|| kind_of(name)).flatten() {
                Some((kind, is_vague)) => {
                    // Such as `DB_PASS`, which is a variable wherever it is.
                    let is_upper = !name.contains(|c: char| c.is_ascii_lowercase());
                    let is_variable = is_upper && name.contains('_');
                    let is_clear = !is_vague || is_flag || in_query || (is_upper && assigned);
                    let is_setting =
                        (kind == Kind::Secret || !is_vague) && is_directive(line, start, end);
                    (is_clear && (assigned || is_setting || is_variable))
                        .then_some(if is_variable { Kind::Secret } else { kind })
                }
                None => {
                    let lower = &lower[start + dashes..end];
                    let holds_secret = context.is_named && lower.starts_with("value")
                        || context.is_kubernetes_secret
                            && matches!(lower, "data" | "stringdata" | "binarydata");
                    (holds_secret && assigned).then_some(Kind::Secret)
                }
            };
        if let Some(kind) = kind {
            return Some(Name {
                start: start + dashes,
                end,
                kind,
            });
        }
    }
    None
}

/// What a name holds by its last part, and whether the name is too vague to count by itself.
fn kind_of(name: &str) -> Option<(Kind, bool)> {
    let is_upper = !name.contains(|c: char| c.is_ascii_lowercase());
    let parts = parts(name);
    // `key_hex` says more than `key`, but `key_data` can be about a keyboard.
    let says_more = matches!(
        parts.last().map(String::as_str),
        Some("hash" | "hex" | "b64" | "base64" | "phrase" | "material" | "ro" | "rw")
    ) && parts.len() > 1;
    let mut parts = parts.as_slice();
    // Such as `wep_key0`, `client-key-data` and `otp_key_base`.
    while let [before @ .., last] = parts
        && !before.is_empty()
        && !(last == "code" && before.last().is_some_and(|part| part == "key"))
        && (last.bytes().all(|byte| byte.is_ascii_digit()) || PARTS_AFTER.contains(&last.as_str()))
    {
        parts = before;
    }
    let (last, before) = parts.split_last()?;
    let last = last.trim_end_matches(|c: char| c.is_ascii_digit());
    let previous = before.last().map(String::as_str);
    let is_in = |words: &[&str]| previous.is_some_and(|previous| words.contains(&previous));
    match last {
        "pass" if is_in(NGINX_PASS) && name.contains('_') && !is_upper => None,
        "pass" | "pw" | "pwd" | "pswd" | "cred" | "masterauth" => Some((Kind::Secret, false)),
        "key" | "keys" => (!is_in(OTHER_KEYS) && (last == "key" || !before.is_empty()))
            .then_some((Kind::Single, before.is_empty() && !says_more)),
        "auth" | "jwt" | "pin" | "community" | "otp" | "totp" => Some((Kind::Single, false)),
        "seed" if previous == Some("random") => None,
        "sig" | "signature" => Some((Kind::Single, true)),
        "pat" | "salt" | "seed" => Some((Kind::Single, before.is_empty() && !says_more)),
        "aeskey" | "hmackey" | "nkey" | "rndckey" | "pincode" | "appkey" | "joinkey" | "awskey"
        | "licensekey" | "clientkey" | "cryptkey" | "jwtkey" | "sslkey" => {
            Some((Kind::Single, false))
        }
        _ if OTHER_PASS.contains(&last) => None,
        _ if ["pass", "pw", "pwd"].iter().any(|end| last.ends_with(end)) => {
            Some((Kind::Secret, false))
        }
        _ => None,
    }
}

/// Splits `dbPass`, `DB_PASS` and `db-pass` into `db` and `pass`.
fn parts(name: &str) -> Vec<String> {
    let mut parts = vec![String::new()];
    let mut last = '_';
    for c in name.chars() {
        let starts = c.is_ascii_uppercase() && last.is_ascii_lowercase();
        if (starts || !c.is_ascii_alphanumeric())
            && parts.last().is_some_and(|last| !last.is_empty())
        {
            parts.push(String::new());
        }
        if c.is_ascii_alphanumeric()
            && let Some(part) = parts.last_mut()
        {
            part.push(c.to_ascii_lowercase());
        }
        last = c;
    }
    parts.retain(|part| !part.is_empty());
    parts
}

/// Whether a value follows the name that ends at `end`, as in `"name": …`, `name=…` and
/// `<name>…`.
fn is_assigned(line: &str, end: usize) -> bool {
    let is_name = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    let after = &line[end..];
    if after.starts_with("</key>") || after.starts_with("</string>") {
        return true;
    }
    if after.starts_with(['>', ' ']) && line[..end].trim_end_matches(is_name).ends_with('<') {
        return true;
    }
    if after.starts_with('>')
        && let Some(tag) = line[..end].rfind('<')
        && !line[tag..end].contains([' ', '/'])
    {
        return true;
    }
    let after = after.trim_start_matches(['"', '\'', ']', '}', ' ', '\t']);
    after.starts_with([':', '=']) && !after.starts_with("::") && !after.starts_with("==")
}

fn is_flag_value(after: &str) -> bool {
    after.is_empty() || after.starts_with([' ', '\t', '"', '\'', '<', ','])
}

/// Whether a line is a name, spaces and one value, as in many config files, or a name before a value
/// in quotes.
fn is_directive(line: &str, start: usize, end: usize) -> bool {
    let after = &line[end..];
    if after.trim().is_empty() {
        // A bracket can follow on the next line.
        return line[..start].trim().is_empty();
    }
    let is_attribute = line.trim_start().starts_with('<')
        && ["name", "key", "id"].iter().any(|name| {
            let before = line[..start].strip_suffix(['"', '\'']);
            before.is_some_and(|before| before.ends_with(&format!(" {name}=")))
        });
    if is_attribute {
        return true;
    }
    if !after.starts_with([' ', '\t']) {
        return false;
    }
    let is_quoted = after.trim_start().starts_with('"');
    if !is_quoted && !line[..start].trim().is_empty() && !line.trim_start().starts_with(['s', 't'])
    {
        return false;
    }
    let value = after.split(" #").next().unwrap_or(after).trim();
    let mut before = line[..start].split_whitespace();
    let is_first = match before.next() {
        Some("set" | "setenv" | "typeset") => before.all(|word| word.starts_with('-')),
        first => first.is_none(),
    };
    value.starts_with('"')
        || (is_first && !value.is_empty() && !value.contains(char::is_whitespace))
}

/// Where a path or a unit ends that only mentions the name, as in `/run/secrets/db` and
/// `install-secrets.service`.
fn end_of_mention(line: &str, name: Name) -> Option<usize> {
    let is_end = |c: char| {
        c.is_whitespace() || matches!(c, '"' | '\'' | '`' | ',' | ';' | ')' | '<' | '>' | '=')
    };
    let start = line[..name.start].trim_end_matches(|c| !is_end(c)).len();
    let end = line[name.end..]
        .find(is_end)
        .map_or(line.len(), |length| name.end + length);
    let word = &line[start..end];
    if is_variable_mention(line, name)
        || (line[name.start..name.end].ends_with("-stdin")
            && !line[name.end..].starts_with(['%', '=']))
    {
        return Some(name.end);
    }
    // Such as `s/@TOKEN@/hunter2/` for sed.
    if word.starts_with("s/") {
        return None;
    }
    let units = [".service", ".socket", ".timer", ".mount", ".target"];
    if units.iter().any(|unit| word.ends_with(unit)) && !line[end..].starts_with('=') {
        return Some(end);
    }
    let is_url = word.contains("://");
    let is_path = line[start..name.start].contains('/') && !is_url;
    // `"/run/secrets": {` is a name, and `/run/secrets/a:x` can be one.
    let is_name = is_assigned(line, end) && !line[end..].starts_with("</");
    let is_named = is_name || word.contains(':');
    let is_name_field = line[..start].ends_with("--name ");
    (is_path && !is_named && !is_name_field && !has_last_word(&line[end..])).then_some(end)
}

/// Whether one word is all that follows a path, as in `etcdctl put /app/token hunter2`. Another path,
/// a flag or a number is more often about the file.
fn has_last_word(after: &str) -> bool {
    let word = after.trim_matches(|c: char| c.is_whitespace() || matches!(c, '"' | '\''));
    after.contains(' ')
        && !word.is_empty()
        && !word.contains(|c: char| c.is_whitespace() || matches!(c, '/' | '$'))
        && !word.starts_with(|c: char| c.is_ascii_digit() || "-|&;<>(){}[],=#.".contains(c))
}

/// Whether a name field such as `name=` holds a sensitive name.
pub fn has_sensitive_value(line: &str) -> bool {
    let end = line.find([':', '=', '>']).map_or(0, |at| at + 1);
    let is_name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ' ');
    line[end..].split(|c: char| !is_name(c)).any(is_sensitive)
}

/// Whether a name is only a variable that is used, such as `$TOKEN` in `[ -z "$TOKEN" ]`. Some
/// languages assign to a name with a dollar sign, and what a variable is compared with counts too.
fn is_variable_mention(line: &str, name: Name) -> bool {
    let is_name = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let before = line[..name.start].trim_end_matches(is_name);
    if !before.ends_with('$') && !before.ends_with("${") {
        return false;
    }
    let rest = line[name.end..].trim_start_matches(is_name);
    if rest.starts_with(":?") {
        return true;
    }
    let next = rest.trim_start_matches(['"', '\'', '}', ' ']);
    // Such as `my ($user, $token) = …`, and `[ "$token" = a ] || [ "$1" = "b" ]`.
    let is_assigned_later = [") =", " = ", " == ", " != ", "= \"", "grep ", " in "]
        .iter()
        .any(|sign| rest.contains(sign));
    if is_assigned_later {
        return false;
    }
    let is_used = |c: char| matches!(c, '@' | ']' | ')' | ';' | '|' | '&' | '>' | '/' | ',');
    next.is_empty() || next.starts_with(is_used) || is_url_or_flag(next)
}

fn is_url_or_flag(text: &str) -> bool {
    ["https://", "http://", "--"]
        .iter()
        .any(|start| text.starts_with(start))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_word_can_be_found() {
        for word in WORDS.iter().chain(SPACED_WORDS) {
            let found = find(&format!("x {word}=a"), 0, Context::default());
            assert_eq!(found.map(|name| name.start), Some(2), "{word}");
        }
        for word in SHORT_WORDS {
            let found = find(&format!("?x&{word}=a"), 0, Context::default());
            assert!(found.is_some(), "{word}");
        }
    }

    #[test]
    fn names_are_split_into_words() {
        for name in [
            "dbPass",
            "DB_PASS",
            "db-pass",
            "DBPASS",
            "rootpw",
            "bindpw",
            "stripe_key",
            "wep_key0",
            "smtpAuth",
            "login_otp",
            "wifipsk",
            "wifipskfile",
            "wifiPskId",
            "wifipskId",
            "WPAPskInfo",
            "WPA_PSK",
            "psks",
            "tokenizer_token",
            "upskillToken",
        ] {
            assert!(is_sensitive(name), "{name}");
        }
        for name in [
            "bypass",
            "proxy_pass",
            "compass",
            "public_key",
            "hostKey",
            "sort-key",
            "keyboard",
            "monkey",
            "author",
            "spinner",
            "compat",
            "upskill",
            "UPSKILL",
            "httpSkipVerify",
            "topsky",
            "secretary",
            "tokenizer",
        ] {
            assert!(!is_sensitive(name), "{name}");
        }
    }
}
