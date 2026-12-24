//! Tells what a value is, because not every value after a sensitive name is a secret.

use super::names::Kind;
use super::shapes::looks_random;

/// What can follow a sensitive word without being a secret, such as `PasswordAuthentication no`.
const PLAIN_VALUES: &[&str] = &["yes", "no", "true", "false", "on", "off", "null", "none"];

/// The ways to sign in that can follow `auth`.
const METHODS: &[&str] = &[
    "basic",
    "digest",
    "plain",
    "login",
    "md5",
    "ldap",
    "pam",
    "oauth2",
    "trust",
    "peer",
    "ident",
    "required",
    "optional",
    "system",
    "any",
    "sasl",
    "tls",
    "ssl",
    "starttls",
    "cram-md5",
    "gssapi",
    "ntlm",
    "scram-sha-256",
    "external",
    "internal",
    "default",
    "auto",
    "enabled",
    "disabled",
];

/// Commands that print a secret from somewhere else. Their arguments say where it is.
const READERS: &[&str] = &[
    "cat ",
    "<",
    "op read ",
    "pass show ",
    "systemd-creds cat ",
    "sops ",
    "security find-",
    "tr -d ",
    "head ",
];

/// Lookups of a variable in a program.
const VARIABLES: &[&str] = &[
    "os.environ[",
    "os.getenv(",
    "getenv(",
    "process.env.",
    "$ENV{",
    "ENV[",
    "ENV.fetch(",
    "std::env::var(",
    "getpass.getpass(",
];

pub fn is_plain(value: &str, kind: Kind) -> bool {
    let lower = value.to_ascii_lowercase();
    PLAIN_VALUES.contains(&lower.as_str())
        || (kind == Kind::Single
            && (METHODS.contains(&lower.as_str())
                || (!value.is_empty()
                    && value.len() < 4
                    && value.bytes().all(|byte| byte.is_ascii_digit()))))
}

/// Whether a value only says where the secret is: a path, a variable or a command that reads it.
pub fn is_safe(value: &str) -> bool {
    let value = value.trim_matches(['"', '\'']);
    is_path(value) || is_variable(value) || is_reader(value) || is_lookup(value)
}

pub fn is_path(value: &str) -> bool {
    // Anything can start with a slash, so a path has to have two parts, or start in a known folder.
    // Such as `token:/run/secrets/token` for systemd's LoadCredential, and its `%d/token`.
    let path = match value.split_once(":/") {
        Some((name, _)) if !name.is_empty() && name.chars().all(is_word) => {
            &value[name.len() + 1..]
        }
        _ => value,
    };
    let path = path.strip_prefix('-').unwrap_or(path);
    let (path, is_in_folder) = match path.split_once('/') {
        Some((start, _)) if start == "%d" || is_folder_variable(start) => {
            (&path[start.len()..], true)
        }
        Some(("~", rest)) => (&path[1..], rest.starts_with('.')),
        _ => (path, false),
    };
    path.starts_with('/')
        && (is_in_folder || path[1..].contains('/'))
        && !path[1..].split('/').any(|part| part.contains(':'))
        && !path.starts_with("//")
        && !path.contains(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';'))
        && !looks_random(path)
}

/// Such as `$CREDENTIALS_DIRECTORY`. Anything can follow another variable.
fn is_folder_variable(start: &str) -> bool {
    is_variable(start)
        && ["DIR", "PATH", "HOME", "ROOT", "CREDENTIALS"]
            .iter()
            .any(|word| start.contains(word))
}

fn is_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')
}

/// Such as `$TOKEN` and `${TOKEN:-}`. A password can start with a dollar sign too, so only the usual
/// way to write a variable counts.
fn is_variable(value: &str) -> bool {
    let Some(name) = value.strip_prefix('$') else {
        return false;
    };
    if name.len() == 1 && name.bytes().all(|byte| byte.is_ascii_digit()) {
        return true;
    }
    let is_name = |name: &str| {
        name.len() > 1
            && name.starts_with(|c: char| c.is_ascii_uppercase() || c == '_')
            && name
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
    };
    match name
        .strip_prefix('{')
        .and_then(|name| name.strip_suffix('}'))
    {
        Some(name) => is_name(name.trim_end_matches([':', '-', '?'])),
        None => is_name(name),
    }
}

fn is_reader(value: &str) -> bool {
    let command = value
        .strip_prefix("$(")
        .or_else(|| value.strip_prefix('('))
        .and_then(|command| command.strip_suffix(')'));
    command.is_some_and(|command| {
        READERS.iter().any(|reader| command.starts_with(reader))
            && !command.contains(['|', ';', '&', '(', '`'])
            && !command.contains("<<")
            && !["--session", "--set", " -p ", "--password", "--token"]
                .iter()
                .any(|flag| command.contains(flag))
            && !command.split(is_not_word).any(looks_random)
    })
}

fn is_not_word(c: char) -> bool {
    !is_word(c) && c != '/'
}

fn is_lookup(value: &str) -> bool {
    VARIABLES.iter().any(|lookup| {
        value.strip_prefix(lookup).is_some_and(|name| {
            let name = name.trim_end_matches([']', ')', '}']);
            // A second argument would be the value to use without the variable.
            name.trim_matches(['"', '\'']).chars().all(is_word)
        })
    })
}

/// The first argument of a text, and where the next one starts. A quote that is still open from
/// before the text ends the argument.
pub fn first_argument(text: &str) -> (&str, usize) {
    let mut quote = None;
    let mut brackets = 0_usize;
    for (at, c) in text.char_indices() {
        match (quote, c) {
            (Some(open), _) if c == open => quote = None,
            (Some(_), _) => {}
            (None, '"' | '\'') if brackets == 0 => return (&text[..at], at + 1),
            (None, '"' | '\'') => quote = Some(c),
            (None, '(' | '{' | '[') => brackets += 1,
            (None, ')' | '}' | ']') if brackets == 0 => return (&text[..at], at),
            (None, ')' | '}' | ']') => brackets -= 1,
            (None, ',' | ';') if brackets == 0 => return (&text[..at], at + 1),
            (None, _) if c.is_whitespace() && brackets == 0 => return (&text[..at], at),
            _ => {}
        }
    }
    (text, text.len())
}
