//! Finds values that look like secrets by themselves, such as API tokens and passwords in URLs.

use super::HIDDEN;
use super::values::is_safe;

/// Hides what looks like a secret by itself, whatever its name is.
pub fn hide_shapes(text: &str) -> String {
    hide_random_words(&hide_url_secrets(text))
}

/// Hides what follows the name of a scheme, such as `Basic dXNlcjpwYXNz` and `{PLAIN}hunter2`.
pub fn hide_after_scheme(line: &str) -> String {
    let is_base64 = |word: &str| {
        word.len() >= 8
            && word.len().is_multiple_of(4)
            && word.contains(|c: char| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '=')
    };
    let find = |scheme: &str| line.find(scheme).map(|at| at + scheme.len());
    let start = find("Basic ")
        .filter(|at| is_base64(&line[*at..end_of_word(line, *at)]))
        .or_else(|| {
            [
                "{PLAIN}",
                "{CLEAR}",
                "{CLEARTEXT}",
                "{CRYPT}",
                "{SSHA}",
                "{SHA}",
            ]
            .into_iter()
            .find_map(find)
        });
    match start.map(|start| (start, end_of_word(line, start))) {
        Some((start, end)) if start < end => {
            format!("{}{HIDDEN}{}", &line[..start], &line[end..])
        }
        _ => line.to_owned(),
    }
}

fn end_of_word(line: &str, start: usize) -> usize {
    line[start..]
        .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ':' | ',' | ';'))
        .map_or(line.len(), |length| start + length)
}

/// The starts of links that let anyone with the link post or sign in.
const SECRET_LINKS: &[&str] = &[
    "hooks.slack.com/services/",
    "hooks.slack.com/workflows/",
    "discord.com/api/webhooks/",
    "discordapp.com/api/webhooks/",
    "api.telegram.org/bot",
    "hc-ping.com/",
    "maker.ifttt.com/trigger/",
    "webhook.office.com/webhookb2/",
];

/// How much of a URL to read, because a file can be one long line.
const MAX_URL: usize = 5000;

/// Hides the password in `scheme://user:password@host`, the token in `https://token@host`, and the
/// path of a link that is a secret itself.
pub fn hide_url_secrets(line: &str) -> String {
    let mut shown = String::new();
    let mut rest = line;
    while let Some(at) = rest.find("://") {
        let (before, after) = rest.split_at(at + 3);
        shown.push_str(before);
        let is_http = ["http://", "https://"]
            .iter()
            .any(|end| before.ends_with(end));
        let url = &after[..after.floor_char_boundary(MAX_URL)];
        // The other quote can be part of the password.
        let scheme = before[..at].trim_end_matches(|c: char| c.is_ascii_alphanumeric() || c == '+');
        let quote = scheme
            .chars()
            .next_back()
            .filter(|c| matches!(c, '"' | '\''));
        let is_quote = |c| quote.map_or(matches!(c, '"' | '\''), |quote| c == quote);
        let end = url
            .find(|c: char| c.is_whitespace() || is_quote(c) || matches!(c, '<' | '>'))
            .unwrap_or(url.len());
        let url = &url[..end];
        rest = &after[end..];
        if let Some(link) = SECRET_LINKS.iter().find(|link| url.contains(**link)) {
            let end = url.find(link).unwrap_or(0) + link.len();
            shown.push_str(&url[..end]);
            if end < url.len() {
                shown.push_str(HIDDEN);
            }
            continue;
        }
        // A link can hold another one, so only what is before the host is done.
        let Some((user, secret, host)) = login(url) else {
            rest = after;
            continue;
        };
        rest = &after[host..];
        match secret {
            Some(secret) if is_safe(secret) => shown.push_str(&after[..host]),
            Some(_) => shown.push_str(&format!("{user}:{HIDDEN}@")),
            None if is_http && user != "git" && !is_safe(user) => {
                shown.push_str(&format!("{HIDDEN}@"));
            }
            None => shown.push_str(&after[..host]),
        }
    }
    shown + rest
}

/// The user in `user:password@host/path`, the password if there is one, and where the host starts.
fn login(url: &str) -> Option<(&str, Option<&str>, usize)> {
    let host_end = url.find(['/', '?', '#']).unwrap_or(url.len());
    if let Some(at) = url[..host_end].rfind('@') {
        return Some(match url[..at].split_once(':') {
            Some((user, secret)) => (user, Some(secret), at + 1),
            None => (&url[..at], None, at + 1),
        });
    }
    // A password can hold a slash that nobody escaped. After a host there would be a port.
    let (user, rest) = url[..host_end].split_once(':')?;
    let is_port = !rest.is_empty() && rest.bytes().all(|byte| byte.is_ascii_digit());
    if is_port || user.starts_with('[') {
        return None;
    }
    let at = url.rfind('@')?;
    Some((user, Some(&url[user.len() + 1..at]), at + 1))
}

/// The letters that often follow each letter, from `a` to `z`, in words and names from nixpkgs.
const COMMON_NEXT: [&str; 26] = [
    "bcdfgiklmnprstuvy",
    "aeilorsu",
    "acehikloprstu",
    "abdefilorsu",
    "abcdefgilmnoprstvwxy",
    "aefilorstu",
    "aehilnorsu",
    "aeiortu",
    "abcdefgklmnoprstvxz",
    "ao",
    "aeios",
    "adeilopstuy",
    "abeilmopstu",
    "acdefgiknostuv",
    "abcdfgiklmnoprstuvwx",
    "abcdehiloprstuy",
    "tu",
    "acdegiklmnoprstuvy",
    "acdehiklmopstuy",
    "acdehilmoprstuy",
    "abcdegilmnprst",
    "aei",
    "aeio",
    "efipt",
    "anpst",
    "e",
];

/// The starts of tokens that say what they are, however short the rest is.
const TOKEN_PREFIXES: &[&str] = &[
    "ghp_",
    "gho_",
    "ghs_",
    "ghu_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "gldt-",
    "glrt-",
    "glcbt-",
    "glptt-",
    "glft-",
    "glimt-",
    "glagent-",
    "gloas-",
    "glsoat-",
    "glffct-",
    "GR1348941",
    "sk-",
    "sk_live_",
    "sk_test_",
    "sk_prod_",
    "rk_live_",
    "rk_test_",
    "rk_prod_",
    "xox",
    "xapp-",
    "AKIA",
    "ASIA",
    "ABIA",
    "ACCA",
    "AIza",
    "hf_",
    "api_org_",
    "npm_",
    "pypi-",
    "dop_v1_",
    "doo_v1_",
    "dor_v1_",
    "tskey-",
    "ntn_",
    "shpat_",
    "shpca_",
    "shppa_",
    "shpss_",
    "SG.",
    "hvs.",
    "hvb.",
    "dapi",
    "lin_api_",
    "pscale_",
    "pul-",
    "rubygems_",
    "glc_",
    "glsa_",
    "sntrys_",
    "sntryu_",
    "tfp_",
    "sm_aat_",
    "sm_pat_",
    "sm_sat_",
    "ops_ey",
    "A3-",
    "AGE-SECRET-KEY-",
    "PMAK-",
    "NRAK-",
    "key-",
    "EZAK",
    "EZTK",
    "HRKU-",
    "pplx-",
    "ico-",
    "pnu_",
    "sgp_",
    "dp.pt.",
    "access-sandbox-",
    "access-development-",
    "access-production-",
    "live_",
    "FLWSECK",
    "duffel_",
    "fio-u-",
    "dnkey-",
];

/// Hides words that look generated, such as API tokens and password hashes.
pub fn hide_random_words(line: &str) -> String {
    let is_word = |c: char| {
        c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '_' | '-' | '$' | '.' | '%' | '~')
    };
    let mut shown = String::new();
    let mut rest = line;
    while let Some(start) = rest.find(is_word) {
        let (before, word) = rest.split_at(start);
        let end = word.find(|c: char| !is_word(c)).unwrap_or(word.len());
        shown.push_str(before);
        let word_start = line.len() - word.len();
        let (word, after) = word.split_at(end);
        shown.push_str(&hide_random(&line[..word_start], word));
        rest = after;
    }
    shown + rest
}

/// Hides a word if it is random. In a path, only the parts that are.
fn hide_random(before: &str, word: &str) -> String {
    if !looks_random(word) || is_public(before, word) {
        return word.to_owned();
    }
    let parts: Vec<&str> = word.split('/').collect();
    let (random, plain): (Vec<&str>, Vec<&str>) = parts.iter().partition(|part| looks_random(part));
    let (odd, all) = oddness_of_all(&plain.join("/"));
    // Base64 can hold slashes too, but what is between them does not read like words.
    let is_path = parts.len() > 1 && !random.is_empty() && all >= 4 && odd * 4 <= all;
    if !is_path {
        return HIDDEN.to_owned();
    }
    let shown: Vec<&str> = parts
        .iter()
        .map(|part| if looks_random(part) { HIDDEN } else { part })
        .collect();
    shown.join("/")
}

/// Whether a text looks random and is not a checksum, for a text that was put together from pieces.
pub fn is_generated(text: &str) -> bool {
    looks_random(text) && !is_public("", text)
}

/// Such as `3f1b6c1e-52a7-4b8e-9c0d-1d2e3f4a5b6c`.
fn is_uuid(word: &str) -> bool {
    word.len() == 36
        && word.bytes().enumerate().all(|(at, byte)| {
            if matches!(at, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

/// Whether a random word is one that everyone may see, going by what is around it.
fn is_public(before: &str, word: &str) -> bool {
    let lower = before.to_ascii_lowercase();
    let is_name_of = |names: &[&str]| {
        let name = lower.trim_end_matches([' ', '\t', '=', ':', '"', '\'', '>', '[']);
        names.iter().any(|end| name.ends_with(end))
    };
    let is_checksum = [
        ("sha1-", 27),
        ("sha256-", 43),
        ("sha384-", 64),
        ("sha512-", 86),
    ]
    .iter()
    .any(|(start, length)| {
        word.strip_prefix(start)
            .is_some_and(|rest| rest.len() == *length)
    });
    let is_only_hex = |length| {
        let mut random = word
            .split(['/', '.'])
            .filter(|part| looks_random(part))
            .peekable();
        random.peek().is_some() && random.all(|part| part.len() == length && is_hex(part))
    };
    let is_commit = is_only_hex(40)
        && (is_name_of(&["rev", "revision", "commit"])
            || ["/archive/", "/commit/", "/tree/", "/blob/"]
                .iter()
                .any(|at| word.contains(at)));
    let is_store = word
        .strip_prefix("/nix/store/")
        .is_some_and(|rest| rest.as_bytes().get(32) == Some(&b'-') && !looks_random(&rest[33..]));
    // A UUID under `uuid` can be the password of a proxy, so only the spellings for disks count.
    let is_disk = (is_uuid(word) && before.ends_with("UUID="))
        || word
            .strip_prefix("/dev/disk/by-")
            .and_then(|rest| rest.split_once("uuid/"))
            .is_some_and(|(_, id)| is_uuid(id));
    let is_ssh_key = word.starts_with("AAAA")
        && [
            "ssh-ed25519 ",
            "ssh-rsa ",
            "nistp256 ",
            "nistp384 ",
            "nistp521 ",
            "@openssh.com ",
        ]
        .iter()
        .any(|kind| before.ends_with(kind));
    is_checksum
        || is_commit
        || is_store
        || is_disk
        || is_ssh_key
        || (word.len() == 64 && is_hex(word) && lower.ends_with("sha256:"))
        || (word.len() == 43 && before.ends_with("SHA256:"))
        || (word.len() == 62 && word.starts_with("age1"))
        || (is_name_of(&["publickey", "public_key", "public-key"])
            && (word.len() == 43 || word.starts_with("AAAA"))
            && !has_token_prefix(word))
        || (word.len() == 43 && lower.contains("public-keys") && before.ends_with(':'))
}

fn is_hex(word: &str) -> bool {
    word.len() >= 32 && word.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// A long run with enough digits, even one whose letters are in order, such as `abc123`.
fn is_long_with_digits(run: &str) -> bool {
    let digits = run.bytes().filter(u8::is_ascii_digit).count();
    run.len() >= 24 && digits < run.len() && digits * 8 >= run.len()
}

/// How unlike a word a run of letters and digits is: how many neighbours do not usually follow each
/// other, out of how many. In a word it is few, and in generated text about seven of ten.
fn oddness(run: &str) -> (usize, usize) {
    let odd = run.as_bytes().windows(2).filter(|pair| {
        let (a, b) = (pair[0], pair[1]);
        if a.is_ascii_alphabetic() && b.is_ascii_alphabetic() {
            let next = COMMON_NEXT[usize::from(a.to_ascii_lowercase() - b'a')];
            // A letter repeated is more often filler, such as `XXXXXX`.
            a != b && !next.as_bytes().contains(&b.to_ascii_lowercase())
        } else {
            a.is_ascii_alphabetic() != b.is_ascii_alphabetic()
        }
    });
    (odd.count(), run.len().saturating_sub(1))
}

/// The same for every run in a text together.
pub fn oddness_of_all(text: &str) -> (usize, usize) {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .map(oddness)
        .fold((0, 0), |sum, next| (sum.0 + next.0, sum.1 + next.1))
}

/// Whether a token that says what it is starts anywhere in a word.
fn has_token_prefix(word: &str) -> bool {
    let bytes = word.as_bytes();
    let starts_part = |at: &usize| *at == 0 || !bytes[at - 1].is_ascii_alphanumeric();
    (0..word.len()).filter(starts_part).any(|at| {
        let part = &word[at..];
        let mut starts = TOKEN_PREFIXES.iter();
        starts.any(|prefix| part.strip_prefix(prefix).is_some_and(is_rest_of_token))
    })
}

fn is_rest_of_token(rest: &str) -> bool {
    let rest = rest.split('/').next().unwrap_or_default();
    let (odd, pairs) = oddness_of_all(rest);
    let digits = rest.bytes().filter(u8::is_ascii_digit).count();
    rest.len() >= 8 && ((odd * 4 >= pairs && odd > 1) || digits >= 10)
}

/// Whether a word holds a UUID, or groups of the same length, as recovery codes have.
fn is_in_groups(word: &str) -> bool {
    // Four groups of four and what is between them.
    if word.len() < 19 {
        return false;
    }
    let mut same = 0;
    let mut start = 0;
    let mut lengths = [0; 5];
    let mut at = 0;
    for group in word.split(|c: char| !c.is_ascii_alphanumeric()) {
        let end = at + group.len();
        if same > 0 && group.len() == lengths[4] {
            same += 1;
        } else {
            same = 1;
            start = at;
        }
        lengths.rotate_left(1);
        lengths[4] = group.len();
        let is_uuid_shape = lengths == [8, 4, 4, 4, 12] && is_uuid(&word[end - 36..end]);
        let text = &word[start..end];
        if is_uuid_shape || (group.len() >= 4 && same >= 4 && are_codes(text, same)) {
            return true;
        }
        at = end + 1;
    }
    false
}

/// Whether groups of the same length are codes and not words.
fn are_codes(groups: &str, count: usize) -> bool {
    let (odd, pairs) = oddness_of_all(groups);
    let is_number = groups
        .split(|c: char| !c.is_ascii_alphanumeric())
        .all(|group| group.len() >= 5 && group.bytes().all(|byte| byte.is_ascii_digit()));
    (odd >= 4 && odd * 10 >= pairs * 3) || (count >= 6 && is_number)
}

pub fn looks_random(word: &str) -> bool {
    if !word.is_ascii() {
        // The checks below cut the word by bytes.
        return word.split(|c: char| !c.is_ascii()).any(looks_random);
    }
    let is_password_hash = word.len() > 20
        && word.starts_with('$')
        && word[1..].find('$').is_some_and(|at| (1..=8).contains(&at));
    if is_password_hash {
        return true;
    }
    if has_token_prefix(word) || is_in_groups(word) {
        return true;
    }
    let (mut all_odd, mut all, mut length) = (0, 0, 0);
    for run in word.split(|c: char| !c.is_ascii_alphanumeric()) {
        let (odd, pairs) = oddness(run);
        let digits = run.bytes().filter(u8::is_ascii_digit).count();
        let is_hex_id = run.len() >= 16
            && digits > 0
            && digits < run.len()
            && run.bytes().all(|b| b.is_ascii_hexdigit());
        let least = if run.len() < 16 { 45 } else { 40 };
        // Shorter hex is a shortened commit, as in the version of a NixOS system.
        let is_short_hex = run.len() < 16 && run.bytes().all(|b| b.is_ascii_hexdigit());
        if is_hex(run)
            || is_long_with_digits(run)
            || is_hex_id
            || (run.len() >= 12 && !is_short_hex && odd * 100 >= pairs * least)
        {
            return true;
        }
        all_odd += odd;
        all += pairs;
        length += run.len();
    }
    // Generated text with `-`, `_`, `+` or `/` in it can have no long run.
    length >= 16 && all_odd >= 8 && all_odd * 2 >= all
}

#[cfg(test)]
mod tests {
    use crate::redact::{HIDDEN, redact};

    fn redact_line(line: &str) -> String {
        redact("app.conf", &[line.to_owned()]).remove(0)
    }

    /// Text that is as random as a token, but the same on every run.
    fn generated(letters: &str, length: usize, seed: u64) -> String {
        let letters = letters.as_bytes();
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            letters[usize::try_from(state >> 33).unwrap() % letters.len()] as char
        };
        (0..length).map(|_| next()).collect()
    }

    const LOWER: &str = "abcdefghijklmnopqrstuvwxyz0123456789";
    const HEX: &str = "0123456789abcdef";
    const BASE64: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    #[test]
    fn generated_values_are_hidden_under_any_name() {
        let shapes = [
            (LOWER, 16, 90),
            (&LOWER[..26], 32, 90),
            (&BASE64[..62], 16, 90),
            (&BASE64[..62], 32, 99),
            (&BASE64[..52], 32, 95),
            (BASE64, 43, 99),
            (HEX, 16, 95),
            (HEX, 40, 100),
        ];
        for (letters, length, least) in shapes {
            let hidden = (1..=500)
                .filter(|seed| {
                    let secret = generated(letters, length, *seed);
                    !redact_line(&format!("value = {secret}")).contains(&secret)
                })
                .count();
            assert!(
                hidden >= least * 5,
                "{hidden} of 500 hidden: {length} of {letters}"
            );
        }
    }

    #[test]
    fn tokens_are_hidden_by_how_they_start() {
        for (start, rest) in [("hf_", 34), ("sk_live_", 12), ("glrt-", 20), ("xoxb-", 24)] {
            let secret = format!("{start}{}", generated(LOWER, rest, 7));
            assert_eq!(
                redact_line(&format!("id: {secret}")),
                format!("id: {HIDDEN}")
            );
        }
    }

    #[test]
    fn letters_outside_ascii_do_not_stop_the_search() {
        let secret = generated(LOWER, 32, 7);
        let hidden = redact_line(&format!("password = /é/3f1b6c1e-52a7…4b8e/é{secret}é"));
        assert!(!hidden.contains(&secret), "{hidden}");
        assert_eq!(
            redact_line("password_file = /srv/é…é/éa-bbbb-cccc-dddd-é/x"),
            "password_file = /srv/é…é/éa-bbbb-cccc-dddd-é/x"
        );
    }

    #[test]
    fn tokens_are_hidden_inside_longer_words() {
        let uuid = "3f1b6c1e-52a7-4b8e-9c0d-1d2e3f4a5b6c";
        let codes = "qzxj-vbkw-xqhf-gwzk";
        let token = format!("xoxb-{}", generated("0123456789", 24, 7));
        for secret in [uuid, codes, &token] {
            for line in [
                format!("my_app_{secret}_prod"),
                format!("server-key-{secret}-office"),
                format!("config.{secret}"),
                format!("publicKey = {secret}"),
            ] {
                assert!(!redact_line(&line).contains(secret), "{line}");
            }
        }
    }

    #[test]
    fn names_that_look_odd_are_shown() {
        for line in [
            "perl5.40.0-Function-Parameters-2.002004",
            "perl5.38.2-DateTime-Format-Pg-0.16014-devdoc",
            "nixos-system-nixos-25.11.12484.b6018f87da91",
            "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-CHACHA20-POLY1305",
            "CONFIG_HAVE_ARCH_TRANSPARENT_HUGEPAGE_PUD=y",
            "mktemp --directory wrappers.XXXXXXXXXX",
            "/nix/store/…-security-wrapper-chsh-x86_64-unknown-linux-musl/bin/x",
            "sk-learn-pipeline-tools",
            "libxfce4util qtquick3dphysics libkmahjongg v4l2loopback",
            "python3.13-azure-mgmt-sql vscode-extension-dotjoshjohnson-xml",
        ] {
            assert_eq!(redact_line(line), line);
        }
    }

    #[test]
    fn public_values_are_shown() {
        let hex = |length| generated(HEX, length, 3);
        let base64 = |length| generated(BASE64, length, 3);
        let uuid = "3f1b6c1e-52a7-4b8e-9c0d-1d2e3f4a5b6c";
        for line in [
            format!("rev = \"{}\"", hex(40)),
            format!(
                "https://github.com/NixOS/nixpkgs/archive/{}.tar.gz",
                hex(40)
            ),
            format!("hash = \"sha256-{}=\"", base64(43)),
            format!("image = nginx@sha256:{}", hex(64)),
            format!("ssh-ed25519 AAAA{} me@host", base64(64)),
            format!("PublicKey = {}=", base64(43)),
            format!("trusted-public-keys = cache.example.org-1:{}=", base64(43)),
            format!("/dev/disk/by-uuid/{uuid} / ext4"),
            format!("root=PARTUUID={uuid}"),
        ] {
            assert_eq!(redact_line(&line), line);
        }
        // Elsewhere a UUID can be a password, as in the users of a proxy.
        assert_eq!(
            redact_line(&format!("uuid: {uuid}")),
            format!("uuid: {HIDDEN}")
        );
        assert_eq!(
            redact_line(&format!("id: {}", hex(40))),
            format!("id: {HIDDEN}")
        );
        assert_eq!(
            redact_line(&format!("prev = {}", base64(43))),
            format!("prev = {HIDDEN}")
        );
    }

    #[test]
    fn a_path_keeps_the_parts_that_are_words() {
        let id = generated(HEX, 20, 5);
        assert_eq!(
            redact_line(&format!("https://example.org/hook/{id}/run")),
            format!("https://example.org/hook/{HIDDEN}/run")
        );
    }
}
