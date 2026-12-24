//! Checks what must hold for any name, path or message, with made-up ones.

use proptest::collection::vec;
use proptest::prelude::*;
use proptest::sample::select;

use super::*;

/// Text made of what terminals and tack itself give a meaning to, next to any other characters.
fn text() -> impl Strategy<Value = String> {
    let piece = prop_oneof![
        any::<char>().prop_map(String::from),
        select(vec![
            "\n",
            "\r",
            "\t",
            "\x1b[2K",
            "\x1b[1A",
            "\u{9b}2J",
            "\x1b]0;x\x07",
            "\x08",
            "\u{202e}",
            "\u{2066}",
            "\u{200b}",
            "\u{f0000}",
            "\"",
            "\\",
            "    }",
            "EOT",
            "Plan: 0 to add",
            " = ",
            "?",
            "&",
            "=",
            "-",
            "://",
            "@",
            "/nix/store/",
            "sha256-",
            "rev=",
            "github:a/b/",
            "password",
            "0123456789abcdef0123456789abcdef",
            "3ce51765a1e69f25590e2831fc5f7f289ba55da2",
        ])
        .prop_map(str::to_owned),
    ];
    vec(piece, 0..12).prop_map(|pieces| pieces.concat())
}

/// Every secret has `leak` in it, and nothing about its form gives it away.
fn secret() -> impl Strategy<Value = String> {
    "[a-z0-9]{0,6}leak[a-z0-9]{0,6}"
}

/// A flake's URL with a secret in it, and what has to stay readable.
fn url() -> impl Strategy<Value = (String, Vec<&'static str>)> {
    const REVISION: &str = "rev=3ce51765a1e69f25590e2831fc5f7f289ba55da2";
    const HASH: &str = "narHash=sha256-YWNIHXWjAmJWjccwfeIYLyHBrdvX8SKlo%2B%2BT8YwPC90%3D";
    let public = || {
        proptest::sample::subsequence(
            vec!["ref=main", REVISION, HASH, "dir=sub", "lastModified=1"],
            0..=5,
        )
    };
    let name = select(vec![
        "access_token",
        "private_token",
        "sig",
        "key",
        "X-Amz-Signature",
        "auth",
    ]);
    let scheme = select(vec![
        "git+https",
        "https",
        "git+ssh",
        "tarball+https",
        "http",
    ]);
    (scheme, public(), public(), name, secret(), any::<bool>()).prop_map(
        |(scheme, before, after, name, secret, is_login)| {
            let mut settings: Vec<String> = before.iter().map(|s| (*s).to_owned()).collect();
            let login = if is_login {
                format!("bob:{secret}@")
            } else {
                settings.push(format!("{name}={secret}%2B{secret}"));
                String::new()
            };
            settings.extend(after.iter().map(|s| (*s).to_owned()));
            let settings = settings.join("&");
            let url = format!("{scheme}://{login}example.org/repo?{settings}");
            (url, [before, after].concat())
        },
    )
}

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn nothing_can_control_the_terminal(name in text(), other in text()) {
        let one_line = [
            package(&name),
            version(&name, &other),
            file(&name),
            link_target(&name, &other),
            path(Path::new(&name)),
        ];
        for shown in &one_line {
            prop_assert!(!shown.contains(is_unsafe), "{shown:?}");
        }
        // Nothing inside the quotes can seem to end them.
        for shown in &one_line[..4] {
            let inside = shown.strip_prefix('"').and_then(|rest| rest.strip_suffix('"')).unwrap();
            let unescaped = inside.replace("\\\\", "").replace("\\\"", "");
            prop_assert!(!unescaped.contains('"'), "{shown}");
        }
        let shown = message(&name);
        prop_assert!(!shown.contains(|c| is_unsafe(c) && !matches!(c, '\n' | '\t')), "{shown:?}");
        prop_assert_eq!(shown.split('\n').count(), name.lines().count().max(1));
    }

    #[test]
    fn a_secret_in_a_url_is_hidden_and_the_rest_is_not(
        (url, public) in url(),
        (before, after) in select(vec![
            ("    '", "' (2026-12-24)"),
            ("  → '", "'"),
            ("error: unable to download '", "': HTTP error 404"),
            ("       … while fetching the input '", "'"),
            ("cannot build ", "#my-host (exit status: 1)"),
            ("warning: Git tree \"", "\" is dirty"),
            ("(", ")."),
        ]),
    ) {
        let line = format!("{before}{url}{after}");
        let shown = message(&line);
        prop_assert!(!shown.contains("leak"), "{line}\n{shown}");
        prop_assert!(shown.starts_with(before), "{line}\n{shown}");
        for setting in public {
            prop_assert!(shown.contains(setting), "{setting} in {line}\n{shown}");
        }
    }

    #[test]
    fn a_name_without_secrets_is_shown_as_it_is(
        words in vec(select(vec!["python3", "secret", "token", "curl", "x11", "getty@tty1", "ca"]), 1..5),
        number in "[0-9]{1,2}(\\.[0-9]{1,3}){0,3}",
    ) {
        let name = words.join("-");
        prop_assert_eq!(package(&name), format!("{:?}", name));
        prop_assert_eq!(version(&name, &number), format!("{:?}", number));
        prop_assert_eq!(file(&format!("etc/{name}.conf")), format!("\"etc/{name}.conf\""));
    }
}
