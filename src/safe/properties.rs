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
            "\"",
            "\\",
            "    }",
            "EOT",
            "Plan: 0 to add",
            " = ",
        ])
        .prop_map(str::to_owned),
    ];
    vec(piece, 0..12).prop_map(|pieces| pieces.concat())
}

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn nothing_can_control_the_terminal(name in text()) {
        let shown = quoted(&name);
        for shown in [&shown, &path(Path::new(&name))] {
            prop_assert!(!shown.contains(is_unsafe), "{shown:?}");
        }
        // Nothing inside the quotes can seem to end them.
        let inside = shown.strip_prefix('"').and_then(|rest| rest.strip_suffix('"')).unwrap();
        let unescaped = inside.replace("\\\\", "").replace("\\\"", "");
        prop_assert!(!unescaped.contains('"'), "{shown}");
        let shown = message(&name);
        prop_assert!(!shown.contains(|c| is_unsafe(c) && !matches!(c, '\n' | '\t')), "{shown:?}");
        prop_assert_eq!(shown.split('\n').count(), name.lines().count().max(1));
    }
}
