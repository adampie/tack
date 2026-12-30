//! Checks what must hold for any file, with made-up files.

#[cfg(test)]
use proptest::collection::vec;
#[cfg(test)]
use proptest::prelude::*;
#[cfg(test)]
use proptest::sample::Index;

use super::*;

#[cfg(fuzzing)]
pub mod fuzzing;

/// Compares two files of systems without any other store paths.
fn compare_bytes(old: &[u8], new: &[u8]) -> Option<FileChange> {
    compare_in((&[], &[]), old, new)
}

fn compare_in(
    (old_closure, new_closure): (&[StorePath], &[StorePath]),
    old: &[u8],
    new: &[u8],
) -> Option<FileChange> {
    let system = |hash: &str, closure: &[StorePath]| {
        let root = StorePath::parse(&format!("/nix/store/{}-s", hash.repeat(32))).unwrap();
        System {
            root: root.clone(),
            packages: BTreeSet::new(),
            user_packages: BTreeSet::new(),
            closure: closure.iter().cloned().chain([root]).collect(),
        }
    };
    let (old_system, new_system) = (system("8", old_closure), system("9", new_closure));
    let systems = Systems::new(&old_system, &new_system);
    let file = |bytes: &[u8]| Entry::File {
        bytes: bytes.to_vec(),
        executable: false,
    };
    compare_entries((&systems.old, &file(old)), (&systems.new, &file(new)))
}

#[cfg(test)]
proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn files_that_differ_are_never_called_the_same(
        old in vec(any::<u8>(), 0..200),
        new in vec(any::<u8>(), 0..200),
    ) {
        prop_assert_eq!(compare_bytes(&old, &new).is_none(), old == new);
        prop_assert_eq!(compare_bytes(&old, &old), None);
    }

    #[test]
    fn text_that_differs_is_never_called_the_same(
        old in "[\\[{}\\]\"\\\\,:<>/a='\r\n -]{0,300}",
        new in "[\\[{}\\]\"\\\\,:<>/a='\r\n -]{0,300}",
    ) {
        let change = compare_bytes(old.as_bytes(), new.as_bytes());
        prop_assert_eq!(change.is_none(), old == new);
    }

    /// One long line of almost JSON, which tack splits.
    #[test]
    fn a_damaged_file_is_compared(
        old in "[{\\[][\\[{}\\]\"\\\\,:a1 -]{0,600}",
        at in any::<Index>(),
        damage in any::<char>(),
    ) {
        let mut new = old.clone();
        new.insert(at.index(old.len() + 1), damage);
        prop_assert!(compare_bytes(old.as_bytes(), new.as_bytes()).is_some());
    }
}

#[test]
fn the_same_bytes_are_never_a_change() {
    // The first system is at this path, and the second one does not have it.
    let path = format!("/nix/store/{}-s", "8".repeat(32));
    for end in [&b""[..], b"\xff"] {
        let bytes = [path.as_bytes(), end].concat();
        assert_eq!(compare_bytes(&bytes, &bytes), None);
    }
}

#[test]
fn a_letter_in_another_encoding_is_a_change() {
    assert!(compare_bytes("é".as_bytes(), b"\xe9").is_some());
}

#[cfg(test)]
proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::default() })]

    /// Both systems keep one build of bash, and only one of them has another. A line may only be left
    /// out or shown as unchanged when it differs in nothing but the build.
    #[test]
    fn lines_that_only_move_to_another_build_are_not_changes(
        lines in vec((0..3_u8, 0..3_u8, any::<bool>(), any::<bool>()), 0..12),
    ) {
        let build = |build: &str| {
            StorePath::parse(&format!("/nix/store/{}-bash-5", build.repeat(32))).unwrap()
        };
        let (kept, added) = (build("0"), build("1"));
        let text = |is_new: bool| -> String {
            let lines = lines.iter().map(|(old, new, moves, is_there)| {
                let path = if is_new && *moves { &added } else { &kept };
                let word = if is_new { new } else { old };
                if is_new && !is_there {
                    String::new()
                } else {
                    format!("{}/bin {word}\n", path.path())
                }
            });
            lines.collect()
        };
        let (old, new) = (text(false), text(true));
        let change = compare_in(
            (std::slice::from_ref(&kept), &[kept.clone(), added.clone()]),
            old.as_bytes(),
            new.as_bytes(),
        );
        let words = |text: &str| -> Vec<char> {
            text.lines().filter_map(|line| line.chars().last()).collect()
        };
        let (old, new) = (words(&old), words(&new));
        prop_assert_eq!(change.is_none(), old == new);
        if let Some(FileChange::Text(shown, _)) = change {
            // What is shown has to add up to both files.
            let count = |is_counted: fn(&Line) -> bool| shown.iter().filter(|line| is_counted(line)).count();
            let hidden: usize = shown.iter().map(|line| match line { Line::Hidden(lines) => *lines, _ => 0 }).sum();
            let same = hidden + count(|line| matches!(line, Line::Kept(_)));
            prop_assert_eq!(same + count(|line| matches!(line, Line::Removed(_))), old.len());
            prop_assert_eq!(same + count(|line| matches!(line, Line::Added(_))), new.len());
        }
    }
}
