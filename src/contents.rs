//! Compares what is inside generated files, such as configs, scripts and systemd units.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::ops::Range;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use similar::{Algorithm, DiffOp, DiffTag, capture_diff, group_diff_ops};

use crate::nix::{StorePath, System};
use crate::safe;

#[cfg(any(test, fuzzing))]
#[path = "contents/properties.rs"]
pub mod properties;

#[path = "contents/links.rs"]
pub mod links;

#[path = "contents/services.rs"]
pub mod services;

const MAX_FILES: usize = 5000;
const MAX_BYTES: u64 = 64 * 1024 * 1024;
const CONTEXT_LINES: usize = 2;
/// JSON is often generated as one long line, which is unreadable as a diff.
const LONG_LINE: usize = 200;
/// Indenting without a limit would make a line of nothing but brackets grow to gigabytes.
const MAX_INDENT: usize = 50;

/// The ends of the names of the manuals of NixOS, nix-darwin and Home Manager. One update can change
/// hundreds of thousands of their lines, which would bury everything else in the plan.
const MANUALS: &[&str] = &[
    "-manual-html",
    "-configuration-reference-manpage",
    "darwin-manpages",
];

#[derive(Debug, PartialEq, Eq)]
pub enum Contents {
    /// Nothing differs except store paths that the plan already lists as changes.
    Same,
    /// The files that changed, by their path inside the store path. The path is empty when the
    /// store path is itself a file.
    Changed(BTreeMap<String, FileChange>),
    /// Why the contents were not compared.
    Skipped(&'static str),
}

#[derive(Debug, PartialEq, Eq)]
pub enum FileChange {
    Added,
    Removed,
    Text(Vec<Line>, Option<Mode>),
    Link(String, String),
    /// A change with nothing to show, in words.
    Other(&'static str),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Mode {
    Executable,
    NotExecutable,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Line {
    Kept(String),
    Removed(String),
    Added(String),
    Hidden(usize),
}

#[derive(PartialEq, Eq)]
enum Entry {
    File { bytes: Vec<u8>, executable: bool },
    Link(String),
    EmptyFolder,
}

type Tree = BTreeMap<String, Entry>;

/// Whether this is a config, a script or the like, and not a package. Packages have a version and
/// are folders.
pub fn is_generated(path: &StorePath) -> Result<bool, String> {
    if path.version().is_none() {
        return Ok(true);
    }
    let metadata = fs::symlink_metadata(path.path())
        .map_err(|error| cannot_read(Path::new(path.path()), &error))?;
    Ok(metadata.is_file())
}

/// Compares generated store paths that share a name. `old` and `new` hold only the paths that the
/// other system lacks.
pub fn compare(
    systems: &Systems,
    old: &[&StorePath],
    new: &[&StorePath],
) -> Result<Contents, String> {
    let name = old.first().map_or("", |path| path.name());
    let (Some(mut old), Some(mut new)) = (
        read_trees(&systems.old, old)?,
        read_trees(&systems.new, new)?,
    ) else {
        return Ok(Contents::Skipped("too large to compare"));
    };
    // Several paths can share a name. Set aside the ones that match, and compare the rest only when
    // it is clear which belong together. Hundreds can share one, so this must not diff every pair.
    let mut new_keys: Vec<_> = new.iter().map(|tree| systems.new.tree_key(tree)).collect();
    old.retain(|old| {
        let old_key = systems.old.tree_key(old);
        let twin = new_keys.iter().position(|new_key| *new_key == old_key);
        twin.map(|at| (new.swap_remove(at), new_keys.swap_remove(at)))
            .is_none()
    });
    // Only after that, because a file can also be the same as one that has a better match.
    old.retain(|old| {
        let twin = new
            .iter()
            .position(|new| is_same_tree((&systems.old, old), (&systems.new, new)));
        twin.map(|at| new.swap_remove(at)).is_none()
    });
    Ok(match (old.as_slice(), new.as_slice()) {
        ([], []) => Contents::Same,
        _ if MANUALS.iter().any(|manual| name.ends_with(manual)) => {
            Contents::Skipped("changes to the manual not shown")
        }
        ([old], [new]) => {
            Contents::Changed(compare_trees((&systems.old, old), (&systems.new, new)))
        }
        _ => Contents::Skipped("several share this name, contents not compared"),
    })
}

/// Reads whole store paths except for the files of services, which have a section of their own. Returns
/// `None` when that would be too much.
fn read_trees(side: &Side, paths: &[&StorePath]) -> Result<Option<Vec<Tree>>, String> {
    let mut budget = Budget::new();
    let mut trees = Vec::new();
    for path in paths {
        let mut tree = Tree::new();
        if !read_tree(Path::new(path.path()), "", &mut tree, &mut budget)? {
            return Ok(None);
        }
        if let Some(covered) = side.covered.get(path) {
            tree.retain(|inside, _| !covered.contains(inside));
        }
        trees.push(tree);
    }
    Ok(Some(trees))
}

struct Budget {
    files: usize,
    bytes: u64,
}

impl Budget {
    fn new() -> Self {
        Self {
            files: MAX_FILES,
            bytes: MAX_BYTES,
        }
    }
}

fn read_tree(
    path: &Path,
    inside: &str,
    tree: &mut Tree,
    budget: &mut Budget,
) -> Result<bool, String> {
    let failed = |error: std::io::Error| cannot_read(path, &error);
    let metadata = fs::symlink_metadata(path).map_err(failed)?;
    let Some(files) = budget.files.checked_sub(1) else {
        return Ok(false);
    };
    budget.files = files;

    if metadata.is_dir() {
        let mut names = BTreeSet::new();
        for entry in fs::read_dir(path).map_err(failed)? {
            names.insert(entry.map_err(failed)?.file_name());
        }
        if names.is_empty() {
            tree.insert(inside.to_owned(), Entry::EmptyFolder);
        }
        for name in names {
            let child = name
                .to_str()
                .ok_or_else(|| format!("{} has a file name that is not UTF-8", safe::path(path)))?;
            let inside = match inside {
                "" => child.to_owned(),
                _ => format!("{inside}/{child}"),
            };
            if !read_tree(&path.join(child), &inside, tree, budget)? {
                return Ok(false);
            }
        }
        return Ok(true);
    }
    let entry = if metadata.is_symlink() {
        let target = fs::read_link(path).map_err(failed)?;
        let target = target
            .to_str()
            .ok_or_else(|| format!("{} is a link that is not UTF-8", safe::path(path)))?;
        Entry::Link(target.to_owned())
    } else {
        let Some(bytes) = budget.bytes.checked_sub(metadata.len()) else {
            return Ok(false);
        };
        budget.bytes = bytes;
        Entry::File {
            bytes: fs::read(path).map_err(failed)?,
            executable: metadata.permissions().mode() & 0o111 != 0,
        }
    };
    tree.insert(inside.to_owned(), entry);
    Ok(true)
}

fn cannot_read(path: &Path, error: &std::io::Error) -> String {
    format!("cannot read {}: {error}", safe::path(path))
}

fn is_same_tree((old_side, old): (&Side, &Tree), (new_side, new): (&Side, &Tree)) -> bool {
    old.len() == new.len()
        && old
            .iter()
            .zip(new)
            .all(|(old, new)| old.0 == new.0 && is_same_entry((old_side, old.1), (new_side, new.1)))
}

fn is_same_entry((old_side, old): (&Side, &Entry), (new_side, new): (&Side, &Entry)) -> bool {
    match (old, new) {
        (
            Entry::File {
                bytes: old,
                executable: old_mode,
            },
            Entry::File {
                bytes: new,
                executable: new_mode,
            },
        ) => old_mode == new_mode && is_same_bytes((old_side, old), (new_side, new)),
        (Entry::Link(old), Entry::Link(new)) => is_same_text((old_side, old), (new_side, new)),
        (Entry::EmptyFolder, Entry::EmptyFolder) => true,
        _ => false,
    }
}

/// Whether two texts differ in nothing but store paths that are listed as changes.
fn is_same_text((old_side, old): (&Side, &str), (new_side, new): (&Side, &str)) -> bool {
    let (mut old, mut new) = (old_side.pieces(old), new_side.pieces(new));
    loop {
        let is_same = match (old.next(), new.next()) {
            (None, None) => return true,
            (Some((old, old_path)), Some((new, new_path))) => {
                old == new
                    && match (old_path, new_path) {
                        (None, None) => true,
                        (Some(old), Some(new)) => is_same_path((old_side, &old), (new_side, &new)),
                        _ => false,
                    }
            }
            _ => false,
        };
        if !is_same {
            return false;
        }
    }
}

/// The same as comparing keys, but it also knows a package that was built again while the other
/// system keeps the old build too. Keys cannot tell, because the build that stays is the same as the
/// new one, and the new one is the same as an older version, but the build that stays is not.
fn is_same_path(
    (old_side, old): (&Side, &StorePath),
    (new_side, new): (&Side, &StorePath),
) -> bool {
    // When both systems have both, no other line of the plan says that anything changed.
    let is_listed = !old_side.other.closure.contains(old) || !new_side.other.closure.contains(new);
    (is_listed && old.full_name() == new.full_name())
        || old_side.key(old.path()) == new_side.key(new.path())
}

fn is_same_bytes((old_side, old): (&Side, &[u8]), (new_side, new): (&Side, &[u8])) -> bool {
    if let (Ok(old), Ok(new)) = (std::str::from_utf8(old), std::str::from_utf8(new)) {
        return is_same_text((old_side, old), (new_side, new));
    }
    is_same_text((old_side, &characters(old)), (new_side, &characters(new)))
}

/// One character per byte, so nothing is lost by treating it as text.
fn characters(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| char::from(*byte)).collect()
}

fn compare_trees(
    (old_side, old): (&Side, &Tree),
    (new_side, new): (&Side, &Tree),
) -> BTreeMap<String, FileChange> {
    let inside: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
    inside
        .into_iter()
        .filter_map(|inside| {
            let change = match (old.get(inside), new.get(inside)) {
                (Some(old), Some(new)) => compare_entries((old_side, old), (new_side, new))?,
                (Some(_), None) => FileChange::Removed,
                (None, _) => FileChange::Added,
            };
            Some((inside.clone(), change))
        })
        .collect()
}

fn compare_entries(
    (old_side, old): (&Side, &Entry),
    (new_side, new): (&Side, &Entry),
) -> Option<FileChange> {
    match (old, new) {
        (Entry::EmptyFolder, Entry::EmptyFolder) => None,
        (Entry::Link(old), Entry::Link(new)) => (!is_same_text((old_side, old), (new_side, new)))
            .then(|| FileChange::Link(old_side.show(old), new_side.show(new))),
        (
            Entry::File {
                bytes: old,
                executable: old_mode,
            },
            Entry::File {
                bytes: new,
                executable: new_mode,
            },
        ) => {
            let mode = (old_mode != new_mode).then_some(if *new_mode {
                Mode::Executable
            } else {
                Mode::NotExecutable
            });
            if old == new {
                // It can still name a path that only one of the systems has.
                return mode.map(|mode| FileChange::Text(Vec::new(), Some(mode)));
            }
            let text = |bytes| {
                std::str::from_utf8(bytes)
                    .ok()
                    .filter(|text| !text.contains('\0'))
            };
            let (Some(old), Some(new)) = (text(old), text(new)) else {
                return if is_same_bytes((old_side, old), (new_side, new)) {
                    mode.map(|mode| FileChange::Text(Vec::new(), Some(mode)))
                } else {
                    Some(FileChange::Other("binary contents changed"))
                };
            };
            let lines = compare_text((old_side, old), (new_side, new));
            if !lines.is_empty() || mode.is_some() {
                Some(FileChange::Text(lines, mode))
            } else if !is_same_text((old_side, old), (new_side, new)) {
                Some(FileChange::Other("only line endings changed"))
            } else {
                None
            }
        }
        _ => Some(FileChange::Other("replaced by another kind of file")),
    }
}

fn compare_text((old_side, old): (&Side, &str), (new_side, new): (&Side, &str)) -> Vec<Line> {
    let (old, new) = (split_lines(old), split_lines(new));
    let keys = |side: &Side, lines: &[String]| -> Vec<String> {
        lines.iter().map(|line| side.key(line)).collect()
    };
    let (old_keys, new_keys) = (keys(old_side, &old), keys(new_side, &new));
    let is_same = |old_at: usize, new_at: usize| {
        is_same_text((old_side, &old[old_at]), (new_side, &new[new_at]))
    };
    let ops = diff_lines(&old_keys, &new_keys, is_same);
    if ops.iter().all(|op| op.tag() == DiffTag::Equal) {
        return Vec::new();
    }
    let shown = |side: &Side, lines: &[String]| -> Vec<String> {
        lines.iter().map(|line| side.show(line)).collect()
    };
    let (old, new) = (shown(old_side, &old), shown(new_side, &new));

    let mut lines = Vec::new();
    let mut shown_until = 0;
    for op in group_diff_ops(ops, CONTEXT_LINES).iter().flatten() {
        let (tag, old_range, new_range) = op.as_tag_tuple();
        if new_range.start > shown_until {
            lines.push(Line::Hidden(new_range.start - shown_until));
        }
        shown_until = new_range.end;
        if tag == DiffTag::Equal {
            lines.extend(new[new_range].iter().cloned().map(Line::Kept));
        } else {
            lines.extend(old[old_range].iter().cloned().map(Line::Removed));
            lines.extend(new[new_range].iter().cloned().map(Line::Added));
        }
    }
    if new.len() > shown_until {
        lines.push(Line::Hidden(new.len() - shown_until));
    }
    lines
}

/// Diffs lines by their keys, and then finds the ones that `is_same` knows are the same although their
/// keys are not. Those at the start and the end of the files go first, because the same line can be
/// there many times, and a diff could pair it with another one than its own.
fn diff_lines(
    old_keys: &[String],
    new_keys: &[String],
    is_same: impl Fn(usize, usize) -> bool,
) -> Vec<DiffOp> {
    let mut ops = Vec::new();
    let (old, new) = (0..old_keys.len(), 0..new_keys.len());
    keep_same_ends(&mut ops, old, new, &is_same, |ops, old, new| {
        for op in capture_diff(Algorithm::Myers, old_keys, old, new_keys, new) {
            let (tag, old, new) = op.as_tag_tuple();
            if tag != DiffTag::Replace {
                push_op(ops, op);
            } else if old.len() == new.len() {
                for (old, new) in old.zip(new) {
                    push_op(
                        ops,
                        if is_same(old, new) {
                            equal(old, new, 1)
                        } else {
                            replace(old..old + 1, new..new + 1)
                        },
                    );
                }
            } else {
                keep_same_ends(ops, old, new, &is_same, |ops, old, new| {
                    push_op(ops, replace(old, new));
                });
            }
        }
    });
    ops
}

/// Adds the lines that are the same at the start and the end, with what `middle` adds between them.
fn keep_same_ends(
    ops: &mut Vec<DiffOp>,
    old: Range<usize>,
    new: Range<usize>,
    is_same: impl Fn(usize, usize) -> bool,
    middle: impl FnOnce(&mut Vec<DiffOp>, Range<usize>, Range<usize>),
) {
    let count = |pairs: &mut dyn Iterator<Item = (usize, usize)>| {
        pairs.take_while(|(old, new)| is_same(*old, *new)).count()
    };
    let start = count(&mut old.clone().zip(new.clone()));
    let left = old.len().min(new.len()) - start;
    let end = count(&mut old.clone().rev().zip(new.clone().rev()).take(left));
    push_op(ops, equal(old.start, new.start, start));
    middle(
        ops,
        old.start + start..old.end - end,
        new.start + start..new.end - end,
    );
    push_op(ops, equal(old.end - end, new.end - end, end));
}

fn equal(old_index: usize, new_index: usize, len: usize) -> DiffOp {
    DiffOp::Equal {
        old_index,
        new_index,
        len,
    }
}

fn replace(old: Range<usize>, new: Range<usize>) -> DiffOp {
    DiffOp::Replace {
        old_index: old.start,
        old_len: old.len(),
        new_index: new.start,
        new_len: new.len(),
    }
}

/// Joins an operation to the last one if they are alike, because grouping looks at each on its own.
fn push_op(ops: &mut Vec<DiffOp>, op: DiffOp) {
    let (tag, old, new) = op.as_tag_tuple();
    if old.is_empty() && new.is_empty() {
        return;
    }
    if let Some(last) = ops.last_mut() {
        let (last_tag, last_old, last_new) = last.as_tag_tuple();
        if last_tag == tag && tag == DiffTag::Equal {
            *last = equal(last_old.start, last_new.start, last_old.len() + old.len());
            return;
        }
        if last_tag == tag && tag == DiffTag::Replace {
            *last = replace(last_old.start..old.end, last_new.start..new.end);
            return;
        }
    }
    ops.push(op);
}

/// Splits text into lines, and long JSON lines further into one line per item.
fn split_lines(text: &str) -> Vec<String> {
    text.lines()
        .flat_map(|line| {
            if line.len() > LONG_LINE && line.starts_with(['{', '[']) {
                split_json(line)
            } else {
                vec![line.to_owned()]
            }
        })
        .collect()
}

fn split_json(line: &str) -> Vec<String> {
    let mut lines = vec![String::new()];
    let mut depth = 0_usize;
    let mut in_string = false;
    let mut escaped = false;
    let start_line = |lines: &mut Vec<String>, depth: usize| {
        lines.push("  ".repeat(depth.min(MAX_INDENT)));
    };
    for c in line.chars() {
        let structural = !in_string;
        if structural && matches!(c, '}' | ']') {
            depth = depth.saturating_sub(1);
            start_line(&mut lines, depth);
        }
        if let Some(line) = lines.last_mut() {
            line.push(c);
        }
        if structural && matches!(c, '{' | '[') {
            depth += 1;
            start_line(&mut lines, depth);
        } else if structural && c == ',' {
            start_line(&mut lines, depth);
        }
        if c == '"' && !escaped {
            in_string = !in_string;
        }
        escaped = in_string && c == '\\' && !escaped;
    }
    lines
}

/// What a file, link or empty folder is compared by.
#[derive(PartialEq, Eq)]
enum EntryKey {
    File { key: String, executable: bool },
    Link(String),
    EmptyFolder,
}

/// The two systems whose files are compared.
pub struct Systems<'a> {
    old: Side<'a>,
    new: Side<'a>,
}

impl<'a> Systems<'a> {
    pub fn new(old: &'a System, new: &'a System) -> Self {
        let only_in = |own: &'a System, other: &System| -> BTreeSet<&'a str> {
            own.closure
                .iter()
                .filter(|path| !other.closure.contains(path))
                .map(StorePath::full_name)
                .collect()
        };
        let rebuilt: BTreeSet<&str> = &only_in(old, new) & &only_in(new, old);
        let side = |own, other| Side {
            own,
            other,
            rebuilt: rebuilt.clone(),
            covered: services::Covered::new(),
        };
        Self {
            old: side(old, new),
            new: side(new, old),
        }
    }
}

/// One of the two systems, which knows the store paths that its files refer to.
struct Side<'a> {
    own: &'a System,
    other: &'a System,
    /// The names and versions that both systems have, but built differently.
    rebuilt: BTreeSet<&'a str>,
    /// The files that the plan shows as a part of a service.
    covered: services::Covered,
}

impl Side<'_> {
    /// Text for comparing. A store path that the other system lacks becomes its bare name, because
    /// the plan lists that path as a change already. Without this, one new glibc would show every
    /// script as changed. The version stays when the other system has it too, because then a file
    /// that names another version was changed itself.
    fn key(&self, text: &str) -> String {
        self.replace_store_paths(text, |path| {
            if self.other.closure.contains(path) {
                path.path().to_owned()
            } else if self.rebuilt.contains(path.full_name()) {
                // The extra mark is for names without a version, which would look like the other kind.
                format!("/nix/store/…=-{}", path.full_name())
            } else {
                format!("/nix/store/…-{}", path.name_and_output())
            }
        })
    }

    fn key_of_bytes(&self, bytes: &[u8]) -> String {
        self.key(&characters(bytes))
    }

    /// Two trees have the same key when they differ in nothing but store paths that are listed as
    /// changes.
    fn tree_key(&self, tree: &Tree) -> BTreeMap<String, EntryKey> {
        tree.iter()
            .map(|(inside, entry)| (inside.clone(), self.entry_key(entry)))
            .collect()
    }

    fn entry_key(&self, entry: &Entry) -> EntryKey {
        match entry {
            Entry::File { bytes, executable } => EntryKey::File {
                key: self.key_of_bytes(bytes),
                executable: *executable,
            },
            Entry::Link(target) => EntryKey::Link(self.key(target)),
            Entry::EmptyFolder => EntryKey::EmptyFolder,
        }
    }

    /// Text for people, without the hashes.
    fn show(&self, text: &str) -> String {
        self.replace_store_paths(text, |path| format!("/nix/store/…-{}", path.full_name()))
    }

    fn replace_store_paths(&self, text: &str, replace: impl Fn(&StorePath) -> String) -> String {
        let mut result = String::new();
        for (before, path) in self.pieces(text) {
            result.push_str(before);
            if let Some(path) = path {
                result.push_str(&replace(&path));
            }
        }
        result
    }

    /// Splits text into the store paths of this system and what is before each. The last piece has no
    /// path. Any other path is not one this system needs, so nothing else in the plan mentions it.
    fn pieces<'a>(&self, text: &'a str) -> impl Iterator<Item = (&'a str, Option<StorePath>)> {
        let store = self.own.store();
        let mut rest = Some(text);
        std::iter::from_fn(move || {
            let text = rest?;
            let found = text.match_indices(store).find_map(|(at, _)| {
                let path = self.own.path_at_start(&text[at..])?;
                Some((at, path))
            });
            rest = found
                .as_ref()
                .map(|(at, path)| &text[at + path.path().len()..]);
            Some(match found {
                Some((at, path)) => (&text[..at], Some(path)),
                None => (text, None),
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_long_json_lines_are_split() {
        let short = r#"{"a":1,"b":2}"#;
        assert_eq!(split_lines(short), [short]);

        let long = format!(r#"{{"a":"{}","b":[1,"x, \" y"]}}"#, "z".repeat(LONG_LINE));
        let lines = split_lines(&long);
        assert_eq!(lines.len(), 7, "{lines:?}");
        assert_eq!(lines[4], r#"    "x, \" y""#);
    }
}
