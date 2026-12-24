//! Checks what tack printed against the two systems themselves, without using tack's own code.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

const HASH_LENGTH: usize = 32;

/// The store paths of one system, as Nix lists them.
pub struct System {
    pub root: String,
    pub packages: BTreeSet<String>,
    pub user_packages: BTreeSet<String>,
    pub closure: BTreeSet<String>,
}

/// Something the plan got wrong. The detail can hold names from someone's config, so keep it out of
/// public logs.
#[derive(Debug)]
pub struct Problem {
    pub what: &'static str,
    pub detail: String,
}

pub fn check(plan: &str, old: &System, new: &System) -> Vec<Problem> {
    let mut problems = Vec::new();
    let mut problem = |what, detail: &str| {
        problems.push(Problem {
            what,
            detail: detail.to_owned(),
        });
    };
    if old.root == new.root {
        if plan != "No changes. Both are the same system.\n" {
            problem("the same system is not reported as unchanged", &old.root);
        }
        return problems;
    }
    if plan.contains("No changes") {
        problem("different systems are reported as unchanged", &new.root);
        return problems;
    }
    let first = format!("  ~ system = {:?} -> {:?}", old.root, new.root);
    if plan.lines().next() != Some(&first) {
        problem("the first line does not name both systems", &first);
    }

    let shown = Plan::read(plan);
    let listed: BTreeSet<&String> = [old, new]
        .into_iter()
        .flat_map(|system| system.packages.iter().chain(&system.user_packages))
        .collect();
    let dependencies = |system: &System| -> BTreeSet<String> {
        let is_dependency = |path: &&String| **path != system.root && !listed.contains(path);
        system
            .closure
            .iter()
            .filter(is_dependency)
            .cloned()
            .collect()
    };
    let sections = [
        ("packages", old.packages.clone(), new.packages.clone()),
        (
            "user_packages",
            old.user_packages.clone(),
            new.user_packages.clone(),
        ),
        ("dependencies", dependencies(old), dependencies(new)),
    ];
    for (title, old, new) in &sections {
        check_section(title, &shown, old, new, &mut problem);
    }

    let count = |symbol| {
        shown
            .symbols
            .iter()
            .filter(|shown| **shown == symbol)
            .count()
    };
    let last = format!(
        "Plan: {} to add, {} to change, {} to remove.",
        count('+'),
        // The system itself is a change too.
        count('~') + 1,
        count('-')
    );
    if plan.lines().last() != Some(&last) {
        problem("the closing count does not match the plan", &last);
    }
    problems
}

fn check_section(
    title: &'static str,
    shown: &Plan,
    old: &BTreeSet<String>,
    new: &BTreeSet<String>,
    problem: &mut impl FnMut(&'static str, &str),
) {
    let (old, new) = (by_name(old), by_name(new));
    let empty = BTreeMap::new();
    let elements = shown.elements.get(title).unwrap_or(&empty);
    let mut masked = shown.masked.get(title).cloned().unwrap_or_default();
    let (mut unchanged, mut only_paths, mut link_folders) = (0, 0, 0);

    let names: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
    for name in &names {
        let is_link_folder = LINK_FOLDERS.contains(&name.as_str());
        let expected = match (old.get(*name), new.get(*name)) {
            (Some(_), None) => Some('-'),
            (None, Some(_)) => Some('+'),
            (Some(old), Some(new)) => (versions(old) != versions(new)
                || !differ_only_in_store_paths(old, new))
            .then_some('~'),
            (None, None) => None,
        };
        let symbol = elements.get(*name).copied().or_else(|| {
            let is_this = |(shown, symbol): &(String, char)| {
                Some(*symbol) == expected && could_be(shown, name)
            };
            let at = masked.iter().position(is_this)?;
            Some(masked.swap_remove(at).1)
        });
        let detail = format!("{title}: {name}");
        match (old.get(*name), new.get(*name)) {
            (Some(_), None) if symbol != Some('-') => problem("a removal is not shown", &detail),
            (None, Some(_)) if symbol != Some('+') => problem("an addition is not shown", &detail),
            (Some(old), Some(new)) if old == new => {
                unchanged += 1;
                if symbol.is_some() {
                    problem("something unchanged is shown", &detail);
                }
            }
            (Some(old), Some(new)) if symbol.is_none() && is_link_folder => {
                link_folders += 1;
                if versions(old) != versions(new) {
                    problem("a version change is not shown", &detail);
                }
                for package in linked_packages(old).symmetric_difference(&linked_packages(new)) {
                    if !LINK_FOLDERS.contains(&package.as_str()) && !shown.names(package) {
                        problem(
                            "a change in links is not shown",
                            &format!("{detail}: {package}"),
                        );
                    }
                }
            }
            (Some(old), Some(new)) if symbol.is_none() => {
                only_paths += 1;
                if versions(old) != versions(new) {
                    problem("a version change is not shown", &detail);
                } else if !differ_only_in_store_paths(old, new) {
                    problem("a change in contents is not shown", &detail);
                }
            }
            (Some(_), Some(_)) if symbol != Some('~') => {
                problem("a change has the wrong symbol", &detail);
            }
            _ => {}
        }
    }
    for name in elements.keys().filter(|name| !names.contains(name)) {
        problem("the plan shows a name neither system has", name);
    }
    for (name, _) in &masked {
        problem("the plan shows a name neither system has", name);
    }
    if shown.hidden.get(title).copied().unwrap_or_default() != (unchanged, only_paths, link_folders)
    {
        let detail = format!(
            "{title}: {unchanged} unchanged, {only_paths} with other paths, {link_folders} link folders"
        );
        problem("the count of hidden elements is wrong", &detail);
    }
}

/// The parts of a plan that can be checked. Everything inside a file is indented further than the
/// elements, so a config cannot be mistaken for one.
#[derive(Default)]
struct Plan {
    /// The symbol of each name, by section.
    elements: BTreeMap<String, BTreeMap<String, char>>,
    /// The names that tack hid all or part of, with their symbols, by section.
    masked: BTreeMap<String, Vec<(String, char)>>,
    /// How many elements each section says are unchanged, changed only in store paths, and are link
    /// folders that were rebuilt.
    hidden: BTreeMap<String, (usize, usize, usize)>,
    /// Every symbol that the closing count covers.
    symbols: Vec<char>,
}

impl Plan {
    /// Whether any section shows this name as a change.
    fn names(&self, name: &str) -> bool {
        self.elements.values().any(|names| names.contains_key(name))
            || self
                .masked
                .values()
                .flatten()
                .any(|(masked, _)| could_be(masked, name))
    }

    fn read(plan: &str) -> Self {
        let mut read = Self::default();
        let mut section = "";
        for line in plan.lines() {
            if let Some(title) = line
                .strip_prefix("  ~ ")
                .and_then(|line| line.strip_suffix(" = {"))
            {
                section = title;
            } else if let Some(note) = line.strip_prefix("    # ") {
                // A section without changes is a single line.
                if let Some((title, note)) = note.split_once(" (") {
                    read.hidden.insert(title.to_owned(), hidden(note));
                }
            } else if let Some(note) = line.strip_prefix("        # (") {
                read.hidden.insert(section.to_owned(), hidden(note));
            } else if let Some((symbol, name)) = element(line) {
                read.symbols.push(symbol);
                if name.contains(MASK) {
                    let masked = read.masked.entry(section.to_owned()).or_default();
                    masked.push((name.to_owned(), symbol));
                    continue;
                }
                read.elements
                    .entry(section.to_owned())
                    .or_default()
                    .insert(name.to_owned(), symbol);
            }
        }
        read
    }
}

/// The profiles, which are folders of links to packages.
const LINK_FOLDERS: &[&str] = &["system-path", "home-manager-path", "user-environment"];

/// The names of the packages that the links in some profiles lead to.
fn linked_packages(profiles: &BTreeSet<&String>) -> BTreeSet<String> {
    fn read(path: &Path, names: &mut BTreeSet<String>) {
        let metadata = fs::symlink_metadata(path).unwrap();
        if metadata.is_dir() {
            for entry in fs::read_dir(path).unwrap() {
                read(&entry.unwrap().path(), names);
            }
        } else if metadata.is_symlink() {
            let target = fs::read_link(path).unwrap();
            let mut parts = target.to_str().unwrap().split('/');
            if parts.any(|part| part == "store")
                && let Some(base) = parts.next()
            {
                names.insert(split(full_name(base)).0.to_owned());
            }
        }
    }
    let mut names = BTreeSet::new();
    for profile in profiles {
        read(Path::new(profile), &mut names);
    }
    names
}

/// What tack shows instead of a name, or a part of one, that looks like a secret.
const MASK: &str = "(sensitive value)";

/// Whether tack can have hidden a part of `name` to show `masked`.
fn could_be(masked: &str, name: &str) -> bool {
    let (start, rest) = masked.split_once(MASK).unwrap_or((masked, ""));
    let end = rest.rsplit(MASK).next().unwrap_or_default();
    name.len() >= start.len() + end.len() && name.starts_with(start) && name.ends_with(end)
}

fn element(line: &str) -> Option<(char, &str)> {
    let line = line.strip_prefix("      ")?;
    let symbol = line.chars().next().filter(|c| "+-~".contains(*c))?;
    let (name, _) = line[1..].strip_prefix(" \"")?.split_once('"')?;
    Some((symbol, name))
}

fn hidden(note: &str) -> (usize, usize, usize) {
    let number = |what: &str| {
        note.split(" and ")
            .flat_map(|part| part.split(", "))
            .find(|part| part.contains(what))
            .and_then(|part| part.split(' ').next()?.parse().ok())
            .unwrap_or_default()
    };
    (
        number("unchanged"),
        number("only store paths"),
        number("link folder"),
    )
}

fn full_name(path: &str) -> &str {
    let base = path.rsplit('/').next().unwrap_or_default();
    base.get(HASH_LENGTH + 1..).unwrap_or_default()
}

/// The version starts after the first dash that is not followed by a letter.
fn split(full_name: &str) -> (&str, &str) {
    let bytes = full_name.as_bytes();
    (1..bytes.len().saturating_sub(1))
        .find(|at| bytes[*at] == b'-' && !bytes[at + 1].is_ascii_alphabetic())
        .map_or((full_name, ""), |at| full_name.split_at(at))
}

fn by_name(paths: &BTreeSet<String>) -> BTreeMap<String, BTreeSet<&String>> {
    let mut names: BTreeMap<String, BTreeSet<&String>> = BTreeMap::new();
    for path in paths {
        let (name, _) = split(full_name(path));
        names.entry(name.to_owned()).or_default().insert(path);
    }
    names
}

fn versions<'a>(paths: &BTreeSet<&'a String>) -> Vec<&'a str> {
    let mut versions: Vec<&str> = paths.iter().map(|path| split(full_name(path)).1).collect();
    versions.sort_unstable();
    versions
}

fn differ_only_in_store_paths(old: &BTreeSet<&String>, new: &BTreeSet<&String>) -> bool {
    let contents = |paths: &BTreeSet<&String>, other: &BTreeSet<&String>| -> Vec<_> {
        let mut contents: Vec<_> = paths
            .difference(other)
            .map(|path| {
                let mut files = BTreeMap::new();
                read_files(Path::new(path), "", &mut files);
                files
            })
            .collect();
        contents.sort_unstable();
        contents
    };
    contents(old, new) == contents(new, old)
}

/// Reads every file of a store path, with the store paths in it blanked out.
fn read_files(path: &Path, inside: &str, files: &mut BTreeMap<String, Vec<u8>>) {
    let metadata = fs::symlink_metadata(path).unwrap();
    let contents = if metadata.is_symlink() {
        fs::read_link(path)
            .unwrap()
            .into_os_string()
            .into_encoded_bytes()
    } else if metadata.is_dir() {
        for entry in fs::read_dir(path).unwrap() {
            let name = entry.unwrap().file_name();
            let inside = format!("{inside}/{}", name.display());
            read_files(&path.join(name), &inside, files);
        }
        Vec::new()
    } else {
        fs::read(path).unwrap()
    };
    files.insert(inside.to_owned(), blank_store_paths(&contents));
}

fn blank_store_paths(contents: &[u8]) -> Vec<u8> {
    const STORE: &[u8] = b"/nix/store/";
    let is_name = |byte: &u8| byte.is_ascii_alphanumeric() || b"+-._?=".contains(byte);
    let mut blanked = Vec::with_capacity(contents.len());
    let mut rest = contents;
    while let Some(byte) = rest.first() {
        if let Some(name) = rest.strip_prefix(STORE) {
            blanked.extend_from_slice(STORE);
            let end = name.iter().position(|byte| !is_name(byte));
            rest = &name[end.unwrap_or(name.len())..];
        } else {
            blanked.push(*byte);
            rest = &rest[1..];
        }
    }
    blanked
}
