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
        // Applying the same system again can still change Homebrew, which has its own sections.
        let is_homebrew =
            |title: &String| title.starts_with("homebrew_") || title == "mac_app_store";
        let shown = Plan::read(plan);
        let is_only_homebrew = plan.starts_with(SAME_BUT_HOMEBREW)
            && shown
                .elements
                .keys()
                .chain(shown.masked.keys())
                .all(is_homebrew)
            && plan.lines().last() == Some(&closing_line(plan, &shown, 0));
        if plan != "No changes. Both are the same system.\n" && !is_only_homebrew {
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
    let (old_services, new_services) = (Services::read(old), Services::read(new));
    let dependencies = |system: &System| -> BTreeSet<String> {
        let is_dependency = |path: &&String| {
            **path != system.root
                && !listed.contains(path)
                && !old_services.paths.contains(*path)
                && !new_services.paths.contains(*path)
        };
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
    let service_files = &old_services.files | &new_services.files;
    for (title, old, new) in &sections {
        check_section(title, &shown, old, new, &service_files, &mut problem);
    }

    for (title, old, new) in [
        ("services", &old_services.system, &new_services.system),
        ("user_services", &old_services.user, &new_services.user),
    ] {
        check_services(title, &shown, old, new, &mut problem);
    }

    // The system itself is a change too.
    let last = closing_line(plan, &shown, 1);
    if plan.lines().last() != Some(&last) {
        problem("the closing count does not match the plan", &last);
    }
    problems
}

const SAME_BUT_HOMEBREW: &str =
    "Both are the same system, but applying it can still change Homebrew.\n";

/// The last line that a plan has to have, with `others` changes that have no line in a section.
fn closing_line(plan: &str, shown: &Plan, others: usize) -> String {
    let count = |symbol| {
        let symbols = shown.symbols.iter();
        symbols.filter(|shown| **shown == symbol).count()
    };
    let is_homebrew_unknown = plan
        .lines()
        .any(|line| line.starts_with("  ! Homebrew is not compared: "));
    format!(
        "Plan: {} to add, {} to change, {} to remove.{}",
        count('+'),
        count('~') + others,
        count('-'),
        if is_homebrew_unknown {
            " Homebrew is not counted."
        } else {
            ""
        }
    )
}

fn check_section(
    title: &'static str,
    shown: &Plan,
    old: &BTreeSet<String>,
    new: &BTreeSet<String>,
    service_files: &BTreeSet<String>,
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
                || !differ_only_in_store_paths(old, new, service_files))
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
                } else if !differ_only_in_store_paths(old, new, service_files) {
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

/// What each service consists of, for each user who has one with that name.
type ServiceFiles = BTreeMap<String, Vec<BTreeSet<Vec<u8>>>>;

#[derive(Default)]
struct Services {
    system: ServiceFiles,
    user: ServiceFiles,
    /// Every file that they consist of.
    files: BTreeSet<String>,
    /// The store paths that hold nothing but services.
    paths: BTreeSet<String>,
}

impl Services {
    fn read(system: &System) -> Self {
        let mut services = Self::default();
        let mut files = BTreeSet::new();
        for folder in ["etc/systemd/system", "Library/LaunchDaemons"] {
            let folder = format!("{}/{folder}", system.root);
            read_services(system, &folder, &mut services.system, &mut files);
        }
        for folder in [
            "etc/systemd/user",
            "Library/LaunchAgents",
            "user/Library/LaunchAgents",
        ] {
            let folder = format!("{}/{folder}", system.root);
            read_services(system, &folder, &mut services.user, &mut files);
        }
        for path in &system.closure {
            let folder = match full_name(path) {
                "home-manager-files" => format!("{path}/.config/systemd/user"),
                "home-manager-generation" => format!("{path}/LaunchAgents"),
                _ => continue,
            };
            read_services(system, &folder, &mut services.user, &mut files);
        }
        let store_paths: BTreeSet<&str> =
            files.iter().filter_map(|file| store_path(file)).collect();
        for path in store_paths {
            let mut inside = BTreeSet::new();
            list_files(Path::new(path), &mut inside);
            if inside.is_subset(&files) {
                services.paths.insert(path.to_owned());
            }
        }
        services.files = files;
        services
    }
}

/// Adds the services in one folder, and every file that they consist of to `files`.
fn read_services(
    system: &System,
    folder: &str,
    services: &mut ServiceFiles,
    files: &mut BTreeSet<String>,
) {
    let link = Path::new(folder);
    let Ok(folder) = fs::canonicalize(folder) else {
        return;
    };
    let parent = fs::canonicalize(link.parent().unwrap()).unwrap();
    let link = parent.join(link.file_name().unwrap());
    files.insert(link.to_str().unwrap().to_owned());
    let mut links = BTreeSet::new();
    list_files(&folder, &mut links);
    let mut found: BTreeMap<String, BTreeSet<Vec<u8>>> = BTreeMap::new();
    for link in links {
        let inside = link[folder.to_str().unwrap().len()..].trim_start_matches('/');
        let (first, rest) = inside.split_once('/').unwrap_or((inside, ""));
        let is_start = [".wants", ".requires", ".upholds"]
            .iter()
            .any(|end| first.ends_with(end));
        let name = if is_start && !rest.is_empty() {
            rest
        } else {
            first.trim_end_matches(".plist").trim_end_matches(".d")
        };
        let parts = found.entry(name.to_owned()).or_default();
        let mut add = |inside: &str, contents: &[u8]| {
            let mut part = format!("{inside}: ").into_bytes();
            part.extend(blank_store_paths(contents));
            parts.insert(part);
        };
        let mut path = link.clone();
        files.insert(path.clone());
        loop {
            let Ok(target) = fs::read_link(&path) else {
                let text = fs::read(&path).unwrap();
                add(inside, &text);
                add_scripts(system, &String::from_utf8_lossy(&text), files, &mut add);
                break;
            };
            let target = target.to_str().unwrap().to_owned();
            let is_followed = Path::new(&target).exists()
                && store_path(&target).is_some_and(|store_path| {
                    let name = full_name(store_path);
                    let is_unit =
                        name.starts_with("unit-") || UNITS.iter().any(|end| name.ends_with(end));
                    is_unit || split(name).1.is_empty() || Path::new(store_path).is_file()
                });
            if !is_followed {
                add(inside, target.as_bytes());
                break;
            }
            files.insert(target.clone());
            path = target;
        }
    }
    for (name, parts) in found {
        services.entry(name).or_default().push(parts);
    }
}

const UNITS: &[&str] = &[
    ".service",
    ".timer",
    ".socket",
    ".target",
    ".path",
    ".mount",
    ".automount",
    ".swap",
    ".slice",
    ".scope",
];

/// Adds the scripts of its own that a service runs.
fn add_scripts(
    system: &System,
    text: &str,
    files: &mut BTreeSet<String>,
    add: &mut impl FnMut(&str, &[u8]),
) {
    for script in &system.closure {
        let (name, _) = split(full_name(script));
        let is_script = name.starts_with("unit-script-")
            || (name.ends_with("-start") && Path::new(script).is_file());
        if !is_script || !text.contains(script.as_str()) {
            continue;
        }
        let mut inside = BTreeSet::new();
        list_files(Path::new(script), &mut inside);
        for file in inside {
            let contents = fs::read(&file).unwrap();
            add(&format!("{name}{}", &file[script.len()..]), &contents);
            files.insert(file);
        }
    }
}

/// The store path that a file is in.
fn store_path(file: &str) -> Option<&str> {
    let start = file.find("/store/")? + "/store/".len();
    let end = file[start..].find('/').map_or(file.len(), |at| start + at);
    Some(&file[..end])
}

fn list_files(path: &Path, files: &mut BTreeSet<String>) {
    if fs::symlink_metadata(path).unwrap().is_dir() {
        for entry in fs::read_dir(path).unwrap() {
            list_files(&entry.unwrap().path(), files);
        }
    } else {
        files.insert(path.to_str().unwrap().to_owned());
    }
}

fn check_services(
    title: &'static str,
    shown: &Plan,
    old: &ServiceFiles,
    new: &ServiceFiles,
    problem: &mut impl FnMut(&'static str, &str),
) {
    let empty = BTreeMap::new();
    let elements = shown.elements.get(title).unwrap_or(&empty);
    let mut masked = shown.masked.get(title).cloned().unwrap_or_default();
    let mut same = 0;
    let names: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
    for name in &names {
        let sorted = |services: &ServiceFiles| {
            let mut services = services.get(*name).cloned().unwrap_or_default();
            services.sort_unstable();
            services
        };
        let expected = match (old.contains_key(*name), new.contains_key(*name)) {
            (true, false) => Some('-'),
            (false, _) => Some('+'),
            (true, true) => (sorted(old) != sorted(new)).then_some('~'),
        };
        let symbol = elements.get(*name).copied().or_else(|| {
            let at = masked
                .iter()
                .position(|(shown, symbol)| Some(*symbol) == expected && could_be(shown, name))?;
            Some(masked.swap_remove(at).1)
        });
        let detail = format!("{title}: {name}");
        match (expected, symbol) {
            (None, None) => same += 1,
            // It can also differ in which of two versions of a package it uses, which this cannot tell.
            (None, Some('~')) => {}
            (None, _) => problem("something unchanged is shown", &detail),
            (Some(_), None) => problem("a change in a service is not shown", &detail),
            (Some(expected), Some(symbol)) if expected != symbol => {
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
    let (unchanged, only_paths, _) = shown.hidden.get(title).copied().unwrap_or_default();
    if unchanged + only_paths != same {
        let detail = format!("{title}: {same} the same");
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

/// Leaves out the files in `services`, because the plan shows those as services.
fn differ_only_in_store_paths(
    old: &BTreeSet<&String>,
    new: &BTreeSet<&String>,
    services: &BTreeSet<String>,
) -> bool {
    let contents = |paths: &BTreeSet<&String>, other: &BTreeSet<&String>| -> Vec<_> {
        let mut contents: Vec<_> = paths
            .difference(other)
            .map(|path| {
                let mut files = BTreeMap::new();
                read_files(Path::new(path), "", services, &mut files);
                files
            })
            .collect();
        contents.sort_unstable();
        contents
    };
    contents(old, new) == contents(new, old)
}

/// Reads every file of a store path, with the store paths in it blanked out.
fn read_files(
    path: &Path,
    inside: &str,
    services: &BTreeSet<String>,
    files: &mut BTreeMap<String, Vec<u8>>,
) {
    if path.to_str().is_some_and(|path| services.contains(path)) {
        return;
    }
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
            read_files(&path.join(name), &inside, services, files);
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
