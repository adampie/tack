//! Compares the systemd units and launchd jobs of two systems. A system lists them in folders of links,
//! so what those folders hold is compared, and not the store paths behind it.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use super::{
    Budget, Entry, FileChange, Side, Systems, Tree, cannot_read, compare_entries, is_generated,
    read_tree,
};
use crate::nix::{StorePath, System};
use crate::safe;

/// Where a system lists the services that run for the whole machine.
const SYSTEM_FOLDERS: &[&str] = &["etc/systemd/system", "Library/LaunchDaemons"];
/// Where it lists the ones that run for each user who logs in.
const USER_FOLDERS: &[&str] = &[
    "etc/systemd/user",
    "Library/LaunchAgents",
    "user/Library/LaunchAgents",
];
/// Where Home Manager lists them, by the name of the store path that holds the folder.
const HOME_FOLDERS: &[(&str, &str)] = &[
    ("home-manager-files", ".config/systemd/user"),
    ("home-manager-generation", "LaunchAgents"),
];

const UNIT_TYPES: &[&str] = &[
    "service",
    "timer",
    "socket",
    "target",
    "path",
    "mount",
    "automount",
    "swap",
    "slice",
    "scope",
];

/// Folders of links to the units that another unit starts, with the setting that makes them.
const STARTED_BY: &[(&str, &str)] = &[
    (".wants", "WantedBy"),
    (".requires", "RequiredBy"),
    (".upholds", "UpheldBy"),
];

/// The folder of settings that are added to a unit.
const DROP_INS: &str = ".d";
const PLIST: &str = ".plist";
/// What a unit links to when it is turned off.
const NOWHERE: &str = "/dev/null";
/// Links in a store cannot go in circles, so this only guards against a broken one.
const MAX_HOPS: usize = 40;

/// The files that the services show, by the store path they are in.
pub type Covered = BTreeMap<StorePath, BTreeSet<String>>;

#[derive(Debug, Default)]
pub struct Section {
    pub changes: BTreeMap<String, Change>,
    pub unchanged: usize,
    /// Services that differ only in store paths, which the plan lists as changes.
    pub same_contents: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Change {
    Added(Vec<State>),
    Removed(Vec<State>),
    /// What changed in it, by the names of its files and settings.
    Changed(BTreeMap<String, Detail>),
    /// Several users have one with this name, and which belong together is not known.
    Several(Vec<State>, Vec<State>),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Detail {
    File(FileChange),
    State(State, State),
    /// Such as the targets in `WantedBy`.
    Setting(BTreeSet<String>, BTreeSet<String>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    /// The type of a unit in words, such as `service` or `timer`.
    Present(&'static str),
    Disabled,
    /// Another name for this unit.
    Alias(String),
}

pub struct Services {
    pub system: Section,
    pub user: Section,
}

/// Compares the services, and notes in `systems` which files this covers.
pub fn compare(systems: &mut Systems) -> Result<Services, String> {
    let (old_system, old_user) = read(&mut systems.old)?;
    let (new_system, new_user) = read(&mut systems.new)?;
    Ok(Services {
        system: compare_all(systems, &old_system, &new_system),
        user: compare_all(systems, &old_user, &new_user),
    })
}

/// The store paths in which there is nothing but services.
pub fn only_services(systems: &Systems) -> Result<BTreeSet<StorePath>, String> {
    let mut only = BTreeSet::new();
    for side in [&systems.old, &systems.new] {
        for (path, files) in &side.covered {
            let mut tree = Tree::new();
            let is_whole = read_tree(Path::new(path.path()), "", &mut tree, &mut Budget::new())?;
            let is_covered = |(inside, entry): (&String, &Entry)| {
                files.contains(inside) || matches!(entry, Entry::EmptyFolder)
            };
            if is_whole && tree.iter().all(is_covered) {
                only.insert(path.clone());
            }
        }
    }
    Ok(only)
}

/// Services by name. Each user can have one with the same name.
type ByName = BTreeMap<String, Vec<Service>>;

#[derive(Default)]
struct Service {
    /// Everything in it, by the name to show. The one with the name of the service is its main file.
    files: BTreeMap<String, File>,
    /// The units that start it, by the setting that does this.
    started_by: BTreeMap<&'static str, BTreeSet<String>>,
}

struct File {
    /// The path inside the store, starting with the name of the store path.
    origin: String,
    entry: Entry,
}

fn read(side: &mut Side) -> Result<(ByName, ByName), String> {
    let system = side.own;
    let root = Path::new(system.root.path());
    let (mut for_system, mut for_users) = (ByName::new(), ByName::new());
    for folder in SYSTEM_FOLDERS {
        read_folder(system, root, folder, &mut side.covered, &mut for_system)?;
    }
    for folder in USER_FOLDERS {
        read_folder(system, root, folder, &mut side.covered, &mut for_users)?;
    }
    for (name, folder) in HOME_FOLDERS {
        for path in system.closure.iter().filter(|path| path.name() == *name) {
            let root = Path::new(path.path());
            read_folder(system, root, folder, &mut side.covered, &mut for_users)?;
        }
    }
    Ok((for_system, for_users))
}

fn read_folder(
    system: &System,
    root: &Path,
    folder: &str,
    covered: &mut Covered,
    services: &mut ByName,
) -> Result<(), String> {
    let Some(folder) = find_folder(system, root, folder, covered)? else {
        return Ok(());
    };
    let mut tree = Tree::new();
    if !read_tree(&folder, "", &mut tree, &mut Budget::new())? {
        return Err(format!("{} has too many files", safe::path(&folder)));
    }
    let folder = folder
        .to_str()
        .ok_or_else(|| format!("{} is not UTF-8", safe::path(&folder)))?;

    let mut found: BTreeMap<String, Service> = BTreeMap::new();
    let mut starts = Vec::new();
    for (inside, entry) in tree {
        // An empty folder, such as one for the units that a target starts, does nothing.
        if entry == Entry::EmptyFolder {
            continue;
        }
        let full = format!("{folder}/{inside}");
        let file = resolve(system, &full, entry, covered)?;
        let (first, rest) = match inside.split_once('/') {
            Some((first, rest)) => (first, Some(rest)),
            None => (inside.as_str(), None),
        };
        let started = STARTED_BY
            .iter()
            .find_map(|(end, setting)| Some((first.strip_suffix(end)?, *setting)));
        match (rest, started) {
            // Whether it is a plain link to the unit is clear only when every unit is known.
            (Some(unit), Some((by, setting))) if !unit.contains('/') => {
                starts.push((
                    unit.to_owned(),
                    by.to_owned(),
                    setting,
                    inside.clone(),
                    file,
                ));
            }
            _ => {
                let (name, label) = if let Some(name) = first.strip_suffix(PLIST) {
                    (name, name)
                } else if let Some(name) = first.strip_suffix(DROP_INS) {
                    (name, rest.unwrap_or(first))
                } else {
                    (first, inside.as_str())
                };
                let service = found.entry(name.to_owned()).or_default();
                service.files.insert(label.to_owned(), file);
            }
        }
    }
    for (unit, by, setting, inside, file) in starts {
        let service = found.entry(unit.clone()).or_default();
        if is_plain_start(&unit, &file.entry, service.files.get(&unit)) {
            service.started_by.entry(setting).or_default().insert(by);
        } else {
            service.files.insert(inside, file);
        }
    }
    for (name, mut service) in found {
        add_scripts(system, &mut service, covered)?;
        services.entry(name).or_default().push(service);
    }
    Ok(())
}

/// Finds a folder in a system, or `None` when the system does not have it. A link that leads nowhere is
/// an error, because the folder behind it could have had services.
fn find_folder(
    system: &System,
    root: &Path,
    folder: &str,
    covered: &mut Covered,
) -> Result<Option<PathBuf>, String> {
    let mut path = root.to_owned();
    let mut link = None;
    for name in folder.split('/') {
        path.push(name);
        match fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(cannot_read(&path, &error)),
        }
        link = path
            .to_str()
            .and_then(|path| split_store_path(system, path));
        path = fs::canonicalize(&path).map_err(|error| cannot_read(&path, &error))?;
    }
    // Where the folder itself is does not matter, because everything in it is compared.
    if let Some((store_path, inside)) = link {
        covered.entry(store_path).or_default().insert(inside);
    }
    Ok(Some(path))
}

/// Follows a link into generated files. A link to a package stays one, because tack does not look
/// inside packages.
fn resolve(
    system: &System,
    path: &str,
    mut entry: Entry,
    covered: &mut Covered,
) -> Result<File, String> {
    let mut path = path.to_owned();
    for _ in 0..MAX_HOPS {
        if let Some((origin, inside)) = split_store_path(system, &path) {
            covered.entry(origin).or_default().insert(inside);
        }
        let Entry::Link(target) = &entry else { break };
        let target = target.clone();
        let Some((store_path, _)) = split_store_path(system, &target) else {
            break;
        };
        if !is_unit_path(&store_path)? {
            break;
        }
        let mut tree = Tree::new();
        let mut budget = Budget::new();
        if fs::symlink_metadata(&target).is_err_and(|error| error.kind() == ErrorKind::NotFound) {
            break;
        }
        read_tree(Path::new(&target), "", &mut tree, &mut budget)?;
        let Some(next) = tree.remove("") else { break };
        entry = next;
        path = target;
    }
    let origin = split_store_path(system, &path)
        .map_or_else(String::new, |(store_path, inside)| {
            format!("{}/{inside}", store_path.name())
        });
    Ok(File { origin, entry })
}

/// Splits a path into its store path and the path inside that.
fn split_store_path(system: &System, path: &str) -> Option<(StorePath, String)> {
    let store_path = system.path_at_start(path)?;
    let inside = path[store_path.path().len()..].trim_start_matches('/');
    let inside = inside.to_owned();
    Some((store_path, inside))
}

/// Whether this holds a unit or job that was made from the configuration. The names of units for more
/// than one instance look as if they end with a version, as in `unit-getty-.service`.
fn is_unit_path(path: &StorePath) -> Result<bool, String> {
    let name = path.full_name();
    let is_unit = name.starts_with("unit-") || unit_type(name).is_some();
    Ok(is_unit || is_generated(path)?)
}

fn unit_type(name: &str) -> Option<&'static str> {
    let (_, end) = name.rsplit_once('.')?;
    UNIT_TYPES.iter().find(|unit| **unit == end).copied()
}

/// Whether a link in a folder such as `multi-user.target.wants` only says that the unit is started.
fn is_plain_start(unit: &str, entry: &Entry, main: Option<&File>) -> bool {
    let is_main = main.is_some_and(|main| main.entry == *entry);
    let Entry::Link(target) = entry else {
        return is_main;
    };
    let template = unit
        .split_once('@')
        .and_then(|(name, instance)| Some(format!("{name}@.{}", instance.rsplit_once('.')?.1)));
    let target = target.strip_prefix("../");
    is_main || target.is_some_and(|target| target == unit || Some(target) == template.as_deref())
}

/// Adds the scripts that the configuration has for a service. They are files of their own, and the unit
/// only has their paths.
fn add_scripts(
    system: &System,
    service: &mut Service,
    covered: &mut Covered,
) -> Result<(), String> {
    let texts: Vec<&str> = service.texts().collect();
    let scripts: BTreeSet<StorePath> = texts
        .iter()
        .flat_map(|text| {
            text.match_indices(system.store())
                .filter_map(|(at, _)| system.path_at_start(&text[at..]))
        })
        .filter(|path| {
            path.name().starts_with("unit-script-")
                || (path.name().ends_with("-start") && Path::new(path.path()).is_file())
        })
        .collect();
    for script in scripts {
        let mut tree = Tree::new();
        if !read_tree(Path::new(script.path()), "", &mut tree, &mut Budget::new())? {
            continue;
        }
        for (inside, entry) in tree {
            let (label, origin) = match inside.as_str() {
                "" => (script.name().to_owned(), script.name().to_owned()),
                _ => (inside.clone(), format!("{}/{inside}", script.name())),
            };
            if service.files.contains_key(&label) {
                // It stays among the dependencies.
                continue;
            }
            covered.entry(script.clone()).or_default().insert(inside);
            service.files.insert(label, File { origin, entry });
        }
    }
    Ok(())
}

impl Section {
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty() && self.unchanged == 0 && self.same_contents == 0
    }
}

impl Service {
    fn texts(&self) -> impl Iterator<Item = &str> {
        self.files.values().filter_map(|file| match &file.entry {
            Entry::File { bytes, .. } => std::str::from_utf8(bytes).ok(),
            Entry::Link(_) | Entry::EmptyFolder => None,
        })
    }

    fn state(&self, name: &str) -> State {
        match self.files.get(name).map(|file| &file.entry) {
            Some(Entry::Link(target)) if target == NOWHERE => State::Disabled,
            Some(Entry::Link(target)) if !target.contains('/') => State::Alias(target.clone()),
            _ => State::Present(unit_type(name).unwrap_or("service")),
        }
    }

    /// Whether its text sets `setting` to a list with `value`.
    fn says(&self, setting: &str, value: &str) -> bool {
        self.texts().flat_map(str::lines).any(|line| {
            line.split_once('=').is_some_and(|(name, values)| {
                name.trim() == setting && values.split_whitespace().any(|each| each == value)
            })
        })
    }

    fn is_same(&self, side: &Side, other: &Self, other_side: &Side) -> bool {
        self.started_by == other.started_by
            && self.files.len() == other.files.len()
            && self.files.iter().zip(&other.files).all(|(file, other)| {
                file.0 == other.0
                    && side.entry_key(&file.1.entry) == other_side.entry_key(&other.1.entry)
            })
    }

    fn is_identical(&self, other: &Self) -> bool {
        self.started_by == other.started_by
            && self.files.len() == other.files.len()
            && self
                .files
                .iter()
                .zip(&other.files)
                .all(|(file, other)| file.0 == other.0 && file.1.entry == other.1.entry)
    }
}

fn compare_all(systems: &Systems, old: &ByName, new: &ByName) -> Section {
    let mut section = Section::default();
    for name in old.keys().chain(new.keys()).collect::<BTreeSet<_>>() {
        let of = |services: &ByName| -> Vec<_> {
            let services = services.get(name).into_iter().flatten();
            services.map(|service| service.state(name)).collect()
        };
        let change = match (old.get(name), new.get(name)) {
            (Some(_), None) => Change::Removed(of(old)),
            (None, _) => Change::Added(of(new)),
            (Some(olds), Some(news)) => {
                let is_unchanged = olds.len() == news.len()
                    && olds
                        .iter()
                        .zip(news)
                        .all(|(old, new)| old.is_identical(new));
                if is_unchanged {
                    section.unchanged += 1;
                    continue;
                }
                // Set aside the ones that match, as for files that share a name.
                let mut olds: Vec<&Service> = olds.iter().collect();
                let mut news: Vec<&Service> = news.iter().collect();
                olds.retain(|old| {
                    let is_twin = |new: &&Service| old.is_same(&systems.old, new, &systems.new);
                    let twin = news.iter().position(is_twin);
                    twin.map(|at| news.swap_remove(at)).is_none()
                });
                match (olds.as_slice(), news.as_slice()) {
                    ([], []) => {
                        section.same_contents += 1;
                        continue;
                    }
                    ([old], [new]) => Change::Changed(compare_one(systems, name, old, new)),
                    _ => Change::Several(of(old), of(new)),
                }
            }
        };
        section.changes.insert(name.clone(), change);
    }
    section
}

fn compare_one(
    systems: &Systems,
    name: &str,
    old: &Service,
    new: &Service,
) -> BTreeMap<String, Detail> {
    let mut details = BTreeMap::new();
    let (old_state, new_state) = (old.state(name), new.state(name));
    let labels: BTreeSet<&String> = old.files.keys().chain(new.files.keys()).collect();
    for label in labels {
        let detail = match (old.files.get(label), new.files.get(label)) {
            _ if label == name && old_state != new_state => {
                Detail::State(old_state.clone(), new_state.clone())
            }
            (Some(old), Some(new)) => {
                let entries = ((&systems.old, &old.entry), (&systems.new, &new.entry));
                match compare_entries(&new.origin, entries.0, entries.1) {
                    Some(change) => Detail::File(change),
                    None => continue,
                }
            }
            (Some(_), None) => Detail::File(FileChange::Removed),
            (None, _) => Detail::File(FileChange::Added),
        };
        details.insert(label.clone(), detail);
    }
    for (_, setting) in STARTED_BY {
        let units = |service: &Service, other: &Service| -> BTreeSet<String> {
            let units = service.started_by.get(setting).into_iter().flatten();
            // The lines that changed show it already when the unit says so itself.
            let is_shown =
                |unit: &&String| service.says(setting, unit) && !other.says(setting, unit);
            units.filter(|unit| !is_shown(unit)).cloned().collect()
        };
        let (old, new) = (units(old, new), units(new, old));
        if old != new {
            details.insert((*setting).to_owned(), Detail::Setting(old, new));
        }
    }
    details
}
