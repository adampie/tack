use std::collections::{BTreeMap, BTreeSet};

use crate::nix::{StorePath, System};

/// How many store paths have each version. `None` is a path without a version in its name.
pub type Versions = BTreeMap<Option<String>, usize>;

#[derive(Debug, PartialEq, Eq)]
pub enum Change {
    Added(Versions),
    Removed(Versions),
    Updated(Versions, Versions),
    /// The versions are the same but the store paths are not.
    Rebuilt(Versions),
}

#[derive(Debug, Default)]
pub struct Section {
    pub changes: BTreeMap<String, Change>,
    pub unchanged: usize,
}

pub struct Diff {
    /// The old and new system paths, or `None` when they are the same.
    pub system: Option<(String, String)>,
    pub packages: Section,
    pub dependencies: Section,
}

impl Diff {
    pub fn between(old: &System, new: &System) -> Self {
        // A path shown under packages on either side is left out here on both, so a package that
        // stays only as a dependency is a removal and not also an addition.
        let dependencies = |system: &System| -> BTreeSet<StorePath> {
            system
                .closure
                .iter()
                .filter(|path| {
                    **path != system.root
                        && !old.packages.contains(path)
                        && !new.packages.contains(path)
                })
                .cloned()
                .collect()
        };
        Self {
            system: (old.root != new.root)
                .then(|| (old.root.path().to_owned(), new.root.path().to_owned())),
            packages: Section::between(&old.packages, &new.packages),
            dependencies: Section::between(&dependencies(old), &dependencies(new)),
        }
    }
}

impl Section {
    fn between(old: &BTreeSet<StorePath>, new: &BTreeSet<StorePath>) -> Self {
        let old = by_name(old);
        let new = by_name(new);
        let names: BTreeSet<&str> = old.keys().chain(new.keys()).copied().collect();

        let mut section = Self::default();
        for name in names {
            let change = match (old.get(name), new.get(name)) {
                (Some(old), Some(new)) if old == new => {
                    section.unchanged += 1;
                    continue;
                }
                (Some(old), Some(new)) => {
                    let (old, new) = (versions(old), versions(new));
                    if old == new {
                        Change::Rebuilt(new)
                    } else {
                        Change::Updated(old, new)
                    }
                }
                (Some(old), None) => Change::Removed(versions(old)),
                (None, Some(new)) => Change::Added(versions(new)),
                (None, None) => unreachable!("every name comes from one of the two systems"),
            };
            section.changes.insert(name.to_owned(), change);
        }
        section
    }
}

fn by_name(paths: &BTreeSet<StorePath>) -> BTreeMap<&str, BTreeSet<&StorePath>> {
    let mut names: BTreeMap<&str, BTreeSet<&StorePath>> = BTreeMap::new();
    for path in paths {
        names.entry(path.name()).or_default().insert(path);
    }
    names
}

fn versions(paths: &BTreeSet<&StorePath>) -> Versions {
    let mut versions = Versions::new();
    for path in paths {
        *versions
            .entry(path.version().map(str::to_owned))
            .or_default() += 1;
    }
    versions
}
