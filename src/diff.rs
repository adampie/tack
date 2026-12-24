use std::collections::{BTreeMap, BTreeSet};

use crate::contents::{self, Contents, Systems};
use crate::nix::{StorePath, System};

/// How many store paths have each version. `None` is a path without a version in its name.
pub type Versions = BTreeMap<Option<String>, usize>;

#[derive(Debug, PartialEq, Eq)]
pub enum Change {
    Added(Versions),
    Removed(Versions),
    Updated(Versions, Versions),
    /// The versions are the same but the store paths are not. The contents are `None` for packages,
    /// which tack does not look inside.
    Rebuilt(Versions, Option<Contents>),
}

#[derive(Debug, Default)]
pub struct Section {
    pub changes: BTreeMap<String, Change>,
    pub unchanged: usize,
    /// Generated files whose contents differ only in store paths that are listed as changes.
    pub same_contents: usize,
}

pub struct SystemChange {
    pub old: String,
    pub new: String,
    pub contents: Contents,
}

pub struct Diff {
    /// `None` when both are the same system.
    pub system: Option<SystemChange>,
    pub packages: Section,
    pub user_packages: Section,
    pub dependencies: Section,
}

impl Diff {
    pub fn between(old: &System, new: &System) -> Result<Self, String> {
        // A path shown under packages on either side is left out here on both, so a package that
        // stays only as a dependency is a removal and not also an addition.
        let listed = [
            &old.packages,
            &new.packages,
            &old.user_packages,
            &new.user_packages,
        ];
        let dependencies = |system: &System| -> BTreeSet<StorePath> {
            system
                .closure
                .iter()
                .filter(|path| {
                    **path != system.root && !listed.iter().any(|packages| packages.contains(path))
                })
                .cloned()
                .collect()
        };
        let systems = Systems::new(old, new);
        let system = if old.root == new.root {
            None
        } else {
            Some(SystemChange {
                old: old.root.path().to_owned(),
                new: new.root.path().to_owned(),
                contents: contents::compare(&systems, &[&old.root], &[&new.root])?,
            })
        };
        Ok(Self {
            system,
            packages: Section::between(&systems, &old.packages, &new.packages)?,
            user_packages: Section::between(&systems, &old.user_packages, &new.user_packages)?,
            dependencies: Section::between(&systems, &dependencies(old), &dependencies(new))?,
        })
    }
}

impl Section {
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty() && self.unchanged == 0 && self.same_contents == 0
    }

    fn between(
        systems: &Systems,
        old: &BTreeSet<StorePath>,
        new: &BTreeSet<StorePath>,
    ) -> Result<Self, String> {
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
                    let (old_versions, new_versions) = (versions(old), versions(new));
                    if old_versions != new_versions {
                        Change::Updated(old_versions, new_versions)
                    } else {
                        let contents = compare_contents(systems, old, new)?;
                        if contents == Some(Contents::Same) {
                            section.same_contents += 1;
                            continue;
                        }
                        Change::Rebuilt(new_versions, contents)
                    }
                }
                (Some(old), None) => Change::Removed(versions(old)),
                (None, Some(new)) => Change::Added(versions(new)),
                (None, None) => unreachable!("every name comes from one of the two systems"),
            };
            section.changes.insert(name.to_owned(), change);
        }
        Ok(section)
    }
}

fn compare_contents(
    systems: &Systems,
    old: &BTreeSet<&StorePath>,
    new: &BTreeSet<&StorePath>,
) -> Result<Option<Contents>, String> {
    let old_only: Vec<&StorePath> = old.difference(new).copied().collect();
    let new_only: Vec<&StorePath> = new.difference(old).copied().collect();
    for path in old_only.iter().chain(&new_only) {
        if !contents::is_generated(path)? {
            return Ok(None);
        }
    }
    contents::compare(systems, &old_only, &new_only).map(Some)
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
