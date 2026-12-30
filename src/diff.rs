use std::collections::{BTreeMap, BTreeSet};

use crate::contents::links::{self, Explained, is_link_folder};
use crate::contents::services::{self, Services};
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

#[derive(Debug)]
pub struct Section {
    pub changes: BTreeMap<String, Change>,
    pub unchanged: usize,
    /// Packages that were built again at the same version. An update can rebuild hundreds, and tack
    /// does not look inside them, so there is nothing to say about each.
    pub rebuilt: usize,
    /// Generated files whose contents differ only in store paths that are listed as changes.
    pub same_contents: usize,
    /// Folders of links to packages, where only the links to packages that are shown as changes changed.
    pub link_folders: usize,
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
    pub services: Services,
    pub dependencies: Section,
}

impl Diff {
    pub fn between(old: &System, new: &System) -> Result<Self, String> {
        let mut systems = Systems::new(old, new);
        let services = services::compare(&mut systems)?;
        let only_services = services::only_services(&systems)?;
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
                    **path != system.root
                        && !only_services.contains(path)
                        && !listed.iter().any(|packages| packages.contains(path))
                })
                .cloned()
                .collect()
        };
        let system = if old.root == new.root {
            None
        } else {
            Some(SystemChange {
                old: old.root.path().to_owned(),
                new: new.root.path().to_owned(),
                contents: contents::compare(&systems, &[&old.root], &[&new.root])?,
            })
        };
        let sides = [
            (old.packages.clone(), new.packages.clone()),
            (old.user_packages.clone(), new.user_packages.clone()),
            (dependencies(old), dependencies(new)),
        ];
        let mut sections = [const { Section::new() }; 3];
        let mut explained = Explained::default();
        for (section, (old, new)) in sections.iter_mut().zip(&sides) {
            section.compare(&systems, old, new, &mut explained)?;
        }
        // Last, because these depend on what every section shows.
        for (section, (old, new)) in sections.iter_mut().zip(&sides) {
            section.compare_link_folders(&systems, old, new, &explained)?;
        }
        let [packages, user_packages, dependencies] = sections;
        Ok(Self {
            system,
            packages,
            user_packages,
            services,
            dependencies,
        })
    }
}

impl Section {
    const fn new() -> Self {
        Self {
            changes: BTreeMap::new(),
            unchanged: 0,
            rebuilt: 0,
            same_contents: 0,
            link_folders: 0,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
            && self.unchanged == 0
            && self.rebuilt == 0
            && self.same_contents == 0
            && self.link_folders == 0
    }

    /// Compares everything but the folders of links, and adds the store paths behind each change to
    /// `explained`.
    fn compare(
        &mut self,
        systems: &Systems,
        old: &BTreeSet<StorePath>,
        new: &BTreeSet<StorePath>,
        explained: &mut Explained,
    ) -> Result<(), String> {
        for (name, old, new) in pairs(old, new).filter(|(name, ..)| !is_link_folder(name)) {
            if old == new {
                self.unchanged += 1;
                continue;
            }
            let change = change(&old, &new, || compare_contents(systems, &old, &new))?;
            let paths = old.symmetric_difference(&new).copied().cloned();
            match change {
                Change::Rebuilt(_, Some(Contents::Same)) => {
                    self.same_contents += 1;
                    continue;
                }
                Change::Rebuilt(_, None) => {
                    self.rebuilt += 1;
                    explained.rebuilt.extend(paths);
                    continue;
                }
                _ => explained.shown.extend(paths),
            }
            self.changes.insert(name.to_owned(), change);
        }
        Ok(())
    }

    fn compare_link_folders(
        &mut self,
        systems: &Systems,
        old: &BTreeSet<StorePath>,
        new: &BTreeSet<StorePath>,
        explained: &Explained,
    ) -> Result<(), String> {
        for (name, old, new) in pairs(old, new).filter(|(name, ..)| is_link_folder(name)) {
            if old == new {
                self.unchanged += 1;
                continue;
            }
            let change = change(&old, &new, || {
                let (old, new) = only_in_one(&old, &new);
                links::compare(systems, explained, &old, &new).map(Some)
            })?;
            if let Change::Rebuilt(_, Some(Contents::Same)) = change {
                self.link_folders += 1;
                continue;
            }
            self.changes.insert(name.to_owned(), change);
        }
        Ok(())
    }
}

type Paths<'a> = BTreeSet<&'a StorePath>;

/// Every name with its store paths in the old and the new system.
fn pairs<'a>(
    old: &'a BTreeSet<StorePath>,
    new: &'a BTreeSet<StorePath>,
) -> impl Iterator<Item = (&'a str, Paths<'a>, Paths<'a>)> {
    let mut old = by_name(old);
    let mut new = by_name(new);
    let names: BTreeSet<&str> = old.keys().chain(new.keys()).copied().collect();
    names.into_iter().map(move |name| {
        let take = |paths: &mut BTreeMap<_, _>| paths.remove(name).unwrap_or_default();
        (name, take(&mut old), take(&mut new))
    })
}

fn change(
    old: &Paths,
    new: &Paths,
    contents: impl FnOnce() -> Result<Option<Contents>, String>,
) -> Result<Change, String> {
    let (old_versions, new_versions) = (versions(old), versions(new));
    Ok(if new.is_empty() {
        Change::Removed(old_versions)
    } else if old.is_empty() {
        Change::Added(new_versions)
    } else if old_versions != new_versions {
        Change::Updated(old_versions, new_versions)
    } else {
        Change::Rebuilt(new_versions, contents()?)
    })
}

fn only_in_one<'a>(old: &Paths<'a>, new: &Paths<'a>) -> (Vec<&'a StorePath>, Vec<&'a StorePath>) {
    (
        old.difference(new).copied().collect(),
        new.difference(old).copied().collect(),
    )
}

fn compare_contents(
    systems: &Systems,
    old: &Paths,
    new: &Paths,
) -> Result<Option<Contents>, String> {
    let (old_only, new_only) = only_in_one(old, new);
    for path in old_only.iter().chain(&new_only) {
        if !contents::is_generated(path)? {
            return Ok(None);
        }
    }
    contents::compare(systems, &old_only, &new_only).map(Some)
}

fn by_name(paths: &BTreeSet<StorePath>) -> BTreeMap<&str, Paths<'_>> {
    let mut names: BTreeMap<&str, Paths<'_>> = BTreeMap::new();
    for path in paths {
        names.entry(path.name()).or_default().insert(path);
    }
    names
}

fn versions(paths: &Paths) -> Versions {
    let mut versions = Versions::new();
    for path in paths {
        *versions
            .entry(path.version().map(str::to_owned))
            .or_default() += 1;
    }
    versions
}
