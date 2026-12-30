//! Compares the folders of links that make up a profile, such as `system-path`. Every changed package
//! changes links in them, so only what no other line of the plan explains is worth showing.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use super::{
    Budget, Contents, Entry, FileChange, Side, Systems, cannot_read, compare_entries, is_same_text,
    read_tree,
};
use crate::nix::{StorePath, USER_PROFILES};
use crate::safe;

const SYSTEM_PROFILE: &str = "system-path";
/// A desktop has tens of thousands of links.
const MAX_LINKS: usize = 500_000;
/// Links in a store cannot go in circles, so this only guards against a broken one.
const MAX_HOPS: usize = 40;

/// What the packages in a profile are indexed by. These are made again from the packages' own files.
const INDEXES: &[&str] = &[
    "/info/dir",
    "/mimeinfo.cache",
    "/icon-theme.cache",
    "/gschemas.compiled",
];
const MIME_INDEXES: &str = "share/mime/";

pub fn is_link_folder(name: &str) -> bool {
    name == SYSTEM_PROFILE || USER_PROFILES.contains(&name)
}

/// The store paths that can be the reason for a change in a folder of links.
#[derive(Default)]
pub struct Explained {
    /// The plan names these as changes.
    pub shown: BTreeSet<StorePath>,
    /// The plan only counts these packages, so a link that starts to lead to one is worth showing.
    pub rebuilt: BTreeSet<StorePath>,
}

/// Finds what changed in a folder of links for another reason than the store paths in `explained`.
/// `Same` means that they explain everything.
pub fn compare(
    systems: &Systems,
    explained: &Explained,
    old: &[&StorePath],
    new: &[&StorePath],
) -> Result<Contents, String> {
    let ([old], [new]) = (old, new) else {
        // Which belongs to which user is not known.
        return Ok(Contents::Skipped(
            "several share this name, contents not compared",
        ));
    };
    let mut comparison = Comparison {
        old: &systems.old,
        new: &systems.new,
        explained,
        left: MAX_LINKS,
        budget: Budget::new(),
        changes: BTreeMap::new(),
    };
    let nodes = (
        Some(follow(&systems.old, Path::new(old.path()), 0)?),
        Some(follow(&systems.new, Path::new(new.path()), 0)?),
    );
    Ok(if !comparison.compare("", nodes)? {
        Contents::Skipped("too large to compare")
    } else if comparison.changes.is_empty() {
        Contents::Same
    } else {
        Contents::Changed(comparison.changes)
    })
}

/// What a name in a profile leads to, after following links from one profile to another.
enum Node {
    Folder(PathBuf),
    File(PathBuf),
    Link(String),
}

struct Comparison<'a> {
    old: &'a Side<'a>,
    new: &'a Side<'a>,
    explained: &'a Explained,
    left: usize,
    budget: Budget,
    changes: BTreeMap<String, FileChange>,
}

impl Comparison<'_> {
    /// Returns `false` when there is too much to compare.
    fn compare(
        &mut self,
        inside: &str,
        (old, new): (Option<Node>, Option<Node>),
    ) -> Result<bool, String> {
        let Some(left) = self.left.checked_sub(1) else {
            return Ok(false);
        };
        self.left = left;
        let (old_side, new_side) = (self.old, self.new);
        if let (Some(Node::Link(old)), Some(Node::Link(new))) = (&old, &new)
            && (old == new
                || is_same_text((old_side, old), (new_side, new))
                || self.leads_to_rebuild(old, new))
        {
            return Ok(true);
        }
        // A folder that only one package has is a single link, and becomes a folder of links when
        // another package brings the same one. That alone changes nothing.
        let old_names = match &old {
            Some(old) => names_inside(old, new.is_some())?,
            None => None,
        };
        let new_names = match &new {
            Some(new) => names_inside(new, old.is_some())?,
            None => None,
        };
        let (old_leaf, new_leaf) = (
            old.as_ref().filter(|_| old_names.is_none()),
            new.as_ref().filter(|_| new_names.is_none()),
        );
        let is_empty =
            |names: &Option<BTreeSet<String>>| names.as_ref().is_some_and(BTreeSet::is_empty);
        let change = match (old_leaf, new_leaf) {
            (None, None) => match (is_empty(&old_names), is_empty(&new_names)) {
                (true, false) if new.is_none() => Some(FileChange::Removed),
                (false, true) if old.is_none() => Some(FileChange::Added),
                _ => None,
            },
            (Some(old), Some(new)) => match self.compare_leaves(inside, old, new)? {
                Some(change) => change,
                None => return Ok(false),
            },
            (Some(old), None) => {
                (!self.is_explained(inside, old_side, old)).then_some(if new.is_some() {
                    FileChange::Other(KIND)
                } else {
                    FileChange::Removed
                })
            }
            (None, Some(new)) => {
                (!self.is_explained(inside, new_side, new)).then_some(if old.is_some() {
                    FileChange::Other(KIND)
                } else {
                    FileChange::Added
                })
            }
        };
        if let Some(change) = change {
            self.changes.insert(inside.to_owned(), change);
        }

        let (old_names, new_names) = (old_names.unwrap_or_default(), new_names.unwrap_or_default());
        for name in old_names.union(&new_names) {
            let child = |side: &Side, node: &Option<Node>, names: &BTreeSet<String>| match node {
                Some(node) if names.contains(name) => child(side, node, name).map(Some),
                _ => Ok(None),
            };
            let nodes = (
                child(old_side, &old, &old_names)?,
                child(new_side, &new, &new_names)?,
            );
            let inside = match inside {
                "" => name.clone(),
                _ => format!("{inside}/{name}"),
            };
            if !self.compare(&inside, nodes)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The outer `None` means that there is too much to compare.
    fn compare_leaves(
        &mut self,
        inside: &str,
        old: &Node,
        new: &Node,
    ) -> Result<Option<Option<FileChange>>, String> {
        // One package can hide a file of another, so either of the two is a reason.
        if self.is_explained(inside, self.old, old) || self.is_explained(inside, self.new, new) {
            return Ok(Some(None));
        }
        let mut entry = |node: &Node| -> Result<Option<Entry>, String> {
            Ok(match node {
                Node::Link(target) => Some(Entry::Link(target.clone())),
                Node::File(path) | Node::Folder(path) => {
                    let mut tree = BTreeMap::new();
                    read_tree(path, "", &mut tree, &mut self.budget)?;
                    tree.remove("")
                }
            })
        };
        let (Some(old), Some(new)) = (entry(old)?, entry(new)?) else {
            return Ok(None);
        };
        Ok(Some(compare_entries((self.old, &old), (self.new, &new))))
    }

    /// Whether both links lead to the same place in two builds of one package.
    fn leads_to_rebuild(&self, old: &str, new: &str) -> bool {
        let is_rebuilt = |side: &Side, target: &str| {
            let path = side.own.path_at_start(target);
            path.is_some_and(|path| self.explained.rebuilt.contains(&path))
        };
        is_rebuilt(self.old, old)
            && is_rebuilt(self.new, new)
            && self.old.show(old) == self.new.show(new)
    }

    fn is_explained(&self, inside: &str, side: &Side, node: &Node) -> bool {
        match node {
            Node::Link(target) => side
                .own
                .path_at_start(target)
                .is_some_and(|path| self.explained.shown.contains(&path)),
            Node::File(_) => {
                let is_index = inside.starts_with(MIME_INDEXES)
                    || INDEXES.iter().any(|index| inside.ends_with(index));
                let Explained { shown, rebuilt } = self.explained;
                is_index && !(shown.is_empty() && rebuilt.is_empty())
            }
            Node::Folder(_) => false,
        }
    }
}

const KIND: &str = "replaced by another kind of file";

/// The names in a folder, or `None` for anything else. A link to a folder counts as one only when
/// there is something to compare it with.
fn names_inside(node: &Node, has_other: bool) -> Result<Option<BTreeSet<String>>, String> {
    let folder = match node {
        Node::Folder(path) => path.as_path(),
        Node::Link(target) if has_other && Path::new(target).is_absolute() => {
            match fs::metadata(target) {
                Ok(metadata) if metadata.is_dir() => Path::new(target),
                Ok(_) => return Ok(None),
                Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(cannot_read(Path::new(target), &error)),
            }
        }
        Node::Link(_) | Node::File(_) => return Ok(None),
    };
    let failed = |error: std::io::Error| cannot_read(folder, &error);
    let mut names = BTreeSet::new();
    for entry in fs::read_dir(folder).map_err(failed)? {
        let name = entry.map_err(failed)?.file_name();
        let name = name
            .to_str()
            .ok_or_else(|| format!("{} has a file name that is not UTF-8", safe::path(folder)))?;
        names.insert(name.to_owned());
    }
    Ok(Some(names))
}

fn child(side: &Side, node: &Node, name: &str) -> Result<Node, String> {
    match node {
        Node::Link(target) => Ok(Node::Link(format!(
            "{}/{name}",
            target.trim_end_matches('/')
        ))),
        Node::Folder(path) | Node::File(path) => follow(side, &path.join(name), 0),
    }
}

/// Reads a path in a profile. A link that leads into another profile is followed there, because that
/// profile is not a package that the plan could show.
fn follow(side: &Side, path: &Path, hops: usize) -> Result<Node, String> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        // The link that led here goes nowhere.
        Err(error) if hops > 0 && error.kind() == ErrorKind::NotFound => {
            return Ok(Node::Link(path.display().to_string()));
        }
        Err(error) => return Err(cannot_read(path, &error)),
    };
    if metadata.is_dir() {
        return Ok(Node::Folder(path.to_owned()));
    }
    if !metadata.is_symlink() {
        return Ok(Node::File(path.to_owned()));
    }
    let target = fs::read_link(path).map_err(|error| cannot_read(path, &error))?;
    let target = target
        .to_str()
        .ok_or_else(|| format!("{} is a link that is not UTF-8", safe::path(path)))?;
    follow_target(side, target, hops + 1)
}

fn follow_target(side: &Side, target: &str, hops: usize) -> Result<Node, String> {
    let link = || Ok(Node::Link(target.to_owned()));
    let Some(profile) = side.own.path_at_start(target) else {
        return link();
    };
    if !is_link_folder(profile.name()) || hops > MAX_HOPS {
        return link();
    }
    // Any folder on the way can be a link to a package.
    let mut node = follow(side, Path::new(profile.path()), hops)?;
    let rest = &target[profile.path().len()..];
    for name in rest.split('/').filter(|name| !name.is_empty()) {
        node = match node {
            Node::Folder(path) => follow(side, &path.join(name), hops)?,
            Node::Link(_) => child(side, &node, name)?,
            Node::File(_) => return link(),
        };
    }
    Ok(node)
}
