//! Reads what `mas`, the Mac App Store program that Homebrew uses, says about apps.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Deserializer, Value};

/// Folders of apps can be inside other folders, and nobody nests them deeply.
const MAX_DEPTH: usize = 4;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Installed {
    pub name: String,
    pub version: Option<String>,
}

impl Installed {
    /// Homebrew does not notice an app with letters in its version, so it never removes one.
    pub fn is_seen_by_homebrew(&self) -> bool {
        let version = self.version.as_deref().unwrap_or_default();
        version.chars().all(|c| c.is_ascii_digit() || c == '.')
    }
}

/// Reads lines such as `497799835  Xcode  (16.2)` from `mas list`.
pub fn parse_installed(text: &str) -> BTreeMap<u64, Installed> {
    let app = |line: &str| {
        let (id, rest) = line.trim().split_once(char::is_whitespace)?;
        let (name, version) = rest.rsplit_once('(')?;
        let version = version.trim_end_matches(')').trim();
        let app = Installed {
            name: name.trim().to_owned(),
            version: (!version.is_empty()).then(|| version.to_owned()),
        };
        // Apps from TestFlight all have 0, and Homebrew leaves them alone.
        Some((id.parse().ok().filter(|id| *id != 0)?, app))
    };
    text.lines().filter_map(app).collect()
}

/// Reads lines such as `497799835  Xcode  (16.1 -> 16.2)` from `mas outdated`, and returns the new
/// versions.
pub fn parse_outdated(text: &str) -> BTreeMap<u64, Option<String>> {
    let app = |line: &str| {
        let line = line.trim();
        let id = line.split(char::is_whitespace).next()?.parse().ok()?;
        let version = line.rsplit_once("-> ").map(|(_, version)| version);
        let version = version.map(|version| version.trim_end_matches(')').trim().to_owned());
        Some((id, version))
    };
    text.lines().filter_map(app).collect()
}

/// Reads the versions from `mas lookup --json`, which prints one object for each app it finds.
pub fn parse_versions(json: &str) -> BTreeMap<u64, String> {
    objects(json)
        .filter_map(|app| {
            let version = app["version"]
                .as_str()
                .filter(|version| !version.is_empty())?;
            Some((app["adamID"].as_u64()?, version.to_owned()))
        })
        .collect()
}

/// Reads where the apps are from `mas list --json`.
pub fn parse_paths(json: &str) -> BTreeSet<PathBuf> {
    objects(json)
        .filter_map(|app| fs::canonicalize(app["path"].as_str()?).ok())
        .collect()
}

fn objects(json: &str) -> impl Iterator<Item = Value> {
    Deserializer::from_str(json)
        .into_iter::<Value>()
        .map_while(Result::ok)
}

/// The apps in a folder that have a receipt from the App Store. `mas` finds apps through Spotlight,
/// so it does not see all of these when Spotlight is off or behind.
pub fn with_receipt(folder: &Path) -> BTreeSet<PathBuf> {
    let mut apps = BTreeSet::new();
    find(folder, MAX_DEPTH, &mut apps);
    apps
}

fn find(folder: &Path, depth: usize, apps: &mut BTreeSet<PathBuf>) {
    // This only looks for something to warn about, so what cannot be read is no reason to stop.
    for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
        let path = entry.path();
        let is_folder = entry.file_type().is_ok_and(|kind| kind.is_dir());
        if !is_folder || entry.file_name().as_encoded_bytes().starts_with(b".") {
            continue;
        }
        if path.extension().is_some_and(|extension| extension == "app") {
            let receipt = fs::metadata(path.join("Contents/_MASReceipt/receipt"));
            if receipt.is_ok_and(|receipt| receipt.len() > 0) {
                apps.extend(fs::canonicalize(path));
            }
        } else if depth > 1 {
            find(&path, depth - 1, apps);
        }
    }
}
