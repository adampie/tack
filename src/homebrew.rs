//! Works out what applying a nix-darwin system would do to Homebrew.
//!
//! nix-darwin runs `brew bundle` when it activates a system, and Homebrew then compares the packages
//! on the Mac with a Brewfile in that system. tack asks Homebrew the same questions with commands
//! that only read. What tack cannot find out is never left out: the plan says so.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread;

use serde_json::Value;

use crate::nix::System;
use brewfile::Brewfile;
use settings::{Cleanup, Settings};

#[path = "homebrew/brewfile.rs"]
mod brewfile;
#[path = "homebrew/settings.rs"]
mod settings;
#[cfg(test)]
#[path = "homebrew/tests.rs"]
mod tests;

/// What applying a system does to Homebrew.
#[derive(Debug, PartialEq, Eq)]
pub enum Homebrew {
    /// The system leaves Homebrew alone.
    NotManaged,
    /// Applying can change Homebrew, and this is why tack cannot say how.
    NotCompared(String),
    Compared(Changes),
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Changes {
    pub sections: Vec<Section>,
    /// What else to know before applying, such as what tack does not check.
    pub notes: Vec<String>,
    /// Homebrew can look for newer versions first, so it can install others than these.
    pub can_update_first: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Section {
    pub title: &'static str,
    pub changes: BTreeMap<String, Change>,
    pub unchanged: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Change {
    pub kind: Kind,
    pub note: Option<&'static str>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Kind {
    Added(Version),
    Removed(Version),
    Changed(Version, Version),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Version {
    Known(String),
    /// What to say instead of a version.
    Words(&'static str),
}

const UNKNOWN: Version = Version::Words("version not known");
const TAP: Version = Version::Words("tap");

const DEPENDENCY: &str = "a dependency";
const MAYBE: &str = "only if a package that changes needs it";
const OTHER_TAP: &str = "installed again, from another tap";
const UNVERSIONED: &str = "may be installed again, because it has no version to compare";
const NEW_TAP: &str = "from a tap that is not on this Mac yet";
const ZAPPED: &str = "with its settings and data";

impl Homebrew {
    /// Whether applying certainly leaves Homebrew as it is.
    pub fn stays_the_same(&self) -> bool {
        match self {
            Self::NotManaged => true,
            Self::NotCompared(_) => false,
            Self::Compared(changes) => {
                changes.sections.iter().all(|s| s.changes.is_empty())
                    && changes.notes.is_empty()
                    && !changes.can_update_first
            }
        }
    }
}

/// The parts of this Mac that decide what Homebrew does. Tests use other ones.
pub struct Mac {
    pub current_system: PathBuf,
    pub system_env_file: PathBuf,
    pub home: PathBuf,
    /// `None` asks the system.
    pub user: Option<String>,
}

impl Mac {
    pub fn this() -> Self {
        Self {
            current_system: "/run/current-system".into(),
            system_env_file: "/etc/homebrew/brew.env".into(),
            home: std::env::home_dir().unwrap_or_default(),
            user: None,
        }
    }

    /// Homebrew keeps no older states, so only a change from the running system can be compared.
    pub fn compare(&self, old: &System, new: &System) -> Homebrew {
        let settings = match Settings::read(Path::new(new.root.path())) {
            Ok(None) => return Homebrew::NotManaged,
            Ok(Some(settings)) => settings,
            Err(why) => return Homebrew::NotCompared(why),
        };
        let runs_old = fs::canonicalize(&self.current_system)
            .is_ok_and(|current| current == Path::new(old.root.path()));
        if !runs_old {
            return Homebrew::NotCompared(
                "tack can only compare it with the system this Mac is running".to_owned(),
            );
        }
        match self.compare_with_installed(&settings) {
            Ok(changes) => Homebrew::Compared(changes),
            Err(why) => Homebrew::NotCompared(why),
        }
    }

    fn compare_with_installed(&self, settings: &Settings) -> Result<Changes, String> {
        let brew = settings.brew();
        if !brew.exists() {
            return Ok(Changes {
                notes: vec![format!(
                    "Homebrew is not installed at {}, so applying skips it",
                    brew.display()
                )],
                ..Changes::default()
            });
        }
        let user = match &self.user {
            Some(user) => user.clone(),
            None => current_user()?,
        };
        if user != settings.user {
            return Err(format!(
                "it belongs to {}, so run tack as that user",
                settings.user
            ));
        }
        let file = fs::read_to_string(&settings.brewfile)
            .map_err(|error| format!("cannot read {}: {error}", settings.brewfile.display()))?;
        let brewfile = Brewfile::parse(&file)?;

        let prefix = brew.parent().and_then(Path::parent).unwrap_or(&brew);
        let from_files = settings::read_env_files(&self.system_env_file, prefix, &self.home)?;
        let updates_itself = check_env(&settings.env, &from_files)?;

        let programs = Programs {
            brew: &brew,
            settings,
            home: &self.home,
        };
        let mut changes = Comparison::new(&programs, &brewfile)?.finish()?;
        let can_install = settings.upgrade
            || changes.sections.iter().any(|section| {
                let mut changes = section.changes.values();
                changes.any(|change| !matches!(change.kind, Kind::Removed(_)))
            });
        changes.can_update_first = updates_itself && can_install;
        Ok(changes)
    }
}

fn current_user() -> Result<String, String> {
    let output = Command::new("id")
        .arg("-un")
        .output()
        .map_err(|error| format!("cannot run id to read the user name: {error}"))?;
    if !output.status.success() {
        return Err(format!("cannot read the user name ({})", output.status));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

/// Returns whether Homebrew can update itself when the system is applied. Fails for settings that
/// change what `brew bundle` does in ways tack does not follow, or that would let a command that
/// should only read do an update.
fn check_env(
    activation: &BTreeMap<String, String>,
    files: &BTreeMap<String, String>,
) -> Result<bool, String> {
    let mut all = activation.clone();
    all.extend(files.clone());
    let is_set = |name: &str| all.get(name).is_some_and(|value| !value.is_empty());
    let not_followed = all.keys().find(|name| {
        let changes_bundle =
            name.starts_with("HOMEBREW_BUNDLE_") && *name != "HOMEBREW_BUNDLE_FILE";
        (changes_bundle || *name == "HOMEBREW_FORCE_API_AUTO_UPDATE") && is_set(name)
    });
    if let Some(name) = not_followed {
        return Err(format!(
            "{name} is set, and tack does not know what it changes"
        ));
    }
    const NO_UPDATE: &str = "HOMEBREW_NO_AUTO_UPDATE";
    if files.get(NO_UPDATE).is_some_and(String::is_empty) {
        return Err(format!(
            "{NO_UPDATE} is empty in brew.env, so tack cannot ask Homebrew anything without \
             updating it"
        ));
    }
    Ok(!is_set(NO_UPDATE))
}

/// Runs Homebrew and `mas` as nix-darwin does. Every command here must only read.
struct Programs<'a> {
    brew: &'a Path,
    settings: &'a Settings,
    home: &'a Path,
}

impl Programs<'_> {
    fn path(&self) -> OsString {
        let inherited = std::env::var("PATH").unwrap_or_default();
        self.settings.path.replace("$PATH", &inherited).into()
    }

    fn run(&self, program: &Path, args: &[&str]) -> Result<Output, String> {
        Command::new(program)
            .args(args)
            // Activation does not get the user's environment either.
            .env_clear()
            .env("PATH", self.path())
            .env("HOME", self.home)
            .env("USER", &self.settings.user)
            .env("LOGNAME", &self.settings.user)
            .envs(&self.settings.env)
            .env("HOMEBREW_NO_AUTO_UPDATE", "1")
            .env("HOMEBREW_NO_ANALYTICS", "1")
            .env("HOMEBREW_NO_ENV_HINTS", "1")
            .env("HOMEBREW_NO_COLOR", "1")
            // Homebrew asks nothing, and never goes on to make changes, without a terminal.
            .stdin(Stdio::null())
            .output()
            .map_err(|error| format!("cannot run {}: {error}", program.display()))
    }

    fn read(&self, program: &Path, args: &[&str]) -> Result<String, String> {
        let output = self.run(program, args)?;
        if !output.status.success() {
            return Err(failure(program, args, &output));
        }
        text(program, output.stdout)
    }

    fn installed(&self) -> Result<Packages, String> {
        let args = ["info", "--json=v2", "--installed"];
        Packages::parse(&self.read(self.brew, &args)?)
    }

    fn taps(&self) -> Result<BTreeSet<String>, String> {
        let taps = self.read(self.brew, &["tap"])?;
        Ok(taps.lines().map(|tap| tap.trim().to_owned()).collect())
    }

    /// What Homebrew would uninstall, by the heading it lists it under. It lists that and changes
    /// nothing, because this does not pass `--force`.
    fn extra(&self) -> Result<BTreeMap<String, Vec<String>>, String> {
        let file = format!("--file={}", self.settings.brewfile.display());
        let args = ["bundle", "cleanup", &file];
        let output = self.run(self.brew, &args)?;
        // It fails when there is something to uninstall.
        if !matches!(output.status.code(), Some(0 | 1)) {
            return Err(failure(self.brew, &args, &output));
        }
        let extra = parse_extra(&text(self.brew, output.stdout.clone())?)?;
        if output.status.success() != extra.is_empty() {
            return Err(failure(self.brew, &args, &output));
        }
        Ok(extra)
    }

    /// Looks up packages that are not installed. One that Homebrew does not know is left out.
    fn look_up(&self, kind: &str, names: &[&str]) -> Vec<Package> {
        let look_up = |names: &[&str]| {
            let args = [&["info", "--json=v2", kind], names].concat();
            let found = Packages::parse(&self.read(self.brew, &args)?)?;
            Ok::<_, String>([found.formulae, found.casks].concat())
        };
        match names {
            [] => Vec::new(),
            _ => look_up(names).unwrap_or_else(|_| {
                let each = names.iter().map(|name| look_up(&[name]));
                each.flat_map(Result::unwrap_or_default).collect()
            }),
        }
    }

    /// Everything that these formulae need, directly or not.
    fn dependencies(&self, formulae: &[&str]) -> Result<BTreeSet<String>, String> {
        if formulae.is_empty() {
            return Ok(BTreeSet::new());
        }
        let args = [&["deps", "--union", "--full-name", "--formula"], formulae].concat();
        let names = self.read(self.brew, &args)?;
        Ok(names.lines().map(|name| name.trim().to_owned()).collect())
    }

    /// Which of these casks Homebrew would upgrade when it includes the ones that update
    /// themselves. This names the casks, and never one without a version, because Homebrew would
    /// download those whole to compare them.
    fn outdated_casks(&self, casks: &[&str]) -> Result<BTreeSet<String>, String> {
        if casks.is_empty() {
            return Ok(BTreeSet::new());
        }
        let args = [
            &["outdated", "--json=v2", "--greedy-auto-updates", "--cask"],
            casks,
        ]
        .concat();
        let output = self.run(self.brew, &args)?;
        // It fails when one of them is outdated.
        if !matches!(output.status.code(), Some(0 | 1)) {
            return Err(failure(self.brew, &args, &output));
        }
        let json: Value = serde_json::from_slice(&output.stdout)
            .map_err(|_| failure(self.brew, &args, &output))?;
        let casks = json["casks"].as_array().ok_or_else(unknown_json)?;
        casks
            .iter()
            .map(|cask| string(&cask["name"]).ok_or_else(unknown_json))
            .collect()
    }

    /// The program Homebrew uses for the Mac App Store.
    fn mas(&self) -> Result<PathBuf, String> {
        std::env::split_paths(&self.path())
            .map(|folder| folder.join("mas"))
            .find(|mas| mas.is_file())
            .ok_or_else(|| "mas is not installed".to_owned())
    }
}

fn failure(program: &Path, args: &[&str], output: &Output) -> String {
    let program = program.file_name().unwrap_or_default().display();
    let stderr = String::from_utf8_lossy(&output.stderr);
    let why = stderr
        .lines()
        .find(|line| line.starts_with("Error:"))
        .or_else(|| stderr.lines().rfind(|line| !line.trim().is_empty()))
        .unwrap_or("it did not say why");
    // The rest can be a long list of packages.
    let args = args[..args.len().min(2)].join(" ");
    format!(
        "{program} {args} failed ({}): {}",
        output.status,
        why.trim()
    )
}

fn text(program: &Path, bytes: Vec<u8>) -> Result<String, String> {
    String::from_utf8(bytes).map_err(|_| format!("{} did not print UTF-8", program.display()))
}

fn unknown_json() -> String {
    "tack does not know the format Homebrew answered in".to_owned()
}

fn string(value: &Value) -> Option<String> {
    value.as_str().map(str::to_owned)
}

fn strings(value: &Value) -> Vec<String> {
    let values = value.as_array().into_iter().flatten();
    values.filter_map(string).collect()
}

/// Reads what `brew bundle cleanup` would uninstall.
fn parse_extra(text: &str) -> Result<BTreeMap<String, Vec<String>>, String> {
    let mut extra: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut heading = None;
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        // What follows is a list of old downloads, and of which taps Homebrew trusts.
        if line.starts_with("Would `brew cleanup`")
            || line.starts_with("Would untrust ")
            || line.starts_with("Would trust ")
            || line.starts_with("Run `brew ")
        {
            break;
        }
        if let Some(what) = line
            .strip_prefix("Would uninstall ")
            .or_else(|| line.strip_prefix("Would untap").map(|_| "taps:"))
        {
            heading = Some(what.trim_end_matches(':').to_owned());
            continue;
        }
        let is_known = !line.starts_with("Would ");
        let heading = heading.clone().filter(|_| is_known).ok_or_else(|| {
            format!(
                "tack does not know what Homebrew means by {:?}",
                line.trim()
            )
        })?;
        extra
            .entry(heading)
            .or_default()
            .push(line.trim().to_owned());
    }
    Ok(extra)
}

#[derive(Clone, Debug)]
struct Package {
    /// The name to show, which has the tap in it unless that is one of Homebrew's own.
    name: String,
    /// Every name that a Brewfile can use for it.
    names: BTreeSet<String>,
    tap: Option<String>,
    installed: Version,
    available: Version,
    outdated: bool,
    pinned: bool,
    needs_formulae: Vec<String>,
    needs_casks: Vec<String>,
}

impl Package {
    fn formula(json: &Value) -> Option<Self> {
        let name = string(&json["full_name"])?;
        let kegs = json["installed"].as_array()?;
        let newest = kegs.last().and_then(|keg| string(&keg["version"]));
        let installed = string(&json["linked_keg"]).or(newest);
        let available =
            string(&json["versions"]["stable"]).map(|version| match json["revision"].as_u64() {
                None | Some(0) => version,
                Some(revision) => format!("{version}_{revision}"),
            });
        let needs = |keg: &Value| -> Vec<String> {
            let needs = keg["runtime_dependencies"].as_array().into_iter().flatten();
            needs
                .filter_map(|need| string(&need["full_name"]))
                .collect()
        };
        Some(Self {
            names: all_names(json, &["name", "full_name"], &["aliases", "oldnames"]),
            name,
            tap: string(&json["tap"]),
            installed: known(installed),
            available: known(available),
            outdated: json["outdated"].as_bool()?,
            pinned: json["pinned"].as_bool()?,
            needs_formulae: kegs.iter().flat_map(needs).collect(),
            needs_casks: Vec::new(),
        })
    }

    fn cask(json: &Value) -> Option<Self> {
        Some(Self {
            name: string(&json["full_token"])?,
            names: all_names(json, &["token", "full_token"], &["old_tokens"]),
            tap: string(&json["tap"]),
            installed: known(string(&json["installed"])),
            available: known(string(&json["version"])),
            outdated: json["outdated"].as_bool()?,
            // Older versions of Homebrew cannot pin casks.
            pinned: json["pinned"].as_bool().unwrap_or(false),
            needs_formulae: strings(&json["depends_on"]["formula"]),
            needs_casks: strings(&json["depends_on"]["cask"]),
        })
    }

    fn upgrade(&self) -> Kind {
        Kind::Changed(self.installed.clone(), self.available.clone())
    }
}

fn known(version: Option<String>) -> Version {
    version.map_or(UNKNOWN, Version::Known)
}

fn all_names(json: &Value, names: &[&str], lists: &[&str]) -> BTreeSet<String> {
    let mut all: BTreeSet<String> = names.iter().filter_map(|key| string(&json[key])).collect();
    all.extend(lists.iter().flat_map(|key| strings(&json[key])));
    if let Some(tap) = string(&json["tap"]) {
        let short: Vec<String> = all.iter().filter(|n| !n.contains('/')).cloned().collect();
        all.extend(short.iter().map(|name| format!("{tap}/{name}")));
    }
    all
}

struct Packages {
    formulae: Vec<Package>,
    casks: Vec<Package>,
}

impl Packages {
    fn parse(text: &str) -> Result<Self, String> {
        let json: Value = serde_json::from_str(text).map_err(|_| unknown_json())?;
        let all = |key: &str, read: fn(&Value) -> Option<Package>| {
            let packages = json[key].as_array().ok_or_else(unknown_json)?;
            let read = |package| read(package).ok_or_else(unknown_json);
            packages.iter().map(read).collect::<Result<Vec<_>, _>>()
        };
        Ok(Self {
            formulae: all("formulae", Package::formula)?,
            casks: all("casks", Package::cask)?,
        })
    }
}

fn find<'a>(packages: &'a [Package], name: &str) -> Option<&'a Package> {
    packages.iter().find(|package| package.names.contains(name))
}

/// The tap in a name such as `me/tools/thing`.
fn tap_of(name: &str) -> Option<&str> {
    let (tap, _) = name.rsplit_once('/')?;
    tap.contains('/').then_some(tap)
}

/// What a line of the Brewfile finds on this Mac.
enum Found<'a> {
    Installed(&'a Package),
    FromOtherTap(&'a Package),
    Missing,
}

fn find_entry<'a>(packages: &'a [Package], name: &str) -> Found<'a> {
    if let Some(package) = find(packages, name) {
        return Found::Installed(package);
    }
    let short = name.rsplit('/').next().unwrap_or(name);
    match find(packages, short) {
        Some(package) if tap_of(name).is_some() && package.tap.is_some() => {
            Found::FromOtherTap(package)
        }
        Some(package) => Found::Installed(package),
        None => Found::Missing,
    }
}

struct Comparison<'a> {
    programs: &'a Programs<'a>,
    brewfile: &'a Brewfile,
    installed: Packages,
    installed_taps: BTreeSet<String>,
    extra: BTreeMap<String, Vec<String>>,
    formulae: BTreeMap<String, Change>,
    casks: BTreeMap<String, Change>,
    /// The new and upgraded packages, which can need others.
    changed_formulae: Vec<Package>,
    changed_casks: Vec<Package>,
    notes: Vec<String>,
}

impl<'a> Comparison<'a> {
    fn new(programs: &'a Programs<'a>, brewfile: &'a Brewfile) -> Result<Self, String> {
        let asks = programs.settings.cleanup != Cleanup::Keep;
        // Each of these takes about a second.
        let (installed, taps, extra) = thread::scope(|scope| {
            let taps = scope.spawn(|| programs.taps());
            let extra = scope.spawn(|| {
                if asks {
                    programs.extra()
                } else {
                    Ok(BTreeMap::new())
                }
            });
            let failed = |_| Err("cannot run Homebrew".to_owned());
            let installed = programs.installed();
            (
                installed,
                taps.join().unwrap_or_else(failed),
                extra
                    .join()
                    .unwrap_or_else(|_| Err("cannot run Homebrew".to_owned())),
            )
        });
        Ok(Self {
            programs,
            brewfile,
            installed: installed?,
            installed_taps: taps?,
            extra: extra?,
            formulae: BTreeMap::new(),
            casks: BTreeMap::new(),
            changed_formulae: Vec::new(),
            changed_casks: Vec::new(),
            notes: Vec::new(),
        })
    }

    fn finish(mut self) -> Result<Changes, String> {
        self.compare_casks()?;
        self.compare_formulae();
        let needed = self.add_dependencies();
        let mut sections = vec![self.compare_taps()];
        let mut extra = std::mem::take(&mut self.extra);
        if self.programs.settings.cleanup == Cleanup::Refuse {
            let names: Vec<String> = extra.into_values().flatten().collect();
            if !names.is_empty() {
                self.notes.push(format!(
                    "Applying will stop before it changes anything, because Homebrew has packages \
                     that your configuration does not list: {}",
                    names.join(", ")
                ));
            }
            extra = BTreeMap::new();
        }

        let zaps = self.programs.settings.cleanup == Cleanup::Zap;
        for (heading, installed, changes, note) in [
            (
                "formulae",
                &self.installed.formulae,
                &mut self.formulae,
                None,
            ),
            (
                "casks",
                &self.installed.casks,
                &mut self.casks,
                zaps.then_some(ZAPPED),
            ),
        ] {
            for name in extra.remove(heading).unwrap_or_default() {
                let package = find(installed, &name);
                let is_needed = needed.contains(&name)
                    || package.is_some_and(|p| p.names.iter().any(|n| needed.contains(n)));
                // Homebrew removes packages last, when the new ones are there to need this one.
                if is_needed {
                    continue;
                }
                let version = package.map_or(UNKNOWN, |package| package.installed.clone());
                let name = package.map_or(name, |package| package.name.clone());
                let kind = Kind::Removed(version);
                changes.insert(name, Change { kind, note });
            }
        }
        for name in extra.remove("taps").unwrap_or_default() {
            let kind = Kind::Removed(TAP);
            sections[0]
                .changes
                .insert(name, Change { kind, note: None });
        }
        self.add_possible_upgrades(&needed);

        let apps = self.compare_apps(extra.remove("Mac App Store apps").unwrap_or_default());
        let mut others = BTreeMap::new();
        for (heading, names) in extra {
            for name in names {
                let kind = Kind::Removed(UNKNOWN);
                others.insert(format!("{name} ({heading})"), Change { kind, note: None });
            }
        }
        for (kind, number) in &self.brewfile.others {
            self.notes.push(format!(
                "Not checked: whether applying adds or updates the {number} {kind} entries in your \
                 configuration"
            ));
        }

        sections[0].unchanged = unchanged(self.installed_taps.len(), &sections[0].changes);
        let formulae = unchanged(self.installed.formulae.len(), &self.formulae);
        let casks = unchanged(self.installed.casks.len(), &self.casks);
        sections.extend([
            Section {
                title: "homebrew_formulae",
                changes: self.formulae,
                unchanged: formulae,
            },
            Section {
                title: "homebrew_casks",
                changes: self.casks,
                unchanged: casks,
            },
        ]);
        sections.extend(apps);
        sections.push(Section {
            title: "homebrew_others",
            changes: others,
            unchanged: 0,
        });
        sections.retain(|section| section.unchanged > 0 || !section.changes.is_empty());
        Ok(Changes {
            sections,
            notes: self.notes,
            can_update_first: false,
        })
    }

    fn compare_taps(&self) -> Section {
        let formulae = self.brewfile.formulae.iter();
        let packages = formulae.chain(self.brewfile.casks.iter().map(|cask| &cask.name));
        // Homebrew also adds the tap of a package that names one.
        let named = packages.filter_map(|name| tap_of(name));
        let taps = self.brewfile.taps.iter().map(String::as_str).chain(named);
        let changes = taps
            .filter(|tap| self.is_missing_tap(tap))
            .map(|tap| {
                let kind = Kind::Added(TAP);
                (tap.to_owned(), Change { kind, note: None })
            })
            .collect();
        Section {
            title: "homebrew_taps",
            changes,
            unchanged: 0,
        }
    }

    /// Homebrew reads its own two taps from its website, so it does not list them.
    fn is_missing_tap(&self, tap: &str) -> bool {
        !self.installed_taps.contains(tap) && !matches!(tap, "homebrew/core" | "homebrew/cask")
    }

    /// Finds the versions of new packages. Homebrew must not be asked about one in a missing tap,
    /// because it can add the tap to find it.
    fn look_up_new(&self, kind: &str, names: &[&str]) -> Vec<(String, Change, Option<Package>)> {
        let (missing, askable): (Vec<&str>, Vec<&str>) = names
            .iter()
            .partition(|name| tap_of(name).is_some_and(|tap| self.is_missing_tap(tap)));
        let found = self.programs.look_up(kind, &askable);
        let unknown = |name: &str, note| {
            let kind = Kind::Added(UNKNOWN);
            (name.to_owned(), Change { kind, note }, None)
        };
        let missing = missing.into_iter().map(|name| unknown(name, Some(NEW_TAP)));
        let askable = askable.into_iter().map(|name| match find(&found, name) {
            Some(package) => {
                let kind = Kind::Added(package.available.clone());
                let change = Change { kind, note: None };
                (package.name.clone(), change, Some(package.clone()))
            }
            None => unknown(name, None),
        });
        missing.chain(askable).collect()
    }

    fn compare_formulae(&mut self) {
        let mut new = Vec::new();
        for name in &self.brewfile.formulae {
            let (package, note) = match find_entry(&self.installed.formulae, name) {
                Found::Missing => {
                    new.push(name.as_str());
                    continue;
                }
                Found::FromOtherTap(package) => (package, Some(OTHER_TAP)),
                Found::Installed(package) => {
                    let upgrades = self.programs.settings.upgrade;
                    if !(upgrades && package.outdated && !package.pinned) {
                        continue;
                    }
                    (package, None)
                }
            };
            let kind = match note {
                Some(_) => Kind::Changed(package.installed.clone(), UNKNOWN),
                None => package.upgrade(),
            };
            self.formulae
                .insert(package.name.clone(), Change { kind, note });
            self.changed_formulae.push(package.clone());
        }
        for (name, change, package) in self.look_up_new("--formula", &new) {
            self.formulae.insert(name, change);
            self.changed_formulae.extend(package);
        }
    }

    fn compare_casks(&mut self) -> Result<(), String> {
        let mut new = Vec::new();
        let mut greedy = Vec::new();
        let upgrades = self.programs.settings.upgrade;
        for entry in &self.brewfile.casks {
            let (package, kind, note) = match find_entry(&self.installed.casks, &entry.name) {
                Found::Missing => {
                    new.push(entry.name.as_str());
                    continue;
                }
                Found::FromOtherTap(package) => (
                    package,
                    Kind::Changed(package.installed.clone(), UNKNOWN),
                    Some(OTHER_TAP),
                ),
                Found::Installed(package) if !upgrades || package.pinned => continue,
                Found::Installed(package) if package.outdated => (package, package.upgrade(), None),
                Found::Installed(package) if entry.greedy => {
                    if package.available != Version::Known("latest".to_owned()) {
                        if package.available != package.installed {
                            greedy.push(package.clone());
                        }
                        continue;
                    }
                    (package, package.upgrade(), Some(UNVERSIONED))
                }
                Found::Installed(_) => continue,
            };
            self.casks
                .insert(package.name.clone(), Change { kind, note });
            self.changed_casks.push(package.clone());
        }
        let names: Vec<&str> = greedy.iter().map(|package| package.name.as_str()).collect();
        let outdated = self.programs.outdated_casks(&names)?;
        for package in greedy {
            if package.names.iter().any(|name| outdated.contains(name)) {
                let kind = package.upgrade();
                self.casks
                    .insert(package.name.clone(), Change { kind, note: None });
                self.changed_casks.push(package);
            }
        }
        for (name, change, package) in self.look_up_new("--cask", &new) {
            self.casks.insert(name, change);
            self.changed_casks.extend(package);
        }
        Ok(())
    }

    /// Adds what the new and upgraded packages need, and returns the names of all of that.
    fn add_dependencies(&mut self) -> BTreeSet<String> {
        let mut needed = BTreeSet::new();
        let mut roots: Vec<String> = Vec::new();
        let mut casks = self.changed_casks.clone();
        while let Some(cask) = casks.pop() {
            roots.extend(cask.needs_formulae);
            for name in cask.needs_casks {
                if !needed.insert(name.clone())
                    || find(&self.installed.casks, &name).is_some()
                    || find(&self.changed_casks, &name).is_some()
                {
                    continue;
                }
                for (name, mut change, package) in self.look_up_new("--cask", &[&name]) {
                    change.note = change.note.or(Some(DEPENDENCY));
                    self.casks.entry(name).or_insert(change);
                    casks.extend(package.clone());
                    self.changed_casks.extend(package);
                }
            }
        }
        needed.extend(roots.iter().cloned());
        roots.extend(
            self.changed_formulae
                .iter()
                .map(|package| package.name.clone()),
        );
        roots.sort();
        roots.dedup();
        let roots: Vec<&str> = roots.iter().map(String::as_str).collect();
        match self.programs.dependencies(&roots) {
            Ok(dependencies) => needed.extend(dependencies),
            Err(why) => self.notes.push(format!(
                "Not checked: which other packages the new ones need, because {why}"
            )),
        }
        let new: Vec<&str> = needed
            .iter()
            .map(String::as_str)
            .filter(|name| {
                let lists = [
                    &self.installed.formulae,
                    &self.changed_formulae,
                    &self.installed.casks,
                    &self.changed_casks,
                ];
                lists.iter().all(|packages| find(packages, name).is_none())
            })
            .filter(|name| !self.casks.contains_key(*name))
            .collect();
        for (name, mut change, package) in self.look_up_new("--formula", &new) {
            change.note = change.note.or(Some(DEPENDENCY));
            self.formulae.entry(name).or_insert(change);
            self.changed_formulae.extend(package);
        }
        needed
    }

    /// Homebrew also upgrades some packages that the Brewfile does not list: ones that a changed
    /// package needs, and ones that need a changed package. It decides that while it installs.
    fn add_possible_upgrades(&mut self, needed: &BTreeSet<String>) {
        let mut needed = needed.clone();
        let names = |package: &Package| package.names.clone();
        let mut changed: BTreeSet<String> = self.changed_formulae.iter().flat_map(names).collect();
        loop {
            let next = self.installed.formulae.iter().find(|package| {
                let is_related = package.names.iter().any(|name| needed.contains(name))
                    || package
                        .needs_formulae
                        .iter()
                        .any(|name| changed.contains(name));
                is_related
                    && package.outdated
                    && !package.pinned
                    && !self.formulae.contains_key(&package.name)
            });
            let Some(package) = next else { return };
            changed.extend(names(package));
            needed.extend(package.needs_formulae.clone());
            let (kind, note) = (package.upgrade(), Some(MAYBE));
            self.formulae
                .insert(package.name.clone(), Change { kind, note });
        }
    }

    fn compare_apps(&mut self, extra: Vec<String>) -> Option<Section> {
        if self.brewfile.apps.is_empty() && extra.is_empty() {
            return None;
        }
        let mut changes = BTreeMap::new();
        let installed = self.programs.mas().and_then(|mas| {
            let installed = parse_apps(&self.programs.read(&mas, &["list"])?);
            Ok((mas, installed))
        });
        let (mas, installed) = match installed {
            Ok((mas, installed)) => (Some(mas), installed),
            Err(why) => {
                self.notes.push(format!(
                    "Not checked: whether applying adds or updates Mac App Store apps, because {why}"
                ));
                (None, BTreeMap::new())
            }
        };
        let version = |id: u64| installed.get(&id).cloned().unwrap_or(UNKNOWN);
        for app in &self.brewfile.apps {
            if mas.is_some() && !installed.contains_key(&app.id) {
                let kind = Kind::Added(Version::Words("latest version"));
                changes.insert(app.name.clone(), Change { kind, note: None });
            }
        }
        let is_installed = self
            .brewfile
            .apps
            .iter()
            .any(|app| installed.contains_key(&app.id));
        if let Some(mas) = mas.filter(|_| self.programs.settings.upgrade && is_installed) {
            match self.programs.read(&mas, &["outdated"]) {
                Ok(outdated) => {
                    let outdated = parse_outdated_apps(&outdated);
                    for app in &self.brewfile.apps {
                        if let Some(new) = outdated.get(&app.id) {
                            let kind = Kind::Changed(version(app.id), new.clone());
                            changes.insert(app.name.clone(), Change { kind, note: None });
                        }
                    }
                }
                Err(why) => self.notes.push(format!(
                    "Not checked: whether applying updates Mac App Store apps, because {why}"
                )),
            }
        }
        for item in extra {
            let id = item.rsplit_once(" (").and_then(|(name, id)| {
                Some((name.to_owned(), id.strip_suffix(')')?.parse().ok()?))
            });
            let (name, version) = match id {
                Some((name, id)) => (name, version(id)),
                None => (item, UNKNOWN),
            };
            let kind = Kind::Removed(version);
            changes.insert(name, Change { kind, note: None });
        }
        let unchanged = unchanged(installed.len(), &changes);
        Some(Section {
            title: "mac_app_store",
            changes,
            unchanged,
        })
    }
}

fn unchanged(installed: usize, changes: &BTreeMap<String, Change>) -> usize {
    let changed = changes
        .values()
        .filter(|c| !matches!(c.kind, Kind::Added(_)));
    installed.saturating_sub(changed.count())
}

/// Reads lines such as `497799835  Xcode  (16.2)` from `mas list`.
fn parse_apps(text: &str) -> BTreeMap<u64, Version> {
    let app = |line: &str| {
        let (id, rest) = line.trim().split_once(char::is_whitespace)?;
        let version = rest.rsplit(char::is_whitespace).next()?;
        let version = version.trim_matches(['(', ')']).to_owned();
        Some((
            id.parse().ok()?,
            known((!version.is_empty()).then_some(version)),
        ))
    };
    text.lines().filter_map(app).collect()
}

/// Reads lines such as `497799835 Xcode (16.1 -> 16.2)` from `mas outdated`, and returns the new
/// versions.
fn parse_outdated_apps(text: &str) -> BTreeMap<u64, Version> {
    let app = |line: &str| {
        let line = line.trim();
        let id = line.split(char::is_whitespace).next()?.parse().ok()?;
        let version = line.rsplit_once("-> ").map(|(_, version)| version);
        Some((
            id,
            known(version.map(|v| v.trim_end_matches(')').trim().to_owned())),
        ))
    };
    text.lines().filter_map(app).collect()
}
