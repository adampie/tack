use std::collections::BTreeSet;
use std::fs;
use std::io::{self, BufRead, BufReader, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::Duration;

use crate::safe;

const HASH_LENGTH: usize = 32;
/// The longest name Nix allows after the hash and its dash.
const MAX_NAME_LENGTH: usize = 211;

/// What Home Manager and `users.users.<name>.packages` name the profiles they build.
pub const USER_PROFILES: &[&str] = &["home-manager-path", "user-environment"];

/// A path in the Nix store, such as `/nix/store/<hash>-hello-2.12.1`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct StorePath {
    path: String,
    name: String,
    version: Option<String>,
}

impl StorePath {
    pub fn parse(path: &str) -> Result<Self, String> {
        let invalid = || format!("{path:?} is not a Nix store path");
        let (_, base) = path.rsplit_once('/').ok_or_else(invalid)?;
        let (hash, full_name) = base.split_once('-').ok_or_else(invalid)?;
        let valid_hash = hash.len() == HASH_LENGTH
            && hash
                .bytes()
                .all(|byte| byte.is_ascii_digit() || byte.is_ascii_lowercase());
        if !valid_hash || full_name.is_empty() {
            return Err(invalid());
        }
        let (name, version) = split_version(full_name);
        Ok(Self {
            path: path.to_owned(),
            name: name.to_owned(),
            version: version.map(str::to_owned),
        })
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// The name and version, without the store folder and hash.
    pub fn full_name(&self) -> &str {
        let base = self.path.rsplit('/').next().unwrap_or_default();
        &base[HASH_LENGTH + 1..]
    }

    /// The name with the output but without the version, such as `glibc-bin`.
    pub fn name_and_output(&self) -> String {
        let output = self
            .version()
            .and_then(|version| version.rsplit_once('-'))
            .map(|(_, output)| output)
            .filter(|output| output.bytes().all(|byte| byte.is_ascii_alphabetic()));
        match output {
            Some(output) => format!("{}-{output}", self.name),
            None => self.name.clone(),
        }
    }

    pub fn version(&self) -> Option<&str> {
        self.version.as_deref()
    }
}

/// Splits like Nix's `builtins.parseDrvName`: the version starts after the first dash that is not
/// followed by a letter.
fn split_version(full_name: &str) -> (&str, Option<&str>) {
    let dash = full_name
        .as_bytes()
        .windows(2)
        .position(|pair| pair[0] == b'-' && !pair[1].is_ascii_alphabetic());
    match dash {
        Some(at) if at > 0 => (&full_name[..at], Some(&full_name[at + 1..])),
        _ => (full_name, None),
    }
}

/// Everything tack compares about one built NixOS or nix-darwin system.
pub struct System {
    pub root: StorePath,
    /// What the system profile links to, which is what `environment.systemPackages` installs.
    pub packages: BTreeSet<StorePath>,
    /// What the profiles of its users link to: Home Manager's `home.packages`, and
    /// `users.users.<name>.packages`.
    pub user_packages: BTreeSet<StorePath>,
    /// Every store path the system needs, including all of the above.
    pub closure: BTreeSet<StorePath>,
}

impl System {
    pub fn read(path: &Path) -> Result<Self, String> {
        let root = resolve(path)
            .map_err(|error| format!("cannot read the system {}: {error}", safe::path(path)))?;
        let profile = resolve(&Path::new(root.path()).join("sw")).map_err(|error| {
            format!(
                "{} is not a built system, because its sw profile cannot be read: {error}",
                safe::path(path)
            )
        })?;

        let closure = query("--requisites", &root)?;
        let mut packages = query("--references", &profile)?;
        packages.remove(&profile);

        let user_profiles: BTreeSet<&StorePath> = closure
            .iter()
            .filter(|path| USER_PROFILES.contains(&path.full_name()))
            .collect();
        let mut user_packages = BTreeSet::new();
        for profile in &user_profiles {
            user_packages.extend(query("--references", profile)?);
        }
        // One profile can link to the other, and neither is a package.
        user_packages.retain(|path| !user_profiles.contains(path));

        let missing = [&root, &profile]
            .into_iter()
            .chain(&packages)
            .chain(&user_packages)
            .find(|needed| !closure.contains(needed));
        if let Some(missing) = missing {
            return Err(format!(
                "nix-store gave an incomplete answer for {}: {} is missing",
                root.path(),
                missing.path()
            ));
        }
        Ok(Self {
            root,
            packages,
            user_packages,
            closure,
        })
    }
}

/// Builds a flake's system and returns its store path. This adds to the Nix store and changes nothing
/// else.
pub fn build(installable: &str) -> Result<PathBuf, String> {
    let mut command = Command::new("nix");
    command
        .args([
            "build",
            "--extra-experimental-features",
            "nix-command flakes",
        ])
        .args(["--no-link", "--print-out-paths"])
        // Fail when flake.lock is out of date, because a later switch could lock other versions
        // than the ones compared here.
        .arg("--no-update-lock-file")
        .arg(installable);
    let (status, stdout) = run_nix(&mut command, Progress::Shown)?;
    if !status.success() {
        return Err(format!("cannot build {installable} ({status})"));
    }
    let stdout =
        String::from_utf8(stdout).map_err(|_| "nix build did not print UTF-8".to_owned())?;
    match stdout.lines().collect::<Vec<_>>().as_slice() {
        [path] => Ok(PathBuf::from(path)),
        paths => Err(format!(
            "nix build gave {} paths for {installable} instead of one",
            paths.len()
        )),
    }
}

/// The names in one of a flake's outputs, or none if the flake does not have that output.
pub fn attribute_names(flake: &str, output_name: &str) -> Result<Vec<String>, String> {
    let names = format!(
        r#"flake: builtins.concatStringsSep "\n" (builtins.attrNames (flake.{output_name} or {{ }}))"#
    );
    let mut command = Command::new("nix");
    command
        .args([
            "eval",
            "--extra-experimental-features",
            "nix-command flakes",
        ])
        .args(["--raw", "--no-update-lock-file"])
        // The dot after the # stands for all of the flake's outputs.
        .arg(format!("{flake}#."))
        .args(["--apply", &names]);
    let (status, stdout) = run_nix(&mut command, Progress::Shown)?;
    if !status.success() {
        return Err(format!("cannot read the flake in this folder ({status})"));
    }
    let stdout =
        String::from_utf8(stdout).map_err(|_| "nix eval did not print UTF-8".to_owned())?;
    Ok(stdout.lines().map(str::to_owned).collect())
}

/// Whether to let Nix draw on a terminal.
#[derive(PartialEq, Eq)]
enum Progress {
    /// Builds can take hours, and Nix shows how far they are and asks questions only when it writes
    /// to the terminal itself. Nothing is hidden there.
    Shown,
    NotShown,
}

/// Runs Nix, shows what it writes on stderr without the secrets, and returns its stdout.
fn run_nix(command: &mut Command, progress: Progress) -> Result<(ExitStatus, Vec<u8>), String> {
    let failed = |error: io::Error| format!("cannot run nix: {error}");
    command.stdout(Stdio::piped());
    if progress == Progress::Shown && io::stderr().is_terminal() {
        let output = command.stderr(Stdio::inherit()).output().map_err(failed)?;
        return Ok((output.status, output.stdout));
    }
    let mut child = command.stderr(Stdio::piped()).spawn().map_err(failed)?;
    let (stdout, stderr) = (child.stdout.take(), child.stderr.take());
    let stdout = thread::spawn(move || {
        let mut bytes = Vec::new();
        stdout.map_or(Ok(0), |mut stdout| stdout.read_to_end(&mut bytes))?;
        Ok::<_, io::Error>(bytes)
    });
    let (sender, lines) = mpsc::channel();
    thread::spawn(move || {
        for line in stderr
            .into_iter()
            .flat_map(|e| BufReader::new(e).split(b'\n'))
        {
            let Ok(line) = line else { return };
            if sender.send(line).is_err() {
                return;
            }
        }
    });
    loop {
        match lines.recv_timeout(Duration::from_millis(200)) {
            Ok(line) => {
                let line = String::from_utf8_lossy(&line);
                let line = safe::message(line.trim_end_matches('\r'));
                // Nix has to finish even when nobody reads this.
                let _ = writeln!(io::stderr(), "{line}");
            }
            Err(RecvTimeoutError::Disconnected) => break,
            // What Nix started, such as an SSH connection to share, can keep stderr open after it.
            Err(RecvTimeoutError::Timeout) => {
                if child.try_wait().map_err(failed)?.is_some() {
                    break;
                }
            }
        }
    }
    let status = child.wait().map_err(failed)?;
    let stdout = stdout
        .join()
        .map_err(|_| "cannot read what nix printed".to_owned())?
        .map_err(failed)?;
    Ok((status, stdout))
}

/// Updates every input in the `flake.lock` of the flake in the current folder. It builds nothing.
pub fn update_lock_file() -> Result<(), String> {
    let mut command = Command::new("nix");
    command.args([
        "flake",
        "update",
        "--extra-experimental-features",
        "nix-command flakes",
    ]);
    // Nix lists the inputs it changed on stderr, and their URLs can have tokens in them.
    let (status, _) = run_nix(&mut command, Progress::NotShown)?;
    if !status.success() {
        return Err(format!("cannot update flake.lock ({status})"));
    }
    Ok(())
}

impl System {
    /// The store folder with a slash at the end, such as `/nix/store/`.
    pub fn store(&self) -> &str {
        let path = self.root.path();
        &path[..path.rfind('/').map_or(0, |slash| slash + 1)]
    }

    /// The store path of this system that `text` starts with. Text can go on after a path with
    /// characters that are also allowed in names, so the longest path that exists wins.
    pub fn path_at_start(&self, text: &str) -> Option<StorePath> {
        let base = text.strip_prefix(self.store())?;
        let is_name = |c: char| c.is_ascii_alphanumeric() || "+-._?=".contains(c);
        let longest = base.find(|c| !is_name(c)).unwrap_or(base.len());
        let longest = longest.min(HASH_LENGTH + 1 + MAX_NAME_LENGTH);
        (HASH_LENGTH + 2..=longest)
            .rev()
            .filter_map(|length| StorePath::parse(&text[..self.store().len() + length]).ok())
            .find(|path| self.closure.contains(path))
    }
}

fn resolve(path: &Path) -> Result<StorePath, String> {
    let real: PathBuf = fs::canonicalize(path).map_err(|error| error.to_string())?;
    let real = real.to_str().ok_or("the path is not UTF-8")?;
    StorePath::parse(real)
}

fn query(what: &str, path: &StorePath) -> Result<BTreeSet<StorePath>, String> {
    let output = Command::new("nix-store")
        .args(["--query", what, path.path()])
        .output()
        .map_err(|error| format!("cannot run nix-store: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "nix-store --query {what} {} failed ({}): {}",
            path.path(),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let stdout = String::from_utf8(output.stdout)
        .map_err(|_| format!("nix-store --query {what} did not print UTF-8"))?;
    stdout.lines().map(StorePath::parse).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_split_from_names_the_way_nix_does_it() {
        let cases = [
            ("hello-2.12.1", ("hello", Some("2.12.1"))),
            (
                "python3.12-requests-2.32.3",
                ("python3.12-requests", Some("2.32.3")),
            ),
            ("glibc-2.40-66-bin", ("glibc", Some("2.40-66-bin"))),
            ("nixos-system-pi-25.11", ("nixos-system-pi", Some("25.11"))),
            ("system-path", ("system-path", None)),
            ("unit-sshd.service", ("unit-sshd.service", None)),
            ("trailing-", ("trailing-", None)),
        ];
        for (full_name, expected) in cases {
            assert_eq!(split_version(full_name), expected, "{full_name}");
        }
    }

    #[test]
    fn a_line_that_is_not_a_store_path_is_refused() {
        let hash = "0".repeat(HASH_LENGTH);
        for line in [
            "",
            "warning: something",
            "/nix/store/short-hello-1.0",
            &format!("/nix/store/{hash}"),
            &format!("/nix/store/{hash}-"),
            &format!("/nix/store/{hash}-hello-1.0/bin"),
        ] {
            assert!(StorePath::parse(line).is_err(), "{line:?}");
        }
    }
}
