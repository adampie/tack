use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use crate::nix::{self, System};
use crate::safe;

#[cfg(target_os = "macos")]
const HOST_CONFIGURATIONS: &str = "darwinConfigurations";
#[cfg(not(target_os = "macos"))]
const HOST_CONFIGURATIONS: &str = "nixosConfigurations";

/// Something the user can name on the command line.
#[derive(Debug, PartialEq, Eq)]
pub enum Target {
    Built(PathBuf),
    /// What to pass to `nix build` to get the system.
    Flake(String),
}

impl Target {
    pub fn parse(arg: &OsStr) -> Result<Self, String> {
        let path = Path::new(arg);
        if path.join("flake.nix").exists() {
            return Err(format!(
                "{0} is a flake, so name the system in it, such as {0}#my-host",
                safe::path(path)
            ));
        }
        if path.exists() || !arg.as_encoded_bytes().contains(&b'#') {
            return Ok(Self::Built(path.to_owned()));
        }
        let reference = arg
            .to_str()
            .ok_or_else(|| format!("{} is not UTF-8", safe::path(path)))?;
        installable(reference, HOST_CONFIGURATIONS).map(Self::Flake)
    }

    pub fn read(&self) -> Result<System, String> {
        match self {
            Self::Built(path) => System::read(path),
            Self::Flake(installable) => System::read(&nix::build(installable)?),
        }
    }
}

/// Whether an argument is neither a path nor a reference to a flake, as a mistyped command is.
pub fn is_unknown_word(arg: &str) -> bool {
    let is_word = !arg.is_empty() && !arg.starts_with('-') && !arg.contains(['/', '#']);
    // Not `exists`, because a link to a system that is gone deserves its own error.
    is_word && Path::new(arg).symlink_metadata().is_err()
}

/// The reference to this machine's system in the flake in the current folder, such as
/// `.#nixosConfigurations.my-host`.
pub fn this_machine() -> Result<String, String> {
    let systems = nix::attribute_names(".", HOST_CONFIGURATIONS)?;
    find_machine(&host_name()?, &systems, HOST_CONFIGURATIONS)
}

fn find_machine(
    host: &str,
    systems: &[String],
    host_configurations: &str,
) -> Result<String, String> {
    if systems.is_empty() {
        return Err(format!(
            "the flake in this folder has no {host_configurations}, so it has no system for this \
             machine. Go to the folder with your system's flake, or name a system, such as \
             ~/my-flake#{host}"
        ));
    }
    if !systems.iter().any(|system| system == host) {
        return Err(format!(
            "the flake in this folder has no system for this machine, which is called {host:?}. \
             It has {}. To use one of those, name it, such as .#{}",
            safe::escape(&systems.join(", ")),
            safe::escape(&systems[0])
        ));
    }
    Ok(format!(".#{host_configurations}.{host}"))
}

/// The name `darwin-rebuild` looks for in a flake.
#[cfg(target_os = "macos")]
fn host_name() -> Result<String, String> {
    let output = std::process::Command::new("scutil")
        .args(["--get", "LocalHostName"])
        .output()
        .map_err(|error| format!("cannot run scutil to read the host name: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "cannot read the host name: scutil failed ({})",
            output.status
        ));
    }
    let name = String::from_utf8(output.stdout).map_err(|_| "the host name is not UTF-8")?;
    Ok(name.trim().to_owned())
}

/// The name `nixos-rebuild` looks for in a flake.
#[cfg(not(target_os = "macos"))]
fn host_name() -> Result<String, String> {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|name| name.trim().to_owned())
        .map_err(|error| format!("cannot read the host name: {error}"))
}

/// Turns `.#host` into the attribute that holds the whole system. Both NixOS and nix-darwin keep it
/// in the same place, so only the name of the set differs.
fn installable(reference: &str, host_configurations: &str) -> Result<String, String> {
    let (flake, system) = reference.split_once('#').unwrap_or((reference, ""));
    let (configurations, name) = ["nixosConfigurations", "darwinConfigurations"]
        .into_iter()
        .find_map(|set| Some((set, system.strip_prefix(set)?.strip_prefix('.')?)))
        .unwrap_or((host_configurations, system));
    let name = name
        .strip_prefix('"')
        .and_then(|name| name.strip_suffix('"'))
        .unwrap_or(name);
    if name.is_empty() || name.contains('"') {
        return Err(format!(
            "{reference:?} does not name a system, such as {flake}#my-host"
        ));
    }
    Ok(format!(
        "{flake}#{configurations}.\"{name}\".config.system.build.toplevel"
    ))
}

/// The two systems to compare, old first.
pub fn parse_args(args: &[OsString], usage: &str) -> Result<(Target, Target), String> {
    if let Some(option) = args
        .iter()
        .find(|arg| arg.as_encoded_bytes().starts_with(b"-"))
    {
        return Err(format!(
            "unknown option {}\n{usage}",
            safe::path(Path::new(option))
        ));
    }
    match args {
        [new] => Ok((
            Target::Built("/run/current-system".into()),
            Target::parse(new)?,
        )),
        [old, new] => Ok((Target::parse(old)?, Target::parse(new)?)),
        _ => Err(format!("expected one or two systems\n{usage}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<(Target, Target), String> {
        let args: Vec<OsString> = args.iter().map(OsString::from).collect();
        parse_args(&args, "Usage")
    }

    fn built(path: &str) -> Target {
        Target::Built(path.into())
    }

    #[test]
    fn one_system_is_compared_with_the_running_one() {
        let expected = (built("/run/current-system"), built("./result"));
        assert_eq!(parse(&["./result"]), Ok(expected));
    }

    #[test]
    fn two_systems_are_compared_old_first() {
        let expected = (built("./old"), built("./new"));
        assert_eq!(parse(&["./old", "./new"]), Ok(expected));
    }

    #[test]
    fn anything_else_is_refused() {
        assert!(parse(&[]).is_err());
        assert!(parse(&["a", "b", "c"]).is_err());
        assert!(parse(&["--all", "b"]).is_err());
    }

    #[test]
    fn this_machine_is_the_system_with_its_host_name() {
        let systems = ["other".to_owned(), "mac".to_owned()];
        let find = |host, systems| find_machine(host, systems, "darwinConfigurations");

        assert_eq!(
            find("mac", &systems),
            Ok(".#darwinConfigurations.mac".to_owned())
        );
        let error = find("new-mac", &systems).unwrap_err();
        assert!(error.contains(r#"called "new-mac""#), "{error}");
        assert!(error.contains("It has other, mac."), "{error}");
        let error = find("mac", &[]).unwrap_err();
        assert!(error.contains("has no darwinConfigurations"), "{error}");
    }

    #[test]
    fn a_flake_reference_names_the_whole_system() {
        let cases = [
            (".#mac", r#".#darwinConfigurations."mac""#),
            (
                "github:me/cfg#mac",
                r#"github:me/cfg#darwinConfigurations."mac""#,
            ),
            (".#my.host", r#".#darwinConfigurations."my.host""#),
            (r#".#"my.host""#, r#".#darwinConfigurations."my.host""#),
            (".#nixosConfigurations.pi", r#".#nixosConfigurations."pi""#),
            (
                ".#darwinConfigurations.mac",
                r#".#darwinConfigurations."mac""#,
            ),
        ];
        for (reference, attribute) in cases {
            assert_eq!(
                installable(reference, "darwinConfigurations"),
                Ok(format!("{attribute}.config.system.build.toplevel")),
                "{reference}"
            );
        }
    }

    #[test]
    fn a_flake_reference_without_a_name_is_refused() {
        for reference in [".#", ".#nixosConfigurations.", r#".#"""#, r#".#a"b"#] {
            assert!(
                installable(reference, "nixosConfigurations").is_err(),
                "{reference}"
            );
        }
    }
}
