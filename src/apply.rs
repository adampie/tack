//! The only part of tack that changes a system.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::homebrew::Homebrew;
use crate::nix::System;
use crate::safe;

/// The parts of this machine that applying a system reads or changes. Tests use other ones.
pub struct Machine {
    pub current_system: PathBuf,
    pub profile: PathBuf,
    /// Runs one command as root.
    pub sudo: OsString,
}

impl Machine {
    pub fn this() -> Self {
        Self {
            current_system: "/run/current-system".into(),
            profile: "/nix/var/nix/profiles/system".into(),
            sudo: "sudo".into(),
        }
    }

    /// Shows the plan, asks for a yes, and activates exactly the system in the plan.
    pub fn apply(
        &self,
        old: &System,
        new: &System,
        homebrew: &Homebrew,
        plan: &str,
        input: &mut impl BufRead,
        output: &mut impl Write,
    ) -> Result<(), String> {
        let new_root = Path::new(new.root.path());
        let platform = Platform::shared(Path::new(old.root.path()), new_root)?;

        let mut text = plan.to_owned();
        if old.root == new.root {
            let starts_at_boot = self.starts_at_boot(new_root);
            // Applying the same system again can still change Homebrew packages.
            if starts_at_boot && homebrew.stays_the_same() {
                return write(output, &text);
            }
            if !starts_at_boot {
                text.push_str(
                    "\nThis system is running, but the machine would start another one at the next boot.\n",
                );
            }
        }
        match homebrew {
            Homebrew::NotCompared(_) => text.push_str(
                "\nThis plan does not show what happens to Homebrew. Applying can also install, upgrade or \
                 remove Homebrew packages.\n",
            ),
            Homebrew::Compared(changes) if changes.can_update_first => text.push_str(
                "\nHomebrew can update itself first, and then install newer versions than this plan shows.\n",
            ),
            Homebrew::Compared(_) | Homebrew::NotManaged => {}
        }
        let what = if old.root == new.root {
            "apply the running system again"
        } else {
            "switch this machine to the system above"
        };
        text.push_str(&format!(
            "\nDo you want to apply this plan?\n  tack will {what}.\n  Only \"yes\" will be accepted.\n\n  \
             Enter a value: "
        ));
        write(output, &text)?;

        let mut answer = String::new();
        input
            .read_line(&mut answer)
            .map_err(|error| format!("cannot read the answer, so nothing was changed: {error}"))?;
        if answer.trim() != "yes" {
            return Err("not applied, and nothing was changed".to_owned());
        }
        // Keeps what sudo and the switch print apart from the question.
        write(output, "\n")?;
        self.check_still_running(old)?;

        match platform {
            Platform::Linux => self.switch_nixos(new_root)?,
            Platform::Darwin => self.switch_darwin(new_root)?,
        }
        write(output, &format!("\nApplied {}\n", safe::path(new_root)))
    }

    fn starts_at_boot(&self, system: &Path) -> bool {
        fs::canonicalize(&self.profile).is_ok_and(|profile| profile == system)
    }

    /// The plan is wrong if something else switched the machine while it waited for an answer.
    fn check_still_running(&self, old: &System) -> Result<(), String> {
        let current = fs::canonicalize(&self.current_system).map_err(|error| {
            format!("cannot read the running system, so nothing was changed: {error}")
        })?;
        if current != Path::new(old.root.path()) {
            return Err(format!(
                "the running system is now {}, so the plan is out of date and nothing was changed",
                safe::path(&current)
            ));
        }
        Ok(())
    }

    fn switch_nixos(&self, system: &Path) -> Result<(), String> {
        // The new system's own nixos-rebuild, because older ones do not know --store-path.
        let rebuild = system.join("sw/bin/nixos-rebuild");
        if !rebuild.exists() {
            return Err(format!(
                "{} does not exist, so nothing was changed",
                safe::path(&rebuild)
            ));
        }
        self.run_as_root([
            rebuild.as_os_str(),
            "switch".as_ref(),
            "--store-path".as_ref(),
            system.as_os_str(),
        ])
    }

    /// Does what `darwin-rebuild switch` does after its build, because it cannot take a built system.
    fn switch_darwin(&self, system: &Path) -> Result<(), String> {
        let activate = system.join("activate");
        if !activate.exists() {
            return Err(format!(
                "{} does not exist, so nothing was changed",
                safe::path(&activate)
            ));
        }
        // sudo can reset PATH, and root must also go through the Nix daemon.
        let mut path = OsString::from("PATH=");
        path.push(std::env::var_os("PATH").unwrap_or_default());
        self.run_as_root([
            "/usr/bin/env".as_ref(),
            path.as_os_str(),
            "NIX_REMOTE=daemon".as_ref(),
            "nix-env".as_ref(),
            "--profile".as_ref(),
            self.profile.as_os_str(),
            "--set".as_ref(),
            system.as_os_str(),
        ])?;
        self.run_as_root([activate.as_os_str()]).map_err(|error| {
            format!("{error}\nThe machine will start the new system at the next boot")
        })
    }

    fn run_as_root<'a>(&self, command: impl IntoIterator<Item = &'a OsStr>) -> Result<(), String> {
        let command: Vec<&OsStr> = command.into_iter().collect();
        let shown = command.join(OsStr::new(" "));
        let status = Command::new(&self.sudo)
            .arg("-H")
            .args(&command)
            .status()
            .map_err(|error| format!("cannot run sudo: {error}"))?;
        if !status.success() {
            return Err(format!(
                "{} failed ({status}), so the new system may be only partly applied",
                safe::path(Path::new(&shown))
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Platform {
    Linux,
    Darwin,
}

impl Platform {
    /// Refuses a system made for another kind of machine than the running one.
    fn shared(old: &Path, new: &Path) -> Result<Self, String> {
        let read = |system: &Path| {
            let file = system.join("system");
            fs::read_to_string(&file)
                .map(|platform| safe::escape(platform.trim()))
                .map_err(|error| format!("cannot read {}: {error}", safe::path(&file)))
        };
        let (old, new) = (read(old)?, read(new)?);
        if old != new {
            return Err(format!(
                "this machine runs {old}, so it cannot apply a system for {new}"
            ));
        }
        match new.rsplit_once('-') {
            Some((_, "linux")) => Ok(Self::Linux),
            Some((_, "darwin")) => Ok(Self::Darwin),
            _ => Err(format!("cannot apply a system for {new}")),
        }
    }
}

fn write(output: &mut impl Write, text: &str) -> Result<(), String> {
    output
        .write_all(text.as_bytes())
        .and_then(|()| output.flush())
        .map_err(|error| format!("cannot write the output: {error}"))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::homebrew::Changes;
    use crate::nix::StorePath;

    const LINUX: &str = "x86_64-linux";
    const DARWIN: &str = "aarch64-darwin";

    /// Made-up systems, and a stand-in for sudo that writes down commands without running them.
    struct Fixture {
        root: PathBuf,
        machine: Machine,
        old: System,
        new: System,
        homebrew: Homebrew,
    }

    impl Fixture {
        /// A machine that runs `old`, with `new` built for the same platform.
        fn new(platform: &str) -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!("tack-apply-{}-{id}", std::process::id()));
            fs::create_dir_all(&root).unwrap();
            let root = fs::canonicalize(root).unwrap();
            let sudo = root.join("sudo");
            symlink(
                concat!(env!("CARGO_MANIFEST_DIR"), "/tests/support/sudo"),
                &sudo,
            )
            .unwrap();
            let fixture = Self {
                machine: Machine {
                    current_system: root.join("current-system"),
                    profile: root.join("profile"),
                    sudo: sudo.into(),
                },
                old: system(&root, "a", platform),
                new: system(&root, "b", platform),
                homebrew: Homebrew::NotManaged,
                root,
            };
            link(&fixture.machine.current_system, &fixture.old);
            link(&fixture.machine.profile, &fixture.old);
            fixture
        }

        fn apply(&self, answer: &str) -> (Result<(), String>, String) {
            self.apply_system(&self.new, answer)
        }

        fn apply_system(&self, new: &System, answer: &str) -> (Result<(), String>, String) {
            let mut output = Vec::new();
            let result = self.machine.apply(
                &self.old,
                new,
                &self.homebrew,
                "the plan\n",
                &mut answer.as_bytes(),
                &mut output,
            );
            (result, String::from_utf8(output).unwrap())
        }

        fn fail_command(&self, containing: &str) {
            fs::write(self.root.join("sudo.fail"), containing).unwrap();
        }

        /// What ran as root, one command a line.
        fn ran(&self) -> Vec<String> {
            match fs::read_to_string(self.root.join("sudo.log")) {
                Ok(log) => log.lines().map(str::to_owned).collect(),
                Err(_) => Vec::new(),
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn system(root: &Path, id: &str, platform: &str) -> System {
        let path = root.join(format!("{}-demo-system", id.repeat(32)));
        fs::create_dir_all(path.join("sw/bin")).unwrap();
        fs::write(path.join("system"), platform).unwrap();
        fs::write(path.join("sw/bin/nixos-rebuild"), "").unwrap();
        fs::write(path.join("activate"), "").unwrap();
        System {
            root: StorePath::parse(path.to_str().unwrap()).unwrap(),
            packages: BTreeSet::new(),
            user_packages: BTreeSet::new(),
            closure: BTreeSet::new(),
        }
    }

    fn link(link: &Path, system: &System) {
        let _ = fs::remove_file(link);
        symlink(system.root.path(), link).unwrap();
    }

    #[test]
    fn a_yes_switches_nixos_to_the_system_in_the_plan() {
        let fixture = Fixture::new(LINUX);

        let (result, output) = fixture.apply("yes\n");

        assert_eq!(result, Ok(()));
        let new = fixture.new.root.path();
        assert_eq!(
            output,
            format!(
                "the plan\n\nDo you want to apply this plan?\n  tack will switch this machine to the system \
                 above.\n  Only \"yes\" will be accepted.\n\n  Enter a value: \n\nApplied {new}\n"
            )
        );
        assert_eq!(
            fixture.ran(),
            [format!(
                "-H {new}/sw/bin/nixos-rebuild switch --store-path {new}"
            )]
        );
    }

    #[test]
    fn a_yes_switches_nix_darwin_to_the_system_in_the_plan() {
        let fixture = Fixture::new(DARWIN);

        let (result, output) = fixture.apply("yes\n");

        assert_eq!(result, Ok(()));
        assert!(!output.contains("Homebrew"), "{output}");
        let new = fixture.new.root.path();
        let ran = fixture.ran();
        assert_eq!(ran.len(), 2, "{ran:?}");
        assert!(ran[0].starts_with("-H /usr/bin/env PATH="), "{ran:?}");
        let set_profile = format!(
            " NIX_REMOTE=daemon nix-env --profile {} --set {new}",
            fixture.machine.profile.display()
        );
        assert!(ran[0].ends_with(&set_profile), "{ran:?}");
        assert_eq!(ran[1], format!("-H {new}/activate"));
    }

    #[test]
    fn anything_but_yes_changes_nothing() {
        for platform in [LINUX, DARWIN] {
            for answer in ["", "\n", "y\n", "YES\n", "no\n", "yes please\n"] {
                let fixture = Fixture::new(platform);

                let (result, _) = fixture.apply(answer);

                let error = result.unwrap_err();
                assert!(error.contains("nothing was changed"), "{answer:?}: {error}");
                assert!(fixture.ran().is_empty(), "{answer:?}");
            }
        }
    }

    #[test]
    fn a_system_for_another_platform_is_refused_before_asking() {
        let fixture = Fixture::new(LINUX);
        for platform in ["aarch64-linux", DARWIN] {
            let other = system(&fixture.root, "c", platform);

            let (result, output) = fixture.apply_system(&other, "yes\n");

            assert!(result.unwrap_err().contains("cannot apply a system for"));
            assert_eq!(output, "");
            assert!(fixture.ran().is_empty());
        }
    }

    #[test]
    fn the_platform_of_a_system_cannot_control_the_terminal() {
        let fixture = Fixture::new(LINUX);
        let other = system(&fixture.root, "c", "x\u{1b}[2K\nApply this plan?");

        let (result, output) = fixture.apply_system(&other, "yes\n");

        let error = result.unwrap_err();
        assert!(!error.contains(|c: char| c.is_control()), "{error:?}");
        assert_eq!(output, "");
    }

    #[test]
    fn a_running_nixos_system_is_not_applied_again() {
        let fixture = Fixture::new(LINUX);

        let (result, output) = fixture.apply_system(&fixture.old, "yes\n");

        assert_eq!(result, Ok(()));
        assert_eq!(output, "the plan\n");
        assert!(fixture.ran().is_empty());
    }

    #[test]
    fn a_running_nix_darwin_system_can_be_applied_again_for_homebrew() {
        let mut fixture = Fixture::new(DARWIN);
        fixture.homebrew = Homebrew::NotCompared("it is broken".to_owned());

        let (result, output) = fixture.apply_system(&fixture.old, "yes\n");

        assert_eq!(result, Ok(()));
        assert!(
            output.contains("does not show what happens to Homebrew"),
            "{output}"
        );
        assert!(!output.contains("next boot"), "{output}");
        assert!(
            output.contains("apply the running system again"),
            "{output}"
        );
        assert!(!output.contains("system above"), "{output}");
        assert_eq!(fixture.ran().len(), 2);
    }

    #[test]
    fn a_running_nix_darwin_system_that_changes_nothing_is_not_applied_again() {
        let mut fixture = Fixture::new(DARWIN);
        fixture.homebrew = Homebrew::Compared(Changes::default());

        let (result, output) = fixture.apply_system(&fixture.old, "yes\n");

        assert_eq!(result, Ok(()));
        assert_eq!(output, "the plan\n");
        assert!(fixture.ran().is_empty());
    }

    #[test]
    fn it_warns_when_homebrew_can_install_newer_versions_than_the_plan_shows() {
        let mut fixture = Fixture::new(DARWIN);
        fixture.homebrew = Homebrew::Compared(Changes {
            can_update_first: true,
            ..Changes::default()
        });

        let (result, output) = fixture.apply("no\n");

        assert!(result.is_err());
        assert!(
            output.contains("newer versions than this plan shows"),
            "{output}"
        );
    }

    #[test]
    fn the_running_system_can_be_applied_when_another_one_starts_at_boot() {
        let fixture = Fixture::new(LINUX);
        link(&fixture.machine.profile, &fixture.new);

        let (result, output) = fixture.apply_system(&fixture.old, "yes\n");

        assert_eq!(result, Ok(()));
        assert!(output.contains("another one at the next boot"), "{output}");
        assert_eq!(fixture.ran().len(), 1);
    }

    #[test]
    fn a_plan_for_a_system_that_no_longer_runs_is_refused() {
        let fixture = Fixture::new(LINUX);
        link(&fixture.machine.current_system, &fixture.new);

        let (result, _) = fixture.apply("yes\n");

        assert!(result.unwrap_err().contains("out of date"));
        assert!(fixture.ran().is_empty());
    }

    #[test]
    fn a_system_without_its_activation_command_is_refused() {
        for (platform, command) in [(LINUX, "sw/bin/nixos-rebuild"), (DARWIN, "activate")] {
            let fixture = Fixture::new(platform);
            fs::remove_file(Path::new(fixture.new.root.path()).join(command)).unwrap();

            let (result, _) = fixture.apply("yes\n");

            assert!(result.unwrap_err().contains("does not exist"));
            assert!(fixture.ran().is_empty());
        }
    }

    #[test]
    fn a_failed_switch_is_an_error() {
        for (platform, command, ran) in [
            (LINUX, "nixos-rebuild", 1),
            (DARWIN, "nix-env", 1),
            (DARWIN, "/activate", 2),
        ] {
            let fixture = Fixture::new(platform);
            fixture.fail_command(command);

            let (result, output) = fixture.apply("yes\n");

            let error = result.unwrap_err();
            assert!(error.contains("partly applied"), "{command}: {error}");
            assert!(!output.contains("Applied"), "{command}: {output}");
            assert_eq!(fixture.ran().len(), ran, "{command}");
        }
    }
}
