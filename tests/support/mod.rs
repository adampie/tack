//! Runs tack against a store made of plain folders, with stand-ins for `nix` and `nix-store` that
//! answer from files. CI has no Nix, and stand-ins can also fail in the ways a real one rarely does.

use std::collections::hash_map::DefaultHasher;
use std::fs;
use std::hash::{Hash, Hasher};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

pub struct Fixture {
    root: PathBuf,
}

impl Fixture {
    pub fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("fixture-{}-{id}", std::process::id()));
        for folder in ["store", "answers", "bin"] {
            fs::create_dir_all(root.join(folder)).unwrap();
        }
        let root = fs::canonicalize(root).unwrap();
        // Links, because running a script that a test has just written can fail with "text file busy".
        let stand_ins = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support");
        for command in ["nix", "nix-store"] {
            symlink(stand_ins.join(command), root.join("bin").join(command)).unwrap();
        }
        Self { root }
    }

    /// Makes a system from names such as `hello-1.0`. Text after a `#` changes the hash and not
    /// the name, as a rebuild does.
    pub fn system(&self, id: &str, packages: &[&str], dependencies: &[&str]) -> PathBuf {
        self.system_with_profile(id, id, packages, dependencies)
    }

    pub fn system_with_profile(
        &self,
        id: &str,
        profile: &str,
        packages: &[&str],
        dependencies: &[&str],
    ) -> PathBuf {
        let system = self.store_path(&system_name(id));
        let profile = self.store_path(&format!("system-path#{profile}"));
        let link = system.join("sw");
        symlink(&profile, link).unwrap();

        let packages: Vec<PathBuf> = packages.iter().map(|name| self.store_path(name)).collect();
        let mut closure = vec![system.clone(), profile.clone()];
        closure.extend(packages.iter().cloned());
        closure.extend(dependencies.iter().map(|name| self.store_path(name)));

        write_lines(&self.answers(&system, "requisites"), &closure);
        write_lines(&self.answers(&profile, "references"), &packages);
        system
    }

    pub fn store_path(&self, name: &str) -> PathBuf {
        let mut hasher = DefaultHasher::new();
        name.hash(&mut hasher);
        let (full_name, _) = name.split_once('#').unwrap_or((name, ""));
        let path = self
            .root
            .join("store")
            .join(format!("{:032x}-{full_name}", hasher.finish()));
        fs::create_dir_all(&path).unwrap();
        path
    }

    pub fn fail_query(&self, id: &str, query: &str) {
        let name = match query {
            "references" => format!("system-path#{id}"),
            _ => system_name(id),
        };
        let mut answers = self.answers(&self.store_path(&name), query);
        assert!(answers.exists());
        answers.as_mut_os_string().push(".fail");
        fs::write(answers, "").unwrap();
    }

    pub fn drop_from_closure(&self, id: &str, name: &str) {
        let dropped = self.store_path(name);
        let answers = self.answers(&self.store_path(&system_name(id)), "requisites");
        let closure = fs::read_to_string(&answers).unwrap();
        let kept: Vec<&str> = closure
            .lines()
            .filter(|line| Path::new(line) != dropped)
            .collect();
        assert_eq!(kept.len() + 1, closure.lines().count());
        write_lines(&answers, &kept);
    }

    pub fn add_line_to_closure(&self, id: &str, line: &str) {
        let answers = self.answers(&self.store_path(&system_name(id)), "requisites");
        let closure = fs::read_to_string(&answers).unwrap();
        fs::write(answers, format!("{closure}{line}\n")).unwrap();
    }

    /// Sets what `nix build` prints for one installable. It refuses any other.
    pub fn flake_builds(&self, installable: &str, systems: &[&PathBuf]) {
        fs::write(self.root.join("answers/installable"), installable).unwrap();
        write_lines(&self.root.join("answers/built"), systems);
    }

    pub fn fail_build(&self) {
        fs::write(self.root.join("answers/built.fail"), "").unwrap();
    }

    pub fn flake_folder(&self) -> PathBuf {
        let folder = self.root.join("flake");
        fs::create_dir(&folder).unwrap();
        fs::write(folder.join("flake.nix"), "").unwrap();
        folder
    }

    pub fn remove_nix_store(&self) {
        fs::remove_file(self.root.join("bin/nix-store")).unwrap();
    }

    pub fn compare(&self, old: &Path, new: &Path) -> Outcome {
        let mut tack = tack();
        tack.0
            .current_dir(&self.root)
            .env("PATH", self.root.join("bin"))
            .args([old, new]);
        tack.run_to_end()
    }

    fn answers(&self, path: &Path, query: &str) -> PathBuf {
        let name = path.file_name().unwrap().to_str().unwrap();
        self.root.join("answers").join(format!("{name}.{query}"))
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn system_name(id: &str) -> String {
    format!("nixos-system-demo-25.11#{id}")
}

fn write_lines(file: &Path, lines: &[impl AsRef<Path>]) {
    let text: String = lines
        .iter()
        .map(|line| format!("{}\n", line.as_ref().display()))
        .collect();
    fs::write(file, text).unwrap();
}

pub struct Tack(Command);

pub fn tack() -> Tack {
    Tack(Command::new(env!("CARGO_BIN_EXE_tack")))
}

impl Tack {
    pub fn args(&mut self, args: &[&str]) -> &mut Self {
        self.0.args(args);
        self
    }

    pub fn run_to_end(&mut self) -> Outcome {
        let output = self.0.output().unwrap();
        Outcome {
            success: output.status.success(),
            stdout: String::from_utf8(output.stdout).unwrap(),
            stderr: String::from_utf8(output.stderr).unwrap(),
        }
    }
}

pub struct Outcome {
    success: bool,
    stdout: String,
    stderr: String,
}

impl Outcome {
    pub fn success(self) -> String {
        assert!(self.success, "tack failed: {}", self.stderr);
        assert_eq!(self.stderr, "");
        self.stdout
    }

    /// Every failure must leave stdout empty, so nobody can mistake it for a finished comparison.
    pub fn failure(self) -> String {
        assert!(!self.success, "tack succeeded: {}", self.stdout);
        assert_eq!(self.stdout, "");
        self.stderr
    }
}
