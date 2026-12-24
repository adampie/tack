//! Runs tack on made-up pairs of systems, and works out separately what each plan has to say.

mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use proptest::collection::{btree_map, btree_set};
use proptest::prelude::*;
use proptest::sample::select;

use support::Fixture;

/// A name with a version and a build, as `Fixture` reads them. Few enough that two systems share some.
fn package() -> impl Strategy<Value = String> {
    (select(vec!["curl", "git", "zlib"]), 1..3, 1..3)
        .prop_map(|(name, version, build)| format!("{name}-{version}#{build}"))
}

#[derive(Clone, Debug)]
struct Contents {
    packages: BTreeSet<String>,
    /// `None` is a system without a user profile.
    user_packages: Option<BTreeSet<String>>,
    dependencies: BTreeSet<String>,
    /// Config files, with a text and a build. Another build changes the hash and not the text.
    configs: BTreeMap<&'static str, (u8, u8)>,
    /// Files in the folder of the system itself.
    system_files: BTreeMap<&'static str, u8>,
}

fn contents() -> impl Strategy<Value = Contents> {
    (
        btree_set(package(), 0..4),
        proptest::option::of(btree_set(package(), 0..3)),
        btree_set(package(), 0..4),
        btree_map(
            select(vec!["app.conf", "etc", "run-it"]),
            (0..3_u8, 0..2_u8),
            0..4,
        ),
        btree_map(select(vec!["activate", "init", "kernel"]), 0..3_u8, 0..4),
    )
        .prop_map(
            |(packages, user_packages, dependencies, configs, system_files)| Contents {
                packages,
                user_packages,
                dependencies,
                configs,
                system_files,
            },
        )
}

const USER_PROFILE: &str = "home-manager-path";

impl Contents {
    fn build(&self, fixture: &Fixture, id: &str) -> PathBuf {
        for (name, text) in &self.system_files {
            let system = format!("nixos-system-demo-25.11#{id}");
            fixture.file_inside(&system, name, &format!("text {text}\n"));
        }
        for (name, (text, _)) in &self.configs {
            let config = self.config(name);
            if !fixture.store_path(&config).is_file() {
                fixture.store_file(&config, &format!("text {text}\n"));
            }
        }
        let mut dependencies = self.dependencies.clone();
        dependencies.extend(self.configs.keys().map(|name| self.config(name)));
        if let Some(packages) = &self.user_packages {
            let profile = format!("{USER_PROFILE}#{id}");
            fixture.user_profile(&profile, &names(packages));
            dependencies.insert(profile);
            dependencies.extend(packages.iter().cloned());
        }
        fixture.system(id, &names(&self.packages), &names(&dependencies))
    }

    fn config(&self, name: &str) -> String {
        let (text, build) = self.configs[name];
        format!("{name}#{text}-{build}")
    }

    fn user_packages(&self) -> BTreeSet<String> {
        self.user_packages.clone().unwrap_or_default()
    }
}

fn names(names: &BTreeSet<String>) -> Vec<&str> {
    names.iter().map(String::as_str).collect()
}

/// `=` stands for a package that was built again at the same version, which has no symbol of its own.
const REBUILT: char = '=';

/// The changes in one section, by name, and how many names it only counts.
#[derive(Debug, Default, PartialEq, Eq)]
struct Section {
    changes: BTreeMap<String, char>,
    hidden: usize,
}

impl Section {
    fn add(&mut self, name: &str, change: Option<char>) {
        match change {
            Some(symbol) => drop(self.changes.insert(name.to_owned(), symbol)),
            None => self.hidden += 1,
        }
    }

    fn of_packages(old: &BTreeSet<String>, new: &BTreeSet<String>) -> Self {
        let name = |package: &String| package.split_once('-').unwrap().0.to_owned();
        let all: BTreeSet<String> = old.iter().chain(new).map(name).collect();
        let mut section = Self::default();
        for each in all {
            let builds = |system: &BTreeSet<String>| -> Vec<String> {
                let builds = system.iter().filter(|package| name(package) == each);
                builds.cloned().collect()
            };
            let (old, new) = (builds(old), builds(new));
            let versions = |builds: &[String]| -> Vec<String> {
                let versions = builds.iter().map(|build| build.split_once('#').unwrap().0);
                versions.map(str::to_owned).collect()
            };
            let is_rebuilt = old != new && versions(&old) == versions(&new);
            let symbol = if is_rebuilt {
                Some(REBUILT)
            } else {
                symbol(&old, &new)
            };
            section.add(&each, symbol);
        }
        section
    }
}

fn symbol(old: &[String], new: &[String]) -> Option<char> {
    match (old, new) {
        ([], _) => Some('+'),
        (_, []) => Some('-'),
        _ => (old != new).then_some('~'),
    }
}

fn expected(old: &Contents, new: &Contents) -> BTreeMap<&'static str, Section> {
    let listed: BTreeSet<String> = [old, new]
        .into_iter()
        .flat_map(|system| [system.packages.clone(), system.user_packages()])
        .flatten()
        .collect();
    let mut dependencies = Section::of_packages(
        &(&old.dependencies - &listed),
        &(&new.dependencies - &listed),
    );
    dependencies.add("system-path", Some(REBUILT));
    match (&old.user_packages, &new.user_packages) {
        (Some(_), Some(_)) => dependencies.add(USER_PROFILE, Some(REBUILT)),
        (Some(_), None) => dependencies.add(USER_PROFILE, Some('-')),
        (None, Some(_)) => dependencies.add(USER_PROFILE, Some('+')),
        (None, None) => {}
    }
    let texts = |system: &Contents| -> BTreeMap<&str, u8> {
        let configs = system.configs.iter();
        configs.map(|(name, (text, _))| (*name, *text)).collect()
    };
    add_files(&mut dependencies, &texts(old), &texts(new));

    let mut system_files = Section::default();
    add_files(&mut system_files, &old.system_files, &new.system_files);
    // tack does not count the files that stayed the same.
    system_files.hidden = 0;

    BTreeMap::from([
        ("system_files", system_files),
        (
            "packages",
            Section::of_packages(&old.packages, &new.packages),
        ),
        (
            "user_packages",
            Section::of_packages(&old.user_packages(), &new.user_packages()),
        ),
        ("dependencies", dependencies),
    ])
}

fn add_files(section: &mut Section, old: &BTreeMap<&str, u8>, new: &BTreeMap<&str, u8>) {
    for name in old.keys().chain(new.keys()).collect::<BTreeSet<_>>() {
        let text = |system: &BTreeMap<&str, u8>| -> Vec<String> {
            system.get(name).map(u8::to_string).into_iter().collect()
        };
        section.add(name, symbol(&text(old), &text(new)));
    }
}

/// Reads the sections back from what tack printed.
fn sections(plan: &str) -> BTreeMap<&'static str, Section> {
    let titles = ["system_files", "packages", "user_packages", "dependencies"];
    let mut sections: BTreeMap<_, _> = titles.map(|title| (title, Section::default())).into();
    let mut current = "";
    for line in plan.lines() {
        for title in titles {
            if line == format!("  ~ {title} = {{") || line.starts_with(&format!("    # {title} ("))
            {
                current = title;
            }
        }
        let Some(section) = sections.get_mut(current) else {
            continue;
        };
        if line.starts_with("    # ") || line.starts_with("        # (") {
            // Such as "1 unchanged element and 2 elements with only store paths changed".
            let numbers = line
                .split(|c: char| !c.is_ascii_digit())
                .filter_map(|word| word.parse::<usize>().ok());
            section.hidden += numbers.sum::<usize>();
        } else if let Some(change) = line.strip_prefix("      ")
            && let Some((symbol, rest)) = change.split_once(" \"")
            && let ["+" | "-" | "~"] = [symbol]
        {
            let name = rest.split_once('"').unwrap().0;
            let symbol = if rest.contains("# rebuilt") {
                assert_eq!(symbol, "~", "{line}");
                REBUILT
            } else {
                symbol.chars().next().unwrap()
            };
            let before = section.changes.insert(name.to_owned(), symbol);
            assert_eq!(before, None, "{name} is there twice in {plan}");
        }
    }
    sections
}

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn a_plan_has_every_change_and_counts_them(old in contents(), new in contents()) {
        let fixture = Fixture::new();
        let (old_system, new_system) = (old.build(&fixture, "old"), new.build(&fixture, "new"));

        let plan = fixture.compare(&old_system, &new_system).success();

        prop_assert!(!plan.contains("No changes"), "{plan}");
        let expected = expected(&old, &new);
        prop_assert_eq!(&sections(&plan), &expected, "{}", plan);
        let count = |symbol| {
            let changes = expected.values().flat_map(|section| section.changes.values());
            changes.filter(|change| **change == symbol).count()
        };
        // The system itself is a change too.
        let total = format!(
            "\nPlan: {} to add, {} to change, {} to remove.\n",
            count('+'),
            count('~') + count(REBUILT) + 1,
            count('-')
        );
        prop_assert!(plan.ends_with(&total), "expected {total} in {plan}");
    }
}
