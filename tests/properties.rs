//! Runs tack on made-up pairs of systems, and works out separately what each plan has to say.

mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use proptest::collection::{btree_map, btree_set, vec};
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
    /// Units, with a text and a build, like the config files.
    units: BTreeMap<&'static str, (u8, u8)>,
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
        btree_map(
            select(vec!["a.service", "a.timer", "b@.service"]),
            (0..3_u8, 0..2_u8),
            0..4,
        ),
    )
        .prop_map(
            |(packages, user_packages, dependencies, configs, system_files, units)| Contents {
                packages,
                user_packages,
                dependencies,
                configs,
                system_files,
                units,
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
        if !self.units.is_empty() {
            let list = format!("system-units#{id}");
            fixture.service_list(id, "etc/systemd/system", &list);
            for (name, (text, build)) in &self.units {
                let unit =
                    fixture.unit(name, &format!("{text}-{build}"), &format!("text {text}\n"));
                fixture.link_to_unit(&list, &unit, name);
                dependencies.insert(unit);
            }
            dependencies.insert(list);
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

/// The changes in one section, by name, and how many names it only counts.
#[derive(Debug, Default, PartialEq, Eq)]
struct Section {
    changes: BTreeMap<String, char>,
    hidden: usize,
    /// Packages that were built again at the same version.
    rebuilt: usize,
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
            if is_rebuilt {
                section.rebuilt += 1;
            } else {
                section.add(&each, symbol(&old, &new));
            }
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
    // Nothing in these profiles changed that the packages do not explain.
    dependencies.add("system-path", None);
    match (&old.user_packages, &new.user_packages) {
        (Some(_), Some(_)) => dependencies.add(USER_PROFILE, None),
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

    let units = |system: &Contents| -> BTreeMap<&str, u8> {
        let units = system.units.iter();
        units.map(|(name, (text, _))| (*name, *text)).collect()
    };
    let mut services = Section::default();
    add_files(&mut services, &units(old), &units(new));

    BTreeMap::from([
        ("system_files", system_files),
        ("services", services),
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
    let titles = [
        "system_files",
        "packages",
        "user_packages",
        "services",
        "dependencies",
    ];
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
            // Such as "1 unchanged element, 3 rebuilt elements and 2 rebuilt link folders".
            for part in line.split(" and ").flat_map(|part| part.split(", ")) {
                let number = part
                    .split(|c: char| !c.is_ascii_digit())
                    .find_map(|word| word.parse::<usize>().ok());
                if part.contains("rebuilt element") {
                    section.rebuilt += number.unwrap();
                } else {
                    section.hidden += number.unwrap_or_default();
                }
            }
        } else if let Some(change) = line.strip_prefix("      ")
            && let Some((symbol, rest)) = change.split_once(" \"")
            && let ["+" | "-" | "~"] = [symbol]
        {
            let name = rest.split_once('"').unwrap().0;
            let symbol = symbol.chars().next().unwrap();
            let before = section.changes.insert(name.to_owned(), symbol);
            assert_eq!(before, None, "{name} is there twice in {plan}");
        }
    }
    sections
}

/// Names, link targets and lines with what terminals and plans give a meaning to.
fn tricky(new_lines: bool) -> impl Strategy<Value = String> {
    let pieces = vec![
        "\n",
        "\r",
        "\x1b[2K",
        "\x1b[1A",
        "\u{9b}2J",
        "\x08",
        "\u{202e}",
        "\u{200b}",
        "\t",
        "\"",
        "\\",
        " = ",
        "    }",
        "  EOT",
        "Plan: 0 to add",
        "+ ",
        "- ",
        " -> null",
        "a",
        "é",
    ];
    let pieces = select(pieces).prop_filter("one line", move |piece| new_lines || *piece != "\n");
    vec(pieces, 1..8).prop_map(|pieces| pieces.concat())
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
            count('~') + 1,
            count('-')
        );
        prop_assert!(plan.ends_with(&total), "expected {total} in {plan}");
    }

    /// Every change has one line and nothing else has any, so nothing can hide or fake one.
    #[test]
    fn a_plan_has_no_other_lines_than_its_own(
        added in btree_set(tricky(true), 0..4),
        links in btree_map("[a-z]{1,3}", (tricky(true), tricky(true)), 1..4),
        line in tricky(false),
    ) {
        let fixture = Fixture::new();
        for name in &added {
            // In a folder, because no other name can be the same as one of the links.
            fixture.file_inside("etc#new", &format!("0/{name}"), "");
        }
        for (name, (old, new)) in &links {
            fixture.link_inside("etc#old", name, old);
            fixture.link_inside("etc#new", name, new);
        }
        fixture.file_inside("etc#old", "9", "old\n");
        fixture.file_inside("etc#new", "9", &format!("{line}\n"));
        let old = fixture.system("old", &[], &["etc#old"]);
        let new = fixture.system("new", &[], &["etc#new"]);

        let plan = fixture.compare(&old, &new).success();

        let is_unsafe = |c: char| {
            (c.is_control() && !matches!(c, '\n' | '\t')) || matches!(c, '\u{202e}' | '\u{200b}')
        };
        prop_assert!(!plan.contains(is_unsafe), "{plan:?}");
        let changed = links.values().filter(|(old, new)| old != new).count();
        let files = plan.lines().filter(|line| {
            ["+ \"", "~ \""].iter().any(|start| line.strip_prefix("          ").is_some_and(|line| line.starts_with(start)))
        });
        prop_assert_eq!(files.count(), added.len() + changed + 1, "{}", plan);
        // The system, the packages, the dependencies with the folder in them, and the total. The
        // changed file has two lines, and one for each end.
        prop_assert_eq!(plan.lines().count(), 11 + added.len() + changed + 4, "{}", plan);
    }
}
