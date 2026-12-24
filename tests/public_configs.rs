//! Checks tack against two real systems that `scripts/compare-public-config.sh` has built. The
//! other tests here make sure that the checks themselves notice a wrong plan.

#[path = "support/check.rs"]
mod check;

use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;
use std::{env, fs};

use check::{System, check};

#[test]
#[ignore = "needs two built systems, see scripts/compare-public-config.sh"]
fn a_plan_for_real_systems_is_right() {
    let variable = |name| env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
    let plan = fs::read_to_string(variable("TACK_PLAN")).unwrap();
    let old = read_system(&variable("TACK_OLD"));
    let new = read_system(&variable("TACK_NEW"));

    let problems = check(&plan, &old, &new);

    println!(
        "{} and {} store paths",
        old.closure.len(),
        new.closure.len()
    );
    println!("{}", plan.lines().last().unwrap_or("The plan is empty."));
    let mut kinds: BTreeMap<&str, usize> = BTreeMap::new();
    for problem in &problems {
        *kinds.entry(problem.what).or_default() += 1;
        if env::var_os("TACK_SHOW_DETAILS").is_some() {
            println!("{}: {}", problem.what, problem.detail);
        }
    }
    assert!(problems.is_empty(), "the plan is wrong: {kinds:#?}");
}

fn read_system(root: &str) -> System {
    let query = |what: &str, path: &str| -> BTreeSet<String> {
        let output = Command::new("nix-store")
            .args(["--query", what, path])
            .output()
            .unwrap();
        assert!(output.status.success(), "nix-store --query {what} failed");
        let lines = String::from_utf8(output.stdout).unwrap();
        lines.lines().map(str::to_owned).collect()
    };
    let closure = query("--requisites", root);
    let profile = fs::canonicalize(format!("{root}/sw")).unwrap();
    let packages = query("--references", profile.to_str().unwrap());
    let is_user_profile =
        |path: &String| path.ends_with("-home-manager-path") || path.ends_with("-user-environment");
    let user_packages = closure
        .iter()
        .filter(|path| is_user_profile(path))
        .flat_map(|profile| query("--references", profile))
        .filter(|path| !is_user_profile(path))
        .collect();
    System {
        root: root.to_owned(),
        packages,
        user_packages,
        closure,
    }
}

const PLAN: &str = r#"  ~ system = "/nix/store/00000000000000000000000000000001-system" -> "/nix/store/00000000000000000000000000000002-system"

  ~ packages = {
      - "curl" = "8.0" -> null
      ~ "git"  = "1.0" -> "2.0"
      + "vim"  = "9.1"
    }

    # dependencies (1 unchanged element hidden)

Plan: 1 to add, 2 to change, 1 to remove.
"#;

fn system(hash: u8, packages: &[&str]) -> System {
    let path = |hash: u8, name: &str| format!("/nix/store/{hash:032}-{name}");
    let root = path(hash, "system");
    let packages: BTreeSet<String> = packages.iter().map(|name| path(9, name)).collect();
    let mut closure = packages.clone();
    closure.extend([root.clone(), path(9, "glibc-2.40")]);
    System {
        root,
        packages,
        user_packages: BTreeSet::new(),
        closure,
    }
}

fn problems(plan: &str) -> Vec<&'static str> {
    let old = system(1, &["curl-8.0", "git-1.0"]);
    let new = system(2, &["git-2.0", "vim-9.1"]);
    let problems = check(plan, &old, &new);
    problems.iter().map(|problem| problem.what).collect()
}

#[test]
fn a_right_plan_has_no_problems() {
    assert_eq!(problems(PLAN), Vec::<&str>::new());
}

#[test]
fn a_hidden_name_still_has_to_belong_to_a_change() {
    let plan = PLAN.replace("\"vim\" ", "\"v(sensitive value)\"");
    assert_eq!(problems(&plan), Vec::<&str>::new());

    let plan = PLAN.replace("\"vim\" ", "\"x(sensitive value)\"");
    assert_eq!(
        problems(&plan),
        [
            "an addition is not shown",
            "the plan shows a name neither system has"
        ]
    );
}

#[test]
fn a_wrong_plan_is_noticed() {
    let without = |name: &str| -> String {
        PLAN.lines()
            .filter(|line| !line.contains(name))
            .map(|line| format!("{line}\n"))
            .collect()
    };
    let cases = [
        (
            "No changes. Both are the same system.\n".to_owned(),
            "different systems are reported as unchanged",
        ),
        (without("curl"), "a removal is not shown"),
        (without("vim"), "an addition is not shown"),
        (without("git"), "a version change is not shown"),
        (
            PLAN.replace("1 to remove", "0 to remove"),
            "the closing count does not match the plan",
        ),
        (
            PLAN.replace("1 unchanged", "2 unchanged"),
            "the count of hidden elements is wrong",
        ),
        (
            PLAN.replace("~ \"git\"", "+ \"git\""),
            "a change has the wrong symbol",
        ),
        (
            PLAN.replace("0001-system", "0003-system"),
            "the first line does not name both systems",
        ),
    ];
    for (plan, expected) in cases {
        let found = problems(&plan);
        assert!(found.contains(&expected), "{expected}: {found:?}");
    }
}

#[test]
fn a_same_system_must_be_reported_as_unchanged() {
    let same = || system(1, &["git-1.0"]);
    assert!(check("No changes. Both are the same system.\n", &same(), &same()).is_empty());
    assert_eq!(check(PLAN, &same(), &same()).len(), 1);
}

#[test]
fn homebrew_can_be_left_out_only_when_the_plan_says_so() {
    let left_out = PLAN.replace("1 to remove.", "1 to remove. Homebrew is not counted.");
    let expected = ["the closing count does not match the plan"];
    assert_eq!(problems(&left_out), expected);

    let note = "  ! Homebrew is not compared: brew is missing.\n\nPlan:";
    let explained = left_out.replace("Plan:", note);
    assert_eq!(problems(&explained), Vec::<&str>::new());
    assert_eq!(problems(&PLAN.replace("Plan:", note)), expected);
}

#[test]
fn a_same_system_can_still_change_homebrew_and_nothing_else() {
    let same = || system(1, &["git-1.0"]);
    let plan = r#"Both are the same system, but applying it can still change Homebrew.

  ~ homebrew_casks = {
      + "iina" = "1.5.2"
    }

Plan: 1 to add, 0 to change, 0 to remove.
"#;
    assert!(check(plan, &same(), &same()).is_empty());
    for wrong in [
        plan.replace("1 to add", "0 to add"),
        plan.replace("homebrew_casks", "packages"),
    ] {
        assert_eq!(check(&wrong, &same(), &same()).len(), 1, "{wrong}");
    }
}
