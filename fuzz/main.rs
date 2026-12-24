//! One program for every fuzz target. `TACK_FUZZ` says which one to run.

#![no_main]
#![allow(dead_code, reason = "this uses only some of tack")]

use std::collections::BTreeSet;
use std::sync::LazyLock;

#[path = "../tests/support/check.rs"]
mod check;
#[path = "../src/contents.rs"]
mod contents;
#[path = "../src/diff.rs"]
mod diff;
#[path = "../src/homebrew.rs"]
mod homebrew;
#[path = "../src/nix.rs"]
mod nix;
#[path = "../src/redact.rs"]
mod redact;
#[path = "../src/render.rs"]
mod render;
#[path = "../src/safe.rs"]
mod safe;

use contents::properties::fuzzing;

static TARGET: LazyLock<String> =
    LazyLock::new(|| std::env::var("TACK_FUZZ").expect("set TACK_FUZZ"));

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    match TARGET.as_str() {
        "documents" => fuzzing::documents(data),
        "text" => fuzzing::text(data),
        "references" => fuzzing::references(data),
        "systems" => fuzzing::systems(data, check_plan),
        other => panic!("there is no fuzz target {other}"),
    }
});

fn check_plan(plan: &str, old: &nix::System, new: &nix::System) {
    let problems = check::check(plan, &listed(old), &listed(new));
    assert!(problems.is_empty(), "WRONG {problems:#?}\n{plan}");
}

fn listed(system: &nix::System) -> check::System {
    let paths = |paths: &BTreeSet<nix::StorePath>| {
        paths.iter().map(|path| path.path().to_owned()).collect()
    };
    check::System {
        root: system.root.path().to_owned(),
        packages: paths(&system.packages),
        user_packages: paths(&system.user_packages),
        closure: paths(&system.closure),
    }
}
