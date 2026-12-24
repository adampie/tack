mod apply;
mod contents;
mod diff;
mod homebrew;
mod nix;
mod redact;
mod render;
mod safe;
mod target;

use std::ffi::OsString;
use std::io::{self, Write};
use std::process::ExitCode;

use apply::Machine;
use diff::Diff;
use homebrew::{Homebrew, Mac};
use nix::System;

const USAGE: &str = "\
Usage: tack plan [<new>]       compare the running system with another
       tack plan <old> <new>   compare two systems
       tack apply [<new>]      compare the running system with another, then ask to switch to it
       tack update             update every input in this folder's flake.lock

A system is a built one, such as ./result, or one in a flake, such as .#my-host. Without one, tack
uses the system for this machine's host name in this folder's flake. You can leave out the word plan
when you name a system.
tack builds a flake's system to compare it. Only tack apply changes the running system, and only
after you answer yes.";

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let output = match args.first().and_then(|arg| arg.to_str()) {
        Some("--version") => Ok(format!("tack {}\n", env!("CARGO_PKG_VERSION"))),
        Some("--help") => Ok(format!("{USAGE}\n")),
        Some("plan") => plan(&args[1..]),
        Some("apply") => apply(&args[1..]).map(|()| String::new()),
        Some("update") => update(&args[1..]),
        Some(word) if target::is_unknown_word(word) => Err(format!(
            "{word:?} is not a tack command, and there is no file or folder with that name\n{USAGE}"
        )),
        _ => compare(&args).map(|comparison| comparison.plan),
    };
    let written = output.and_then(|text| {
        io::stdout()
            .write_all(text.as_bytes())
            .map_err(|error| format!("cannot write the output: {error}"))
    });
    match written {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("tack: {}", safe::message(&message));
            ExitCode::FAILURE
        }
    }
}

fn plan(args: &[OsString]) -> Result<String, String> {
    compare(&or_this_machine(args)?).map(|comparison| comparison.plan)
}

/// The systems the user named, or else this machine's in the flake in this folder.
fn or_this_machine(args: &[OsString]) -> Result<Vec<OsString>, String> {
    if args.is_empty() {
        Ok(vec![target::this_machine()?.into()])
    } else {
        Ok(args.to_vec())
    }
}

struct Comparison {
    old: System,
    new: System,
    homebrew: Homebrew,
    plan: String,
}

fn compare(args: &[OsString]) -> Result<Comparison, String> {
    let (old, new) = target::parse_args(args, USAGE)?;
    let old = old.read()?;
    let new = new.read()?;
    let diff = Diff::between(&old, &new)?;
    let homebrew = Mac::this().compare(&old, &new);
    let plan = render::render(&diff, &homebrew);
    Ok(Comparison {
        old,
        new,
        homebrew,
        plan,
    })
}

fn update(args: &[OsString]) -> Result<String, String> {
    if !args.is_empty() {
        return Err(format!(
            "update takes no arguments, because it updates every input of the flake in this folder\n{USAGE}"
        ));
    }
    nix::update_lock_file()?;
    Ok("flake.lock is up to date. The running system was not changed.\n".to_owned())
}

fn apply(args: &[OsString]) -> Result<(), String> {
    if args.len() > 1 {
        return Err(format!("apply expects one system at most\n{USAGE}"));
    }
    let comparison = compare(&or_this_machine(args)?)?;
    Machine::this().apply(
        &comparison.old,
        &comparison.new,
        &comparison.homebrew,
        &comparison.plan,
        &mut io::stdin().lock(),
        &mut io::stdout(),
    )
}
