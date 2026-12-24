mod apply;
mod contents;
mod diff;
mod nix;
mod redact;
mod render;
mod target;

use std::ffi::OsString;
use std::io::{self, Write};
use std::process::ExitCode;

use apply::Machine;
use diff::Diff;
use nix::System;

const USAGE: &str = "\
Usage: tack <new>         compare the running system with another
       tack <old> <new>   compare two systems
       tack apply <new>   compare the running system with another, then ask to switch to it

A system is a built one, such as ./result, or one in a flake, such as .#my-host.
tack builds a flake's system to compare it. Only tack apply changes the running system, and only
after you answer yes.";

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let output = match args.first().and_then(|arg| arg.to_str()) {
        Some("--version") => Ok(format!("tack {}\n", env!("CARGO_PKG_VERSION"))),
        Some("--help") => Ok(format!("{USAGE}\n")),
        Some("apply") => apply(&args[1..]).map(|()| String::new()),
        _ => compare(&args).map(|(_, _, plan)| plan),
    };
    let written = output.and_then(|text| {
        io::stdout()
            .write_all(text.as_bytes())
            .map_err(|error| format!("cannot write the output: {error}"))
    });
    match written {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("tack: {message}");
            ExitCode::FAILURE
        }
    }
}

fn compare(args: &[OsString]) -> Result<(System, System, String), String> {
    let (old, new) = target::parse_args(args, USAGE)?;
    let old = old.read()?;
    let new = new.read()?;
    let plan = render::render(&Diff::between(&old, &new)?);
    Ok((old, new, plan))
}

fn apply(args: &[OsString]) -> Result<(), String> {
    if args.len() != 1 {
        return Err(format!("apply expects one system\n{USAGE}"));
    }
    let (old, new, plan) = compare(args)?;
    Machine::this().apply(
        &old,
        &new,
        &plan,
        &mut io::stdin().lock(),
        &mut io::stdout(),
    )
}
