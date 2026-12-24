mod diff;
mod nix;
mod render;
mod target;

use std::ffi::OsString;
use std::io::{self, Write};
use std::process::ExitCode;

use diff::Diff;

const USAGE: &str = "\
Usage: tack <new>         compare the running system with another
       tack <old> <new>   compare two systems

A system is a built one, such as ./result, or one in a flake, such as .#my-host.
tack builds a flake's system to compare it, but never activates it.";

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let output = match args.first().and_then(|arg| arg.to_str()) {
        Some("--version") => Ok(format!("tack {}\n", env!("CARGO_PKG_VERSION"))),
        Some("--help") => Ok(format!("{USAGE}\n")),
        _ => compare(&args),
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

fn compare(args: &[OsString]) -> Result<String, String> {
    let (old, new) = target::parse_args(args, USAGE)?;
    let old = old.read()?;
    let new = new.read()?;
    Ok(render::render(&Diff::between(&old, &new)))
}
