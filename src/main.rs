mod diff;
mod nix;
mod render;

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use diff::Diff;
use nix::System;

const RUNNING_SYSTEM: &str = "/run/current-system";

const USAGE: &str = "\
Usage: tack <new>         compare the running system with a built one
       tack <old> <new>   compare two built systems

A built system is a path such as ./result.";

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let output = match args.first().and_then(|arg| arg.to_str()) {
        Some("--version") => Ok(format!("tack {}\n", env!("CARGO_PKG_VERSION"))),
        Some("--help") => Ok(format!("{USAGE}\n")),
        _ => compare(args),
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

fn compare(args: Vec<OsString>) -> Result<String, String> {
    let (old, new) = systems_to_compare(args)?;
    let old = System::read(&old)?;
    let new = System::read(&new)?;
    Ok(render::render(&Diff::between(&old, &new)))
}

fn systems_to_compare(args: Vec<OsString>) -> Result<(PathBuf, PathBuf), String> {
    if let Some(option) = args.iter().find(|arg| is_option(arg)) {
        return Err(format!("unknown option {}\n{USAGE}", option.display()));
    }
    match <[OsString; 2]>::try_from(args) {
        Ok([old, new]) => Ok((old.into(), new.into())),
        Err(args) => match <[OsString; 1]>::try_from(args) {
            Ok([new]) => Ok((Path::new(RUNNING_SYSTEM).into(), new.into())),
            Err(_) => Err(format!("expected one or two systems\n{USAGE}")),
        },
    }
}

fn is_option(arg: &OsString) -> bool {
    arg.as_encoded_bytes().starts_with(b"-")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<(PathBuf, PathBuf), String> {
        systems_to_compare(args.iter().map(OsString::from).collect())
    }

    #[test]
    fn one_system_is_compared_with_the_running_one() {
        let expected = ("/run/current-system".into(), "./result".into());
        assert_eq!(parse(&["./result"]), Ok(expected));
    }

    #[test]
    fn two_systems_are_compared_old_first() {
        let expected = ("./old".into(), "./new".into());
        assert_eq!(parse(&["./old", "./new"]), Ok(expected));
    }

    #[test]
    fn anything_else_is_refused() {
        assert!(parse(&[]).is_err());
        assert!(parse(&["a", "b", "c"]).is_err());
        assert!(parse(&["--all", "b"]).is_err());
    }
}
