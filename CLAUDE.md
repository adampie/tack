Run `scripts/check.sh` before calling work finished. It runs what CI runs. Project threads skip this
repo's hooks and deny rules, so nothing else checks their work before CI does.

Only `tack apply` may change a system: it shows the plan, asks for a yes, then activates exactly the
system it compared. Its code stays in `src/apply.rs`. `tack update` writes only `flake.lock`, and
everything else in tack only reads. tack never rolls back or garbage-collects. `scripts/check.sh`
rejects the common commands for these elsewhere.

A plan must not change Homebrew, or let it update itself. `src/homebrew.rs` asks it only with commands that
read, and says so in the plan when it cannot find something out. `scripts/compare-homebrew.sh` checks its
answers against what Homebrew then does. It changes packages, so run it only with the "Homebrew" workflow,
which uses a Mac and takes a lot of runner time.

A session working on tack may not switch, activate, roll back or garbage-collect a Nix system, and may
not run `tack apply`, because people run it against the machine they are using.

`scripts/compare-public-config.sh` runs strangers' Nix code, so run it only on GitHub (the "Public
configs" workflow) or on a throwaway machine with nothing of Adam's on it. Its logs are public there:
never print a plan or copy anything from someone's config into this repo. When it finds a bug, add a
made-up test for it.

If tack cannot finish a comparison, it must fail and say why. It must never print "no changes" or
leave something out, because people decide whether to switch from what it shows.

Names, paths, errors, lines of files and Nix's messages can hold characters that control the terminal.
Print them only through `src/safe.rs`. tack does not hide secrets, because the Nix store is readable by
everyone on the machine and guessing hid too much that was harmless.

The property tests (`src/contents/properties.rs`, `src/safe/properties.rs`, `tests/properties.rs`)
check these rules on made-up systems and files. `scripts/check.sh` runs a fixed set, and the Fuzz
workflow tries new ones every week.
`scripts/fuzz-guided.sh` looks harder at one part, and starting the Fuzz workflow by hand runs that on
many machines. When any of them fails, fix the code and add the case it prints as an ordinary test.

`README.md` is for people who use tack, so keep it short and in plain words. Rules for AI go here, and how
the code works goes in the code. When a change affects what the plan shows, update the README's "Reading
a plan" and "Not in the plan yet" lists, because Adam uses them to track what is covered. If it changes
how the plan looks, update `docs/plan.png` too.

When a PR is finished, take it out of draft and turn on auto-merge, so GitHub merges it once `Check`
passes. GitHub refuses auto-merge once every check has finished, so leaving draft starts `Check`
again: if it refuses, retry a few seconds later. Do not wait for Adam's approval: any file may
change, including the checks. If a PR changes or removes a check or an existing test, say so and why
at the top of its description, because nobody reads it before it merges. Never merge a PR directly,
because that skips the checks.

Ask Adam first only for what cannot be undone: publishing a crate or release, and rewriting `main`.
Never commit a secret, because this repo is public. Never discard uncommitted work, because there is
no other copy.

The Rust version is set twice: `devenv.lock` decides it on Adam's machine, and `rust-toolchain.toml`
in CI and cloud sessions. After `devenv update`, set `rust-toolchain.toml` to the version
`devenv shell -- rustc --version` prints, so a lint cannot pass in one place and fail in the other.

If a check looks wrong, fix the check in the open rather than working around it. If it needs something
out of reach, say what is blocking.
