Run `scripts/check.sh` before calling work finished. It runs what CI runs. Project threads skip this
repo's hooks and deny rules, so nothing else checks their work before CI does.

Only `tack apply` may change a system: it shows the plan, asks for a yes, then activates exactly the
system it compared. Its code stays in `src/apply.rs`. `tack update` writes only `flake.lock`, and
everything else in tack only reads. tack never rolls back or garbage-collects. `scripts/check.sh`
rejects the common commands for these elsewhere.

A session working on tack may not switch, activate, roll back or garbage-collect a Nix system, and may
not run `tack apply`, because people run it against the machine they are using.

If tack cannot finish a comparison, it must fail and say why. It must never print "no changes" or
leave something out, because people decide whether to switch from what it shows.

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
