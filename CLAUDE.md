Run `scripts/check.sh` before calling work finished. It runs what CI runs. Project threads skip this
repo's hooks and deny rules, so nothing else checks their work before CI does.

tack only reads. Neither its code nor a session working on it may switch, activate, roll back or
garbage-collect a Nix system, because people run it against the machine they are using.
`scripts/check.sh` rejects code that starts the common commands for this.

If tack cannot finish a comparison, it must fail and say why. It must never print "no changes" or
leave something out, because people decide whether to switch from what it shows.

When a PR is finished, take it out of draft and turn on auto-merge, so GitHub merges it once the
required checks pass. Never merge a PR directly or bypass a rule, because that skips the checks.

`Protected files` fails on purpose when a PR touches a path in `.github/CODEOWNERS`, because those
files decide what the checks prove. Leave that PR for Adam to merge. GitHub's own code-owner rule
does not stop it, because the PRs open under Adam's account.

Leave publishing to Adam, because a published crate version cannot be deleted. Never discard
uncommitted work, because there is no other copy. Never commit a secret, because this repo is public.

The Rust version is set twice: `devenv.lock` decides it on Adam's machine, and `rust-toolchain.toml`
in CI and cloud sessions. After `devenv update`, set `rust-toolchain.toml` to the version
`devenv shell -- rustc --version` prints, so a lint cannot pass in one place and fail in the other.

Change the paths in `.github/CODEOWNERS` only when that is the task. If a check looks wrong or needs
something out of reach, say what is blocking instead of working around it.
