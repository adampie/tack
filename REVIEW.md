# Review instructions

The worst bug here is a diff that misleads: "no changes", or a missing removal, when the live system
and the flake differ. Someone then switches their machine on the strength of it. That is always
Important. So is any way to change a system other than `tack apply`, and any way for `tack apply` to
act without a yes or on another system than the one in its plan.

- A claim about behaviour needs a file and a line as evidence.
- If a bug is part of a pattern, say so, so every case gets fixed.
- When comparison or parsing code changes, check that a failed or partial read ends in an error, not
  an empty result.
- When a PR loosens or removes a check or an existing test, that is Important unless the top of its
  description says so and why. PRs merge themselves, so this is the only place it gets noticed.
- Skip lockfiles and anything `scripts/check.sh` covers.
- Style and naming are a Nit. Report five of those at most.
