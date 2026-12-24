# tack

Shows what changes between two NixOS or nix-darwin systems, laid out like an OpenTofu plan.

![A plan for a demo NixOS system, with packages and config files added, changed and removed](docs/plan.png)

```sh
tack .#my-host         # compare the running system with your flake
tack ./result          # compare the running system with a built one
tack ./old ./result    # compare two systems
tack apply .#my-host   # compare, then ask to switch the running system to it
tack update            # update every input in this folder's flake.lock
```

`.#my-host` means `darwinConfigurations.my-host` on a Mac and `nixosConfigurations.my-host`
elsewhere. To pick one yourself, write it out, as in `.#nixosConfigurations.my-host`.

For a flake, tack runs `nix build`, which adds the new system to the Nix store and changes nothing
else. It stops if `flake.lock` is out of date.

`tack update` runs `nix flake update` in the current folder, which lists the inputs it changed. It does
not build, compare or apply anything, so run `tack .#my-host` next to see what the update brings.

Only `tack apply` changes the running system. It shows the same plan, waits for you to type `yes`, and
switches to the system in that plan without building again. It uses `sudo` for the switch.

- On NixOS, the new system's `nixos-rebuild` must know `--store-path`, which 25.11's does not.
- On a Mac, nix-darwin can also upgrade or remove Homebrew packages. The plan does not show those, so
  tack asks even when the plan has no changes.

## Install

tack comes as a Nix flake for Apple silicon Macs and for Linux. To run the latest `main` without
installing it:

```sh
nix run github:adampie/tack -- .#my-host
```

To install it, add `github:adampie/tack` as a flake input and put its `packages.<system>.default` in
`environment.systemPackages`.

## What the diff shows

| Now | |
| --- | --- |
| Packages | Those in `environment.systemPackages`: added, removed, or with a new version |
| User packages | Those from Home Manager and `users.users.<name>.packages`, for all users together |
| Dependencies | Every other store path the system needs |
| Rebuilds | A package with the same version but a different build |
| Config files and scripts | The lines that changed, including systemd units, launchd plists and the activation script |

| Planned | |
| --- | --- |
| Services | As their own section, saying which units were added, changed or removed |
| New and removed files | Their contents. Today only their names are shown |
| Files inside packages | What differs in a package rebuilt at the same version |

| Later | |
| --- | --- |
| Homebrew versions | nix-darwin leaves these to Homebrew, so they are not in the Nix store |
| Options | Which NixOS or nix-darwin option caused a change |

Unchanged items are hidden behind a count. So are files where only the paths of packages changed,
because the plan lists those packages already.

**Check a plan before you share it.** tack replaces values that look like passwords, tokens and keys
with `(sensitive value)`, and hides everything nested under a name like `credentials`. It still says
that a hidden value changed. It guesses from names and shapes, so it can miss some.

Colours are off when the output is not a terminal, or when `NO_COLOR` is set.

## Development

The Rust toolchain comes from [devenv](https://devenv.sh/getting-started/) (2.0 or later).

```sh
devenv shell       # enter the development shell
devenv test        # check that the toolchain works
scripts/check.sh   # run every check a pull request must pass
```

To load the shell automatically with [direnv](https://direnv.net), run `direnv allow` once.
