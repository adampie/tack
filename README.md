# tack

Shows what changes between two NixOS or nix-darwin systems, laid out like an OpenTofu plan.

```sh
tack .#my-host         # compare the running system with your flake
tack ./result          # compare the running system with a built one
tack ./old ./result    # compare two systems
tack apply .#my-host   # compare, then ask to switch the running system to it
```

`.#my-host` means `darwinConfigurations.my-host` on a Mac and `nixosConfigurations.my-host`
elsewhere. To pick one yourself, write it out, as in `.#nixosConfigurations.my-host`.

For a flake, tack runs `nix build`, which adds the new system to the Nix store and changes nothing
else. It stops if `flake.lock` is out of date.

Only `tack apply` changes the running system. It shows the same plan, waits for you to type `yes`, and
switches to the system in that plan without building again. It uses `sudo` for the switch.

- On NixOS, the new system's `nixos-rebuild` must know `--store-path`, which 25.11's does not.
- On a Mac, nix-darwin can also upgrade or remove Homebrew packages. The plan does not show those, so
  tack asks even when the plan has no changes.

## Development

The Rust toolchain comes from [devenv](https://devenv.sh/getting-started/) (2.0 or later).

```sh
devenv shell       # enter the development shell
devenv test        # check that the toolchain works
scripts/check.sh   # run every check a pull request must pass
```

To load the shell automatically with [direnv](https://direnv.net), run `direnv allow` once.
