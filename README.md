# tack

Shows what changes between two NixOS or nix-darwin systems, laid out like an OpenTofu plan.

```sh
tack .#my-host         # compare the running system with your flake
tack ./result          # compare the running system with a built one
tack ./old ./result    # compare two systems
```

`.#my-host` means `darwinConfigurations.my-host` on a Mac and `nixosConfigurations.my-host`
elsewhere. To pick one yourself, write it out, as in `.#nixosConfigurations.my-host`.

tack never switches or activates a system. For a flake it runs `nix build`, which adds the new system
to the Nix store and changes nothing else. It stops if `flake.lock` is out of date.

## Development

The Rust toolchain comes from [devenv](https://devenv.sh/getting-started/) (2.0 or later).

```sh
devenv shell       # enter the development shell
devenv test        # check that the toolchain works
scripts/check.sh   # run every check a pull request must pass
```

To load the shell automatically with [direnv](https://direnv.net), run `direnv allow` once.
