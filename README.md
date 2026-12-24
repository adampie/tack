# tack

Shows what changes between two built NixOS or nix-darwin systems, laid out like an OpenTofu plan.

```sh
tack ./result          # compare the running system with a built one
tack ./old ./result    # compare two built systems
```

tack only reads. It never switches or activates a system. It cannot build a flake yet, so build the
system first.

## Development

The Rust toolchain comes from [devenv](https://devenv.sh/getting-started/) (2.0 or later).

```sh
devenv shell       # enter the development shell
devenv test        # check that the toolchain works
scripts/check.sh   # run every check a pull request must pass
```

To load the shell automatically with [direnv](https://direnv.net), run `direnv allow` once.
