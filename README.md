# tack

See what will change on your NixOS or nix-darwin machine before you switch to it. tack compares the
system you are running with the one in your flake, and shows the result like an OpenTofu plan.

![A plan for a demo NixOS system, with packages and config files added, changed and removed](docs/plan.png)

## Try it

From the folder with your flake:

```sh
nix run github:adampie/tack -- plan
```

This builds the new system and shows the plan. It does not switch to it.

## Install

Add tack to your flake's inputs:

```nix
inputs.tack.url = "github:adampie/tack";
```

Then add it to your packages, in a module that can see `inputs`:

```nix
environment.systemPackages = [
  inputs.tack.packages.${pkgs.stdenv.hostPlatform.system}.default
];
```

tack runs on Apple silicon Macs, and on Linux with an x86-64 or ARM processor.

## Use it

| Command | What it does |
| --- | --- |
| `tack update` | Updates every input in this folder's `flake.lock` |
| `tack plan` | Compares the running system with the one in this folder's flake |
| `tack apply` | Shows the same plan, then asks before switching to it |
| `tack plan .#my-host` | Compares with the system you name. `tack apply .#my-host` works too |
| `tack plan ./result` | Compares the running system with one you have already built |
| `tack plan ./old ./new` | Compares any two systems |

A typical update is `tack update`, then `tack plan` to see what it brings, then `tack apply`.

If you don't name a system, tack looks for one with your machine's host name, as `nixos-rebuild` and
`darwin-rebuild` do.

`tack apply` is the only command that changes your running system. It switches only if you type
`yes`, and may ask for your password.

**On a Mac**, switching can also install, upgrade or remove Homebrew packages, if nix-darwin manages them.
The plan shows those too. Making a plan never changes or updates Homebrew, so if your settings let Homebrew
update itself when you switch, it can install newer versions than the plan shows. The plan says when that
can happen, and when it could not check something.

**On NixOS**, `tack apply` cannot switch to a 25.11 system, because that release has no way to switch to
one that is already built. Comparing still works.

Two things to know about flakes:

- `.#my-host` means a NixOS system on Linux and a nix-darwin system on a Mac. To name the other kind,
  write it out, as in `.#nixosConfigurations.my-host`.
- tack stops if `flake.lock` is out of date, so run `nix flake lock` first.

## Reading a plan

`+` is added, `-` is removed and `~` is changed. Anything that stayed the same is counted, not listed. So
are packages that were built again at the same version, because one update can rebuild hundreds. The same
goes for files where only the paths of packages changed, and the folders of links that make up a profile,
such as `system-path`, when the changes listed above explain them. Font cache files that were added or
removed are counted too, because their names are only hashes. The last line counts the changes that are
listed, and the system itself. A package or folder counts once, however many of its files changed.

| In the plan | What you see |
| --- | --- |
| Packages | Which were added or removed, and version changes |
| User packages | The same for packages from Home Manager and `users.users`, for all users together |
| Services | Which systemd units and launchd jobs were added, removed or turned off, and the lines that changed in them and their scripts |
| User services | The same for what runs when someone logs in, such as launch agents and Home Manager's services, for all users together |
| Dependencies | The same for everything else the system needs, such as libraries |
| Config files and scripts | The lines that changed |
| Rebuilds | How many packages were built again at the same version |
| Homebrew | Which taps, formulae, casks and Mac App Store apps are added, removed or upgraded, when you compare with the running system |

**Check a plan before you share it.** tack shows every changed line as it is, including passwords and
tokens if your configuration holds any. Files that Nix builds can be read by anyone on the machine, so
keep secrets out of them, for example with [sops-nix](https://github.com/Mic92/sops-nix) or
[agenix](https://github.com/ryantm/agenix).

## Not in the plan yet

- **The contents of new and removed files**, which are only named today
- **What changed in the manuals** of NixOS, nix-darwin and Home Manager, which are only counted
- **The names of rebuilt packages**, which are only counted
- **What changed inside a package** that was rebuilt at the same version, or in a service that comes with a package
- **Homebrew's own changes to its services and links**
- **VS Code extensions, Go packages and Cargo crates** that Homebrew installs, which are only mentioned
- **Which option** in your configuration caused a change

## Working on tack

Install [devenv](https://devenv.sh/getting-started/) 2.0 or later, then:

```sh
devenv shell       # get the Rust toolchain
scripts/check.sh   # run every check a pull request must pass
```

If you use [direnv](https://direnv.net), `direnv allow` loads the toolchain for you.

## License

[MIT](LICENSE)
