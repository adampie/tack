#!/usr/bin/env bash
set -uo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

failed=()

check() {
  local name=$1
  shift
  printf '\n== %s\n' "$name"
  "$@" || failed+=("$name")
}

# Prints what matches, and fails if anything does or if grep itself fails.
absent() {
  local message=$1
  shift
  grep -rnE "$@"
  case $? in
    0) echo "$message (see CLAUDE.md)."; return 1 ;;
    1) return 0 ;;
    *) return 1 ;;
  esac
}

read_only() {
  local switch='"([^"]*/)?(sudo|nixos-rebuild|darwin-rebuild|home-manager|nix-env|activate)"|switch-to-configuration'
  local never='nix-collect-garbage|--delete-generations|--rollback|--switch-generation|"(gc|wipe-history)"'
  local brew='"(install|reinstall|upgrade|uninstall|untap|update|autoremove|link|unlink|pin|unpin|trust|get|purchase|lucky|signout|reset|--accurate|--force|--force-cleanup|--zap|--install|--greedy|-g|-f)"'
  # settings.rs reads the script that activates a system, so it has these names in it.
  absent "Only src/apply.rs may change a system" --exclude={apply,settings}.rs "$switch" src &&
    absent "tack must never roll back or garbage-collect a system" -e "$never" src &&
    absent "src/homebrew/settings.rs may only read files" 'process|Command::' src/homebrew/settings.rs &&
    absent "A plan must never change Homebrew" "$brew" src/homebrew.rs
}

fuzz_clippy() {
  RUSTFLAGS="--cfg fuzzing" cargo clippy --manifest-path fuzz/Cargo.toml --locked -- -D warnings
}

workflows() {
  local zizmor_version="1.33.1"
  local args=(--persona=auditor)
  [ "${GITHUB_ACTIONS:-}" = true ] || args+=(--offline)
  if command -v uvx >/dev/null; then
    uvx "zizmor@$zizmor_version" "${args[@]}" .
  elif command -v pipx >/dev/null; then
    pipx run "zizmor==$zizmor_version" "${args[@]}" .
  else
    zizmor "${args[@]}" .
  fi
}

package() {
  local nix=(nix --extra-experimental-features "nix-command flakes")
  "${nix[@]}" flake check --no-update-lock-file --all-systems --no-build &&
    "${nix[@]}" run --no-update-lock-file . -- --version
}

check "format" cargo fmt --all --check
check "clippy" cargo clippy --all-targets --locked -- -D warnings
check "fuzz clippy" fuzz_clippy
# The property tests make up the same cases every time here, so a pull request cannot fail by chance.
# scripts/fuzz.sh tries new ones.
check "tests" env PROPTEST_RNG_SEED=1 cargo test --locked
check "read-only" read_only
check "package" package
check "workflows" workflows

if [ "${#failed[@]}" -gt 0 ]; then
  printf '\nFailed: %s\n' "$(IFS=,; echo "${failed[*]}")"
  exit 1
fi
printf '\nAll checks passed.\n'
