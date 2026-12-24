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
  grep -rnE "$@" src
  case $? in
    0) echo "$message (see CLAUDE.md)."; return 1 ;;
    1) return 0 ;;
    *) return 1 ;;
  esac
}

read_only() {
  local switch='"([^"]*/)?(sudo|nixos-rebuild|darwin-rebuild|home-manager|nix-env|activate)"|switch-to-configuration'
  local never='nix-collect-garbage|--delete-generations|--rollback|--switch-generation|"(gc|wipe-history)"'
  absent "Only src/apply.rs may change a system" --exclude=apply.rs "$switch" &&
    absent "tack must never roll back or garbage-collect a system" -e "$never"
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

# Builds from a copy, because Nix cannot open this repo's SHA-256 Git history, and a plain folder would
# take target/ into the store with it.
package() {
  local nix=(nix --extra-experimental-features "nix-command flakes")
  local copy status
  copy=$(mktemp -d) && copy=$(cd "$copy" && pwd -P) || return 1
  cp -R flake.nix flake.lock Cargo.toml Cargo.lock src "$copy" &&
    "${nix[@]}" flake check --no-update-lock-file --all-systems --no-build "path:$copy" &&
    "${nix[@]}" run --no-update-lock-file "path:$copy" -- --version
  status=$?
  rm -rf "$copy"
  return "$status"
}

check "format" cargo fmt --all --check
check "clippy" cargo clippy --all-targets --locked -- -D warnings
check "tests" cargo test --locked
check "read-only" read_only
check "package" package
check "workflows" workflows

if [ "${#failed[@]}" -gt 0 ]; then
  printf '\nFailed: %s\n' "$(IFS=,; echo "${failed[*]}")"
  exit 1
fi
printf '\nAll checks passed.\n'
