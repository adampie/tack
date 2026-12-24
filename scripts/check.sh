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

read_only() {
  local pattern='Command::new\("([^"]*/)?(nixos-rebuild|darwin-rebuild|home-manager|nix-collect-garbage|nix-env)"|switch-to-configuration'
  grep -rnE "$pattern" src
  case $? in
    0) echo "tack must never change a system (see CLAUDE.md)."; return 1 ;;
    1) return 0 ;;
    *) return 1 ;;
  esac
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

check "format" cargo fmt --all --check
check "clippy" cargo clippy --all-targets --locked -- -D warnings
check "tests" cargo test --locked
check "read-only" read_only
check "workflows" workflows

if [ "${#failed[@]}" -gt 0 ]; then
  printf '\nFailed: %s\n' "$(IFS=,; echo "${failed[*]}")"
  exit 1
fi
printf '\nAll checks passed.\n'
