#!/usr/bin/env bash
# Builds two versions of someone else's system, compares them with tack and checks the plan.
#
#   scripts/compare-public-config.sh <owner/repo> <host> <old commit> <new commit>
#
# This runs other people's code, so it needs a machine without anything of yours on it: a GitHub
# runner, or an isolated OrbStack machine (orb create --isolated --isolate-network nixos tack-test).
# It never switches to a system. The plan can hold parts of a stranger's config, so only counts are
# printed. To see the rest on your own machine, set TACK_SHOW_DETAILS=1.
set -euo pipefail

if [ $# -ne 4 ]; then
  sed -n '2,9s/^# \{0,1\}//p' "$0" >&2
  exit 2
fi
repo=$1 host=$2 old=$3 new=$4

if [ "${GITHUB_ACTIONS:-}" != true ]; then
  if [ "$(uname)" != Linux ] || [ -e /mnt/mac ] || [ "${TACK_THROWAWAY_MACHINE:-}" != 1 ]; then
    echo "This runs a stranger's code. Use a throwaway Linux machine that cannot see your files," >&2
    echo "such as an isolated OrbStack machine, and set TACK_THROWAWAY_MACHINE=1 there." >&2
    exit 1
  fi
fi
for commit in "$old" "$new"; do
  if ! [[ $commit =~ ^[0-9a-f]{40}$ ]]; then
    echo "$commit is not a full commit" >&2
    exit 2
  fi
done

export NIX_CONFIG="experimental-features = nix-command flakes
accept-flake-config = false"
if [ "$(nix config show sandbox)" != true ]; then
  echo "Nix must build in its sandbox. Set sandbox = true in /etc/nix/nix.conf." >&2
  exit 1
fi

cd "$(dirname "${BASH_SOURCE[0]}")/.."
cargo build --quiet --locked --release
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

case $(uname) in
  Darwin) systems=darwinConfigurations ;;
  *) systems=nixosConfigurations ;;
esac

# Shows that a long build is still going, without what it prints.
report_progress() {
  while sleep 120; do
    echo "$SECONDS seconds in: $(grep -c '^copying path' "$work/log") paths fetched," \
      "$(grep -c '^building ' "$work/log") builds started"
  done
}

# Prints Nix's own errors and not what the build printed.
build() {
  local commit=$1 link=$2
  echo "Building $repo at $commit"
  if ! nix build --no-update-lock-file --out-link "$link" \
    "github:$repo/$commit#$systems.\"$host\".config.system.build.toplevel" \
    </dev/null >/dev/null 2>"$work/log"; then
    grep -E '^ *error:' "$work/log" | cut -c1-300 | head -20 >&2
    echo "Cannot build $repo at $commit, so tack was not tested." >&2
    exit 1
  fi
}
report_progress &
progress=$!
trap 'kill "$progress" 2>/dev/null || true; rm -rf "$work"' EXIT
build "$old" "$work/old"
build "$new" "$work/new"
echo "Both are built after $SECONDS seconds."
kill "$progress"

compare() {
  local name=$1
  shift
  if ! target/release/tack plan "$@" </dev/null >"$work/$name" 2>"$work/$name.log"; then
    echo "tack failed." >&2
    [ -z "${TACK_SHOW_DETAILS:-}" ] || cat "$work/$name.log" >&2
    exit 1
  fi
}
# Twice, because the first run also waits for the disk.
TIMEFORMAT="tack took %R seconds, %U of them computing."
time compare plan "$work/old" "$work/new"
time compare plan "$work/old" "$work/new"
echo "The plan has $(wc -l <"$work/plan" | tr -d ' ') lines."
# Manuals and lists of options can swamp a plan. Their names come from NixOS and nix-darwin.
awk '/^      ~ "/ {name = $2} name ~ /manual|options|manpage/ {lines[name]++}
  END {for (name in lines) if (lines[name] > 100) print "  " lines[name] " of them are in " name}' "$work/plan"
compare back "$work/new" "$work/old"
compare same "$work/new" "$work/new"
compare flake "github:$repo/$old#$host" "github:$repo/$new#$host"
if ! cmp -s "$work/plan" "$work/flake"; then
  echo "The plan differs when tack builds the systems itself." >&2
  exit 1
fi

failed=0
check() {
  local name=$1 old=$2 new=$3
  TACK_PLAN="$work/$name" TACK_OLD=$(readlink -f "$old") TACK_NEW=$(readlink -f "$new") \
    cargo test --quiet --locked --test public_configs -- --ignored --nocapture || failed=1
}
check plan "$work/old" "$work/new"
check back "$work/new" "$work/old"
check same "$work/new" "$work/new"

gitleaks=$(nix build --no-link --print-out-paths --inputs-from . 'nixpkgs#gitleaks')
for name in plan back; do
  if ! "$gitleaks/bin/gitleaks" stdin --no-banner --log-level error --redact \
    --report-format json --report-path "$work/leaks" <"$work/$name" >/dev/null; then
    echo "The plan holds text that looks like a secret. Which kinds, and how often:" >&2
    grep -oE '"RuleID": *"[^"]*"' "$work/leaks" | sort | uniq -c >&2
    failed=1
  fi
done

if [ -n "${TACK_SHOW_DETAILS:-}" ]; then
  cat "$work/plan"
fi
exit "$failed"
