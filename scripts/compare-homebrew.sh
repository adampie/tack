#!/usr/bin/env bash
# Checks the Homebrew part of a plan against what Homebrew then really does. This installs, upgrades
# and removes Homebrew packages, so it runs only on GitHub's own machines (the "Homebrew" workflow).
set -euo pipefail

if [ "${RUNNER_ENVIRONMENT:-}" != github-hosted ]; then
  echo "This changes the Homebrew packages of the machine it runs on, so run it only on GitHub." >&2
  exit 1
fi

cd "$(dirname "${BASH_SOURCE[0]}")/.."
work=$(mktemp -d)
prefix=$(brew --prefix)
export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_ENV_HINTS=1 HOMEBREW_NO_INSTALL_CLEANUP=1

versions() {
  mkdir -p "$prefix/Caskroom"
  { brew list --versions --formula; brew list --versions --cask; brew tap; } | sort
}

# Everything Homebrew keeps, except the caches that make it start faster.
state() {
  mkdir -p "$prefix/Caskroom" "$(brew --repository)/Library/Taps"
  find "$prefix/Cellar" "$prefix/Caskroom" "$(brew --repository)/Library/Taps" \
    "$(brew --cache)" -not -path '*/bootsnap/*' -not -name '*_names.txt' -not -name '*_aliases.txt' \
    -type f -exec ls -ln {} + | sort
}

plan() {
  if [ -n "${TACK_TEST:-}" ]; then
    TACK_REAL_ACTIVATE=$work/activate "$TACK_TEST" the_real_homebrew --ignored --nocapture
  else
    TACK_REAL_ACTIVATE=$work/activate cargo test --quiet --locked the_real_homebrew -- --ignored --nocapture
  fi
}

# Keep most of what is there, upgrade a few packages, drop the other outdated ones, and add two.
brew install --quiet mas || true
brew outdated --quiet --formula >"$work/outdated"
head -n 3 "$work/outdated" >"$work/upgraded"
brew bundle dump --file="$work/dump" --no-vscode 2>/dev/null || brew bundle dump --file="$work/dump"
{
  while IFS= read -r line; do
    name=$(printf '%s' "$line" | cut -d'"' -f2)
    case $line in
      tap* | cask*) printf '%s\n' "$line" ;;
      brew*) grep -qxF "$name" "$work/outdated" || printf '%s\n' "$line" ;;
    esac
  done <"$work/dump"
  sed 's/.*/brew "&", trusted: true/' "$work/upgraded"
  echo 'brew "ripgrep-all", trusted: true'
  echo 'cask "font-hack-nerd-font", greedy: true, trusted: true'
} >"$work/Brewfile"
echo "== Brewfile"
cat "$work/Brewfile"

flags="--force-cleanup"
cat >"$work/activate" <<EOF
echo >&2 "Homebrew bundle..."
  PATH="$prefix/bin:\$PATH" sudo --preserve-env=PATH --user=$(id -un) --set-home env HOMEBREW_NO_AUTO_UPDATE=1 brew bundle --file='$work/Brewfile' $flags
EOF

versions >"$work/before"
state >"$work/state-before"
echo "== Plan"
time plan | tee "$work/plan"
state >"$work/state-after"
echo "== What the plan changed on disk, which must be nothing"
diff "$work/state-before" "$work/state-after"

echo "== Apply"
brew bundle --file="$work/Brewfile" $flags </dev/null 2>&1 | tail -n 40
versions >"$work/after"

echo "== Compare"
python3 - "$work" <<'EOF'
import re, sys

work = sys.argv[1]


def read(name):
    packages = {}
    for line in open(f"{work}/{name}"):
        package, *versions = line.split()
        packages[package.split("/")[-1] if versions else package] = versions[-1:] or ["tap"]
    return packages


before, after = read("before"), read("after")
real = {
    name: (before.get(name, [None])[0], after.get(name, [None])[0])
    for name in before.keys() | after.keys()
    if before.get(name) != after.get(name)
}
planned, possible = {}, set()
for line in open(f"{work}/plan"):
    match = re.match(r'      ([-+~]) "([^"]+)"\s+= (.*)', line)
    if not match:
        continue
    symbol, name, value = match.groups()
    if "(tap)" not in value:
        name = name.split("/")[-1]
    versions = re.findall(r'"([^"]*)"|\((tap)\)', value.split(" # ")[0])
    versions = ["".join(version) for version in versions]
    planned[name] = {
        "+": lambda: (None, versions[-1]),
        "-": lambda: (versions[0], None),
        "~": lambda: (versions[0], versions[-1]),
    }[symbol]()
    if "only if" in value:
        possible.add(name)

wrong = 0
for name in sorted(real.keys() | planned.keys()):
    if real.get(name) == planned.get(name):
        continue
    if name in possible and name not in real:
        print(f"possible, and did not happen: {name} {planned[name]}")
        continue
    wrong += 1
    print(f"WRONG {name}: planned {planned.get(name)}, really {real.get(name)}")
print(f"{len(real)} real changes, {len(planned)} planned, {wrong} wrong")
sys.exit(wrong > 0)
EOF

echo "== A plan after applying, which must have no changes"
plan | tee "$work/plan"
grep -q "^No changes" "$work/plan"
