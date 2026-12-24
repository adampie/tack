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
  { brew list --versions --formula; brew list --versions --cask; brew tap; } | sort
}

# Everything Homebrew keeps, except the caches that make it start faster.
state() {
  mkdir -p "$(brew --repository)/Library/Taps"
  find "$prefix/Cellar" "$prefix/Caskroom" "$(brew --repository)/Library/Taps" \
    "$(brew --cache)" -not -path '*/bootsnap/*' -not -name '*_names.txt' -not -name '*_aliases.txt' \
    -type f -exec ls -ln {} + | sort
}

# Writes what nix-darwin puts in the script that activates a system.
write_activate() {
  cat >"$work/activate" <<EOF
echo >&2 "Homebrew bundle..."
  PATH="$prefix/bin:\$PATH" sudo --preserve-env=PATH --user=$(id -un) --set-home env HOMEBREW_NO_AUTO_UPDATE=1 brew bundle --file='$1' $2
EOF
}

plan() {
  if [ -n "${TACK_TEST:-}" ]; then
    TACK_REAL_ACTIVATE=$work/activate "$TACK_TEST" the_real_homebrew --ignored --nocapture
  else
    TACK_REAL_ACTIVATE=$work/activate cargo test --quiet --locked the_real_homebrew -- --ignored --nocapture
  fi
}

# Makes an installed package look like an older version, so that there is something to upgrade.
age_formula() {
  local rack="$prefix/Cellar/$1" version
  version=$(brew list --versions "$1" | awk '{ print $NF }')
  brew unlink --quiet "$1" >/dev/null
  mv "$rack/$version" "$rack/0.0.1"
  brew link --quiet --overwrite "$1" >/dev/null
}

age_cask() {
  local room="$prefix/Caskroom/$1" version
  version=$(brew list --versions --cask "$1" | awk '{ print $NF }')
  mv "$room/$version" "$room/0.0.1"
  mv "$room/.metadata/$version" "$room/.metadata/0.0.1"
}

# These machines have no Apple account, so they cannot install apps. This only checks what the plan says
# about a new app, and about one that Spotlight has not indexed.
compare_apps() {
  local id=441258766 name=Magnet version fake=/Applications/Tack\ test.app/Contents/_MASReceipt
  brew install --quiet mas </dev/null
  echo "mas \"$name\", id: $id" >"$work/apps"
  write_activate "$work/apps" ""
  version=$(curl -fsS "https://itunes.apple.com/lookup?id=$id&entity=desktopSoftware&country=us" |
    python3 -c 'import json, sys; print(json.load(sys.stdin)["results"][0]["version"])')
  sudo mkdir -p "$fake"
  echo receipt | sudo tee "$fake/receipt" >/dev/null
  echo "== Plan with an app, and what Homebrew says about it"
  time plan | tee "$work/plan"
  sudo rm -r "/Applications/Tack test.app"
  brew bundle check --verbose --file="$work/apps" </dev/null 2>&1 | tee "$work/check" || true
  grep -qF "+ \"$name\" = \"$version\"" "$work/plan"
  grep -qE "Spotlight has not indexed .*Tack test" "$work/plan"
  grep -qF "App $name needs to be installed" "$work/check"
}
if [ "$(uname)" = Darwin ]; then
  compare_apps
fi

# Keep most of what is there, upgrade a formula and a cask, remove a formula with what only that
# needs, and add a formula.
brew install --quiet jq yq pcre2 font-hack-nerd-font font-fira-code </dev/null
age_formula yq
age_formula oniguruma
age_cask font-hack-nerd-font
brew bundle dump --file="$work/dump"
{
  grep -E '^(tap|brew|cask) ' "$work/dump" | grep -vE '^(brew "(jq|wget)"|cask "(font-|firefox"))'
  echo 'brew "ripgrep-all", trusted: true'
  echo 'cask "font-hack-nerd-font", greedy: true, trusted: true'
  # The app is newer than this record says, so Homebrew leaves it alone.
  if grep -q '^cask "firefox"' "$work/dump"; then
    age_cask firefox
    echo 'cask "firefox", greedy: true'
  fi
} >"$work/Brewfile"
echo "== Brewfile"
cat "$work/Brewfile"

flags="--force-cleanup"
write_activate "$work/Brewfile" "$flags"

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
