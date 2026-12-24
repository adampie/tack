#!/usr/bin/env bash
set -uo pipefail

owners="$(dirname "${BASH_SOURCE[0]}")/../.github/CODEOWNERS"
mapfile -t paths < <(awk 'NF && $1 !~ /^#/ { sub(/^\//, "", $1); print $1 }' "$owners")
mapfile -t files

if [ "${#paths[@]}" -eq 0 ] || [ "${#files[@]}" -eq 0 ]; then
  echo "Found no protected paths or no changed files, so this check cannot tell." >&2
  exit 1
fi

found=()
for file in "${files[@]}"; do
  for path in "${paths[@]}"; do
    if [ "$file" = "$path" ] || { [[ $path == */ ]] && [[ $file == "$path"* ]]; }; then
      found+=("$file")
      break
    fi
  done
done

if [ "${#found[@]}" -gt 0 ]; then
  echo "These files decide what the checks prove, so Adam merges this PR by hand:"
  printf '  %s\n' "${found[@]}"
  exit 1
fi
echo "No protected files changed."
