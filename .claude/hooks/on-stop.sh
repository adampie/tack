#!/usr/bin/env bash

[ "${CLAUDE_CODE_REMOTE:-}" = "true" ] || exit 0

if ! cd "$CLAUDE_PROJECT_DIR"; then
  echo "Cannot open the project folder: $CLAUDE_PROJECT_DIR" >&2
  echo "Checks did not run"
  exit 2
fi

log=/tmp/tack-check.log
tries=/tmp/tack-check.tries

if bash scripts/check.sh >"$log" 2>&1 </dev/null; then
  rm -f "$tries"
  exit 0
fi

echo try >>"$tries"
if [ "$(wc -l <"$tries")" -gt 3 ]; then
  rm -f "$tries"
  echo '{"systemMessage": "scripts/check.sh is still failing after three tries, so Claude stopped with failing checks."}'
  exit 0
fi

{
  echo "scripts/check.sh failed:"
  tail -n 80 "$log" | tail -c 8000
  echo "If a check is wrong or something is out of reach, do not work around it. Say what is blocking."
} >&2
echo "Checks failed"
exit 2
