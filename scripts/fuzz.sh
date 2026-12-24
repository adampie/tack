#!/usr/bin/env bash
# Runs the property tests on many more made-up systems and files than scripts/check.sh does, and on
# new ones each time. It takes about fifteen minutes. Pass a number to multiply the work.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

times=${1:-1}
unset PROPTEST_RNG_SEED
status=0
PROPTEST_CASES=$((1000000 * times)) cargo test --locked --release --bin tack properties || status=1
PROPTEST_CASES=$((20000 * times)) cargo test --locked --release --test properties || status=1
exit "$status"
