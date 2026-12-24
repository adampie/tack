#!/usr/bin/env bash
# Fuzzes one part of tack, guided by which code each input reaches: documents (masking), text (odd
# files), references (store paths in files) or systems (whole plans). It stops at the first failure.
# Usage: scripts/fuzz-guided.sh <target> [seconds] [seed] [processes]
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

export TACK_FUZZ=$1
seconds=${2:-60}
seed=${3:-0}
processes=${4:-1}

# What cargo-fuzz sets, without the parts that need a nightly Rust.
host=$(rustc -vV | sed -n 's/^host: //p')
flags="--cfg fuzzing -Cpasses=sancov-module -Ccodegen-units=1"
for flag in level=4 inline-8bit-counters pc-table trace-compares; do
  flags+=" -Cllvm-args=-sanitizer-coverage-$flag"
done
RUSTFLAGS=$flags cargo build --release --locked --manifest-path fuzz/Cargo.toml --target "$host"

mkdir -p "fuzz/corpus/$TACK_FUZZ" fuzz/failures
"fuzz/target/$host/release/fuzz" "fuzz/corpus/$TACK_FUZZ" \
  -dict=fuzz/words.dict -max_total_time="$seconds" -seed="$seed" -fork="$processes" \
  -max_len=1500 -timeout=10 -artifact_prefix=fuzz/failures/
