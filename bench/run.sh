#!/bin/sh
# run.sh — build CRAGE and run the OCI lifecycle benchmark harness (T023).
#
# This is measurement instrumentation only: it does not change runtime
# behavior. It prepares a reproducible bundle, runs `planning/bench_oci.sh`
# against the release binary, and retains the raw per-sample files.
#
# Usage:
#   sh bench/run.sh
#
# Environment (all optional):
#   N            samples per benchmark (default 100)
#   EXEC_CMD     command for the PERF-1 exec step; empty skips it
#                (default: empty — setns exec is EPERM unprivileged, B005)
#   LIST_SIZES   list-scaling container counts (default: "1 10 100")
#   BENCH_OUT    result directory (default bench/results/<UTC>)
#   VERBOSE      1 to dump raw samples to stderr
#
# crun 1.30.1 is the required baseline but cannot be built here (empty
# libocispec submodule, git prohibited); see ../../tasks/BLOCKERS.md#B009.

set -eu

here="$(cd "$(dirname "$0")" && pwd)"
crage_dir="$(cd "$here/.." && pwd)"
harness="$crage_dir/../planning/bench_oci.sh"

if [ ! -f "$harness" ]; then
  echo "run.sh: harness not found at '$harness'" >&2
  exit 1
fi

N="${N:-100}"
EXEC_CMD="${EXEC_CMD-}"
LIST_SIZES="${LIST_SIZES:-1 10 100}"
VERBOSE="${VERBOSE:-0}"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
BENCH_OUT="${BENCH_OUT:-$here/results/$stamp}"

# Build the release binary (static profile per Cargo.toml).
( cd "$crage_dir" && cargo build --release )

runtime="$crage_dir/target/release/crage"
bundle="${TMPDIR:-/tmp}/crage-bench-bundle.$$"
sh "$here/prepare_bundle.sh" "$bundle" >/dev/null

mkdir -p "$BENCH_OUT"
echo "runtime   : $runtime"
echo "bundle    : $bundle"
echo "bench out : $BENCH_OUT"
echo "N         : $N"
echo "exec cmd  : ${EXEC_CMD:-<skipped>}"
echo "list sizes: $LIST_SIZES"
echo "---"

RUNTIME="$runtime" BUNDLE="$bundle" N="$N" EXEC_CMD="$EXEC_CMD" \
  LIST_SIZES="$LIST_SIZES" BENCH_OUT="$BENCH_OUT" VERBOSE="$VERBOSE" \
  sh "$harness" | tee "$BENCH_OUT/results.tsv"

rm -rf "$bundle"
echo "---"
echo "raw samples and results.tsv retained in $BENCH_OUT"
