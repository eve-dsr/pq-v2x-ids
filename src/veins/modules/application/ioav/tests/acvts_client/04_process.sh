#!/usr/bin/env bash
# Run the ACVP harness over every downloaded request.
# Produces <vsId>.rsp.json next to each <vsId>.req.json.

set -euo pipefail
source "$(dirname "$0")/common.sh"

: "${ACVTS_HARNESS:=$(cd "$(dirname "$0")/.." && pwd)/bin/ioav_acvp}"
[[ -x "$ACVTS_HARNESS" ]] || {
    echo "ERROR: harness not found at $ACVTS_HARNESS — did you run 'make build-acvp'?" >&2
    exit 1
}

shopt -s nullglob
count=0
for req in "$ACVTS_STATE_DIR/vectors"/*.req.json; do
    rsp="${req%.req.json}.rsp.json"
    echo "→ $(basename "$req")"
    "$ACVTS_HARNESS" auto "$req" "$rsp"
    # NOTE: plain `((count++))` returns exit-1 when count is 0 (post-
    # increment returns the pre-value), which `set -e` then treats as
    # a fatal error — aborting the loop after the very first vector
    # set. Use the assignment form instead.
    count=$((count + 1))
done

echo "OK: $count response file(s) produced"
