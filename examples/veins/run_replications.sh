#!/bin/bash
# Run 30 replications of the Reviewer2 configuration (statistical significance).
# Each run gets a unique SUMO seed matching the OMNeT++ repetition index.
#
# Usage: cd examples/veins && bash run_replications.sh [NRUNS]
set -euo pipefail

RUNS="${1:-30}"
LAUNCHD="hitec_50v.launchd.xml"
LAUNCHD_BAK="${LAUNCHD}.bak"

# Save original
cp "$LAUNCHD" "$LAUNCHD_BAK"

for i in $(seq 0 $((RUNS - 1))); do
    echo "=== Replication $i / $RUNS ==="

    # Patch SUMO seed to match OMNeT++ repetition
    sed "s/<seed value=\"[0-9]*\"/<seed value=\"$i\"/" "$LAUNCHD_BAK" > "$LAUNCHD"

    # Launch SUMO daemon
    python3 ../../bin/veins_launchd -vv -k &
    LAUNCHD_PID=$!
    sleep 2

    # Run OMNeT++ with Reviewer2 config, specific repetition
    ../../bin/veins_run -f omnetpp.ini -u Cmdenv -c Reviewer2 -r $i || {
        echo "WARN: run $i failed, continuing" >&2
    }

    # Kill SUMO daemon
    kill $LAUNCHD_PID 2>/dev/null || true
    wait $LAUNCHD_PID 2>/dev/null || true
done

# Restore original
mv "$LAUNCHD_BAK" "$LAUNCHD"
echo "=== All $RUNS replications complete ==="
echo "Next: python3 scripts/generate_roc.py results/r2_run*_rsu*.db"
