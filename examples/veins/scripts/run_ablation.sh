#!/bin/bash
# Run ablation study: 30 seeds x 9 configs = 270 runs.
# Usage: cd examples/veins && bash scripts/run_ablation.sh [NRUNS]
set -euo pipefail

RUNS="${1:-30}"
LAUNCHD="hitec_50v.launchd.xml"
LAUNCHD_BAK="${LAUNCHD}.bak"

CONFIGS=(
    Reviewer2
    Ablation-NoFreq
    Ablation-NoTimestamp
    Ablation-NoReplay
    Ablation-NoGeo
    Ablation-NoPhysics
    Ablation-NoML
    Ablation-NoBehavior
    Ablation-CryptoOnly
)

cp "$LAUNCHD" "$LAUNCHD_BAK"

total=$((RUNS * ${#CONFIGS[@]}))
done_count=0

for cfg in "${CONFIGS[@]}"; do
    echo "=== Config: $cfg ==="
    for i in $(seq 0 $((RUNS - 1))); do
        done_count=$((done_count + 1))
        echo "  Run $i/$RUNS  (overall $done_count/$total)"

        sed "s/<seed value=\"[0-9]*\"/<seed value=\"$i\"/" "$LAUNCHD_BAK" > "$LAUNCHD"

        python3 ../../bin/veins_launchd -vv -k &
        LAUNCHD_PID=$!
        sleep 2

        ../../bin/veins_run -f omnetpp.ini -u Cmdenv -c "$cfg" -r "$i" || {
            echo "  WARN: $cfg run $i failed" >&2
        }

        kill $LAUNCHD_PID 2>/dev/null || true
        wait $LAUNCHD_PID 2>/dev/null || true
    done
done

mv "$LAUNCHD_BAK" "$LAUNCHD"
echo "=== Ablation study complete: $total runs ==="
echo "Next: python3 scripts/generate_roc.py results/r2_run*_rsu*.db"
