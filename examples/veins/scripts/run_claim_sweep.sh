#!/usr/bin/env bash
# ────────────────────────────────────────────────────────────────
# R2-SWEEP: attacker-difficulty sweep for honest ROC curve.
#
# Sweeps the attacker's `claimedSpeed` range across 5 values that
# increasingly approach the L5 geographic-check threshold
# (0.5 × mean-road-speed ≈ 7.5 m/s at 15 m/s cruise), and runs the
# full 300 s General config at each point.  The resulting per-point
# telemetry dumps drive scripts/generate_multi_roc.py to produce a
# single ROC figure whose curves bend progressively as the attacker
# becomes harder to distinguish from benign traffic.
#
# Usage:  bash run_claim_sweep.sh
# Output: results/claim_sweep/<speed>/  per-run DBs + scores_labels.csv
#         results/claim_sweep/combined_rocs.pdf  plot
# ────────────────────────────────────────────────────────────────
set -euo pipefail

CONFIG_H=/home/sandeep/veins/src/veins/modules/application/ioav/IdsConfig.h
SIM_DIR=/home/sandeep/veins/examples/veins
VEINS_SRC=/home/sandeep/veins/src
OUTBASE=$SIM_DIR/results/claim_sweep

mkdir -p "$OUTBASE"

# Sweep points. 3.0 is the baseline "blatant" attacker. The L5 geo-check
# threshold is 0.5 × 15 = 7.5 m/s; 7.0 is just inside it, 9.0 / 12.0
# are above it and force reliance on ML + behaviour layers alone.
SPEEDS=(3.0 5.0 7.0 9.0 12.0)

# Save original header so the sweep never leaves the tree patched.
BACKUP=$(mktemp)
cp "$CONFIG_H" "$BACKUP"
trap 'cp "$BACKUP" "$CONFIG_H"; cd "$VEINS_SRC" && make -j4 MODE=release >/dev/null 2>&1; rm -f "$BACKUP"; echo "[sweep] restored original IdsConfig.h"' EXIT

for S in "${SPEEDS[@]}"; do
    echo ""
    echo "════════════════════════════════════════════════════════════"
    echo "  Sweep point: claimedSpeed = $S m/s"
    echo "════════════════════════════════════════════════════════════"
    OUTDIR="$OUTBASE/$S"
    mkdir -p "$OUTDIR"

    # 1. Patch IdsConfig.h: set LO = HI = $S (constant claim)
    cp "$BACKUP" "$CONFIG_H"
    sed -i "s/^inline constexpr double ATK_FAKE_SPEED_LO_MPS = .*/inline constexpr double ATK_FAKE_SPEED_LO_MPS = $S;/" "$CONFIG_H"
    sed -i "s/^inline constexpr double ATK_FAKE_SPEED_HI_MPS = .*/inline constexpr double ATK_FAKE_SPEED_HI_MPS = $S;/" "$CONFIG_H"
    grep ATK_FAKE_SPEED "$CONFIG_H"

    # 2. Rebuild
    cd "$VEINS_SRC"
    make -j4 MODE=release 2>&1 | tail -3

    # 3. Clean DB state and run
    cd "$SIM_DIR"
    rm -f results/secure_rsu*.db
    timeout 500 ./run -u Cmdenv -c General > "$OUTDIR/sim.log" 2>&1
    echo "  sim done."

    # 4. Extract (score, label) pairs from every per-RSU DB
    python3 <<PY
import sqlite3, glob, csv, os
out = '$OUTDIR/scores_labels.csv'
with open(out, 'w', newline='') as f:
    w = csv.writer(f)
    w.writerow(['mahalScore', 'isGroundTruthAttack', 'speed', 'vehicleId'])
    n_attack = n_benign = 0
    for db in sorted(glob.glob('results/secure_rsu*.db')):
        conn = sqlite3.connect(db)
        for score, gt, speed, vid in conn.execute(
            "SELECT mahalScore, isGroundTruthAttack, speed, vehicleId "
            "FROM telemetry WHERE mahalScore >= 0"):
            w.writerow([score, gt, speed, vid])
            if gt == 1: n_attack += 1
            else:       n_benign += 1
        conn.close()
    print(f'  scored rows: {n_attack} attack, {n_benign} benign')
PY

    # 5. Archive a single RSU DB for evidence
    cp results/secure_rsu10_core.db "$OUTDIR/" 2>/dev/null || true
done

echo ""
echo "════════════════════════════════════════════════════════════"
echo "  sweep complete — data under $OUTBASE"
echo "════════════════════════════════════════════════════════════"
ls -la "$OUTBASE"/*/scores_labels.csv
