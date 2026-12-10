#!/usr/bin/env bash
# ============================================================
# run_baseline_sweep.sh — WP2.3 sweep driver.
#
# Iterates the three comparative-baseline IDS configs:
#   Baseline-PhysicsOnly       — only Layer 6 physics veto
#   Baseline-SingleThreshold   — only Mahal at ~3-sigma tau=9
#   Baseline-MahalOnly         — only Mahal at paper tau=200
# plus the full pipeline (Reviewer2) as the reference curve.
#
# Output feeds figures/roc_baselines.pdf via generate_figures.py.
# ============================================================
set -euo pipefail

VEINS_EX_DIR="${VEINS_EX_DIR:-$HOME/veins/examples/veins}"
RESULTS_DIR="${RESULTS_DIR:-$VEINS_EX_DIR/results}"
SEEDS="${SEEDS:-30}"
SIM_LIMIT="${SIM_LIMIT:-1800s}"

CONFIGS=(
    "Reviewer2"
    "Baseline-PhysicsOnly"
    "Baseline-SingleThreshold"
    "Baseline-MahalOnly"
)

mkdir -p "$RESULTS_DIR"

cd "$VEINS_EX_DIR"
for cfg in "${CONFIGS[@]}"; do
    echo "[baseline-sweep] running $cfg ($SEEDS seeds, $SIM_LIMIT each)"
    for ((r = 0; r < SEEDS; r++)); do
        ./run -u Cmdenv -c "$cfg" -r "$r" \
              --sim-time-limit="$SIM_LIMIT" \
              > "$RESULTS_DIR/${cfg}_run${r}.log" 2>&1 \
              || echo "  WARN: seed $r failed (see ${cfg}_run${r}.log)"
    done
done

echo "[baseline-sweep] done.  Results under $RESULTS_DIR/"
