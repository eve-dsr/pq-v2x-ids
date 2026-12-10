#!/usr/bin/env bash
# ============================================================
# run_alpha_sweep.sh — WP3 path-loss exponent sweep driver.
#
# Iterates SimplePathlossModel.alpha across the WINNER+/3GPP
# urban band 2.0..3.3 (5 points).  Each AlphaXX config swaps
# the analogueModels XML file; the realistic stack
# (TwoRayInterference + Nakagami m=3) is constant.
#
# Output feeds figures/propagation_pdr.pdf.
# ============================================================
set -euo pipefail

VEINS_EX_DIR="${VEINS_EX_DIR:-$HOME/veins/examples/veins}"
RESULTS_DIR="${RESULTS_DIR:-$VEINS_EX_DIR/results}"
SEEDS="${SEEDS:-30}"
SIM_LIMIT="${SIM_LIMIT:-1800s}"

CONFIGS=(
    "Alpha20"
    "Alpha25"
    "Alpha28"
    "Alpha30"
    "Alpha33"
)

mkdir -p "$RESULTS_DIR"

cd "$VEINS_EX_DIR"
for cfg in "${CONFIGS[@]}"; do
    echo "[alpha-sweep] running $cfg ($SEEDS seeds, $SIM_LIMIT each)"
    for ((r = 0; r < SEEDS; r++)); do
        ./run -u Cmdenv -c "$cfg" -r "$r" \
              --sim-time-limit="$SIM_LIMIT" \
              > "$RESULTS_DIR/${cfg}_run${r}.log" 2>&1 \
              || echo "  WARN: seed $r failed (see ${cfg}_run${r}.log)"
    done
done

echo "[alpha-sweep] done.  Results under $RESULTS_DIR/"
