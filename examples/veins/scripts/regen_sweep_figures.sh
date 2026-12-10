#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# Post-claim-sweep figure regeneration. Run AFTER run_claim_sweep.sh finishes
# (attacker restored to the U(3.0,3.5) baseline, binary rebuilt). Regenerates,
# from the fresh sweep data + one baseline General run:
#   mahalanobis_scatter.pdf   (from claim_sweep/3.0/scores_labels.csv)
#   claim_sweep.pdf           (from all 5 sweep points; = combined_rocs.pdf)
#   roc_curve.pdf             (from a fresh baseline General run's DBs)
#   confusion_matrix.pdf      (same run)
# Copies every figure into BOTH results/figures/ and ~/paper/figures/.
# ---------------------------------------------------------------------------
set -uo pipefail
SIM=/home/sandeep/veins/examples/veins
RESF=$SIM/results/figures
PAPER=$HOME/paper/figures
cd "$SIM"

echo "############ 1/4  mahalanobis_scatter (fresh 3.0 score dump) ############"
python3 scripts/generate_mahal_figure.py 2>&1 | grep -v "Axes3D\|warnings.warn"

echo "############ 2/4  claim_sweep (fresh 5-point sweep) ############"
python3 scripts/generate_multi_roc.py 2>&1 | grep -v "Axes3D\|warnings.warn"
cp results/claim_sweep/combined_rocs.pdf "$RESF/claim_sweep.pdf"
cp results/claim_sweep/combined_rocs.pdf "$PAPER/claim_sweep.pdf"
echo "copied combined_rocs.pdf -> claim_sweep.pdf (both figure dirs)"

echo "############ 3/4  baseline General run for roc_curve + confusion ############"
grep ATK_FAKE_SPEED /home/sandeep/veins/src/veins/modules/application/ioav/IdsConfig.h
rm -f results/secure_rsu*.db
timeout 600 ./run -u Cmdenv -c General > results/regen_roc_baseline.log 2>&1
echo "  baseline sim exit=$?  (rows below)"
ls results/secure_rsu*.db 2>/dev/null | wc -l | xargs echo "  per-RSU DBs:"

echo "############ 4/4  roc_curve + confusion_matrix ############"
python3 scripts/generate_roc.py results/secure_rsu*.db 2>&1 | grep -v "Axes3D\|warnings.warn"
for f in roc_curve.pdf confusion_matrix.pdf; do
    [ -f "results/$f" ] && cp "results/$f" "$RESF/$f" && cp "results/$f" "$PAPER/$f" && echo "copied $f -> both figure dirs"
done

echo "############ DONE — confusion / metrics ############"
cat results/ids_metrics.csv 2>/dev/null
echo ""
echo "=== fresh claim_sweep table (sweep_summary.csv) ==="
cat results/claim_sweep/sweep_summary.csv
