#!/bin/bash
# Layer ablation + single-layer baseline batch.
# These configs measure DETECTION/FPR only (not CPU), so co-running is fine and
# much faster than sequential. Run AFTER the sequential scalability batch completes
# so it does not contaminate its process-CPU readings.
#   Ab20-Full is NOT run here — identical to Scale20 (reused from the scalability
#   batch), same binary.
set -u
cd /home/sandeep/veins/examples/veins
SEEDS=20
CFGS=(Ab20-NoGeo Ab20-NoL6 Ab20-CryptoOnly Base20-PhysOnly Base20-MahalOnly Base20-GeoOnly)
MAXJOBS=4
PROG=/tmp/abl_progress.log
mkdir -p /tmp/abl_logs
total=$(( SEEDS * ${#CFGS[@]} ))
echo "ABLATION BATCH (RE)START $(date) — PARALLEL(max $MAXJOBS), ${#CFGS[@]} cfg x $SEEDS = $total runs @300s (resumable: skips runs whose .sca exists)" >> "$PROG"
run_one() {
  local cfg=$1 r=$2
  if [ -f "results/${cfg}-#${r}.sca" ]; then echo "SKIP $cfg r$r (already done)" >> "$PROG"; return; fi
  local t0=$(date +%s)
  ./run -u Cmdenv -c "$cfg" -r "$r" --sim-time-limit=300s > "/tmp/abl_logs/${cfg}_r${r}.log" 2>&1
  echo "DONE $cfg r$r exit=$? wall=$(( $(date +%s)-t0 ))s $(date +%H:%M:%S)" >> "$PROG"
}
for cfg in "${CFGS[@]}"; do
  for r in $(seq 0 $((SEEDS-1))); do
    while [ "$(jobs -rp | wc -l)" -ge "$MAXJOBS" ]; do wait -n; done
    run_one "$cfg" "$r" &
  done
done
wait
echo "ABLATION BATCH COMPLETE $(date)" >> "$PROG"
