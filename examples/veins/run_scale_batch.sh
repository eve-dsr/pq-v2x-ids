#!/bin/bash
# Sequential scalability batch — ONE run at a time so process-CPU readings
# are clean (no cache/memory/turbo contention between co-running sims).
# INTERLEAVED order (seed-by-seed across all 3 configs) so an interruption
# always leaves a COMPLETE 6/12/20 scaling curve, just at fewer seeds.
set -u
cd /home/sandeep/veins/examples/veins
SEEDS=20                       # reps per config (0..SEEDS-1)
CFGS=(Scale06 Scale12 Scale20)
PROG=/tmp/scale_progress.log
mkdir -p /tmp/scale_logs
total=$(( SEEDS * ${#CFGS[@]} ))
echo "BATCH (RE)START $(date) — SEQUENTIAL+INTERLEAVED, ${#CFGS[@]} cfg x $SEEDS = $total runs @300s (resumable: skips runs whose .sca exists)" >> "$PROG"
done=0
for r in $(seq 0 $((SEEDS-1))); do
  for cfg in "${CFGS[@]}"; do
    if [ -f "results/${cfg}-#${r}.sca" ]; then
        done=$((done+1)); echo "SKIP $cfg r$r (already done) [$done/$total]" >> "$PROG"; continue
    fi
    t0=$(date +%s)
    ./run -u Cmdenv -c "$cfg" -r "$r" --sim-time-limit=300s \
        > "/tmp/scale_logs/${cfg}_r${r}.log" 2>&1
    ec=$?
    done=$((done+1))
    echo "DONE $cfg r$r exit=$ec wall=$(( $(date +%s)-t0 ))s [$done/$total] $(date +%H:%M:%S)" >> "$PROG"
  done
done
echo "BATCH COMPLETE $(date)" >> "$PROG"
