#!/bin/bash
# Runs the 4 ROC configs at 300s, 3 seeds each, deterministic V6 attacker.
set -e
cd "$(dirname "$0")"
export SUMO_HOME=/home/sandeep/.local/lib/python3.10/site-packages/sumo
SEEDS=3
TLIMIT=300s
LOG=/tmp/roc_batch.log
: > "$LOG"

run_cfg () {
  local cfg="$1"
  echo "=== $(date +%T) starting $cfg ===" | tee -a "$LOG"
  ./run -u Cmdenv -c "$cfg" \
      --sim-time-limit=$TLIMIT --repeat=$SEEDS \
      "--*.node[*].appl.attackProbability=1.0" \
      "--*.node[*].appl.attackerVehicleId=\"V6\"" \
      >> "$LOG" 2>&1
  echo "=== $(date +%T) finished $cfg ===" | tee -a "$LOG"
}

run_cfg Reviewer2
run_cfg Baseline-MahalOnly
run_cfg Baseline-SingleThreshold
run_cfg Baseline-PhysicsOnly
echo "ALL DONE" | tee -a "$LOG"
