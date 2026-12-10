#!/usr/bin/env python3
"""
run_campaign.py — run a batch of Veins/OMNeT++ simulations (revision campaign).

Each job is (config, run number). Jobs run through the tree's own
bin/veins_run in <tree>/examples/veins, `--parallel` at a time; every
run's stdout is gzip-compressed to <logdir>/<config>_run<N>.log.gz and
a line is appended to <logdir>/campaign.csv (config, run, exit code,
wall seconds). Finished jobs (exit 0) are skipped on a re-launch, so a
campaign can be resumed. A veins_launchd must already be listening on
port 9999 (it starts one SUMO per client). Results go to the ini's
result-dir unless --result-dir names another (relative to examples/veins).

  run_campaign.py --tree ~/Downloads/server/veins --logdir LOGS \\
      --parallel 8 Ab20-NoGeo:0-19 Base20-GeoOnly:0-19
  run_campaign.py --tree ... --parallel 1 Scale06:0-19   # CPU-metric runs: sequential
"""
import argparse
import csv
import os
import pathlib
import subprocess
import sys
import time

def parse_jobs(specs):
    jobs = []
    for spec in specs:
        cfg, _, rng = spec.partition(":")
        if not rng:
            raise SystemExit(f"bad job spec '{spec}' (expected Config:a-b or Config:a,b,c)")
        for part in rng.split(","):
            if "-" in part:
                a, b = part.split("-")
                jobs += [(cfg, r) for r in range(int(a), int(b) + 1)]
            else:
                jobs.append((cfg, int(part)))
    return jobs

def done_set(csv_path):
    done = set()
    if csv_path.exists():
        with open(csv_path) as f:
            for row in csv.DictReader(f):
                if row["exit"] == "0":
                    done.add((row["config"], int(row["run"])))
    return done

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tree", required=True, help="Veins tree (contains bin/veins_run)")
    ap.add_argument("--logdir", required=True)
    ap.add_argument("--parallel", type=int, default=1)
    ap.add_argument("--result-dir", help="override the ini's result-dir (relative to examples/veins)")
    ap.add_argument("jobs", nargs="+")
    a = ap.parse_args()

    tree = pathlib.Path(a.tree).expanduser().resolve()
    simdir = tree / "examples" / "veins"
    logdir = pathlib.Path(a.logdir).expanduser().resolve()
    logdir.mkdir(parents=True, exist_ok=True)
    csv_path = logdir / "campaign.csv"
    new_csv = not csv_path.exists()
    out = open(csv_path, "a", newline="")
    w = csv.writer(out)
    if new_csv:
        w.writerow(["config", "run", "exit", "wall_s", "finished_at"])
        out.flush()

    todo = [j for j in parse_jobs(a.jobs) if j not in done_set(csv_path)]
    print(f"{len(todo)} jobs to run (parallel={a.parallel})", flush=True)
    running = {}
    while todo or running:
        while todo and len(running) < a.parallel:
            cfg, r = todo.pop(0)
            log = logdir / f"{cfg}_run{r}.log.gz"
            rdir = f" --result-dir='{a.result_dir}'" if a.result_dir else ""
            cmd = (f"set -o pipefail; ../../bin/veins_run -u Cmdenv -c {cfg} -r {r}{rdir} 2>&1 "
                   f"| gzip -1 > '{log}'")
            p = subprocess.Popen(["/bin/bash", "-c", cmd], cwd=simdir)
            running[p] = (cfg, r, time.time())
        time.sleep(2)
        for p in list(running):
            if p.poll() is not None:
                cfg, r, t0 = running.pop(p)
                wall = time.time() - t0
                w.writerow([cfg, r, p.returncode, f"{wall:.1f}", time.strftime("%Y-%m-%d %H:%M:%S")])
                out.flush()
                print(f"{cfg} run {r}: exit {p.returncode} in {wall:.0f}s "
                      f"({len(todo)} queued, {len(running)} running)", flush=True)
    out.close()

if __name__ == "__main__":
    main()
