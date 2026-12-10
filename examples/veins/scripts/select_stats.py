#!/usr/bin/env python3
"""
select_stats.py — what the attacker checked before it attacked.

Reads the attacker's own log lines from campaign logs (<config>_run<N>.log.gz,
written by run_campaign.py) and reports, per config:

  runs              logs that contain a SELECT decision
  observed          vehicles in the attacker's RECON table at SELECT (median, range)
  candidates        segments passed 8-20 s before SELECT that were scored
  fewest-witness    runs in which the chosen segment had the fewest witnesses
                    among the candidates
  fallbacks         runs with no eligible segment (attacker fell back to the last
                    segment passed)
  chosen witnesses  distribution of witnesses within 100 m of the chosen segment
  all candidates    range of witnesses over every scored candidate segment
  connector         runs in which a junction-internal connector (':...') was chosen
  claim             claimed speed range (m/s)

  select_stats.py LOGDIR [LOGDIR ...] [--json OUT]

A run that appears in several LOGDIRs (a re-run) is taken from the last one.
"""
import argparse
import collections
import gzip
import json
import re
import statistics
from pathlib import Path

RE_SEL = re.compile(r"SELECT at t=([\d.]+): observed (\d+) vehicles; passed (\d+) roads in the last 60 s, (\d+) inside")
RE_CAND = re.compile(r"SELECT candidate '([^']*)': passed ([\d.]+) s ago, (\d+) witnesses within [\d.]+ m, score (-?[\d.]+)")
RE_CHOSE = re.compile(r"SELECT chose '([^']*)' \(score (-?[\d.]+), (\d+) witnesses")
RE_FALLBACK = re.compile(r"SELECT: no eligible road, fell back to last road passed '([^']*)'")
RE_ARMED = re.compile(r"armed fake-congestion for '([^']*)' at ([\d.]+) m/s")
RE_LOG = re.compile(r"(?P<config>.+)_run(?P<run>\d+)\.log\.gz$")


def parse(path):
    r = {"candidates": []}
    with gzip.open(path, "rt", errors="replace") as f:
        for line in f:
            if "[ioav.attacker]" not in line:
                continue
            if m := RE_SEL.search(line):
                r.update(time=float(m[1]), observed=int(m[2]), passed=int(m[3]), in_window=int(m[4]))
            elif m := RE_CAND.search(line):
                r["candidates"].append({"road": m[1], "since": float(m[2]), "witnesses": int(m[3]),
                                        "score": float(m[4])})
            elif m := RE_CHOSE.search(line):
                r.update(chosen=m[1], witnesses=int(m[3]), fallback=False)
            elif m := RE_FALLBACK.search(line):
                r.update(chosen=m[1], witnesses=None, fallback=True)
            elif m := RE_ARMED.search(line):
                r["claim"] = float(m[2])
    return r if "chosen" in r else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("logdirs", nargs="+")
    ap.add_argument("--json")
    a = ap.parse_args()

    runs = {}
    for d in a.logdirs:
        for p in sorted(Path(d).glob("*.log.gz")):
            m = RE_LOG.search(p.name)
            if m and (r := parse(p)):
                r["run"] = int(m["run"])
                runs[(m["config"], r["run"])] = r
    by_cfg = collections.defaultdict(list)
    for (cfg, _), r in sorted(runs.items()):
        by_cfg[cfg].append(r)

    out = []
    for cfg in sorted(by_cfg):
        rs = by_cfg[cfg]
        obs = [r["observed"] for r in rs]
        fewest = sum(1 for r in rs if not r["fallback"] and r["candidates"]
                     and r["witnesses"] == min(c["witnesses"] for c in r["candidates"]))
        s = {
            "config": cfg,
            "runs": len(rs),
            "observed_median": statistics.median(obs),
            "observed_range": [min(obs), max(obs)],
            "candidates": dict(collections.Counter(len(r["candidates"]) for r in rs)),
            "fewest_witness_choice": fewest,
            "fallbacks": sum(r["fallback"] for r in rs),
            "chosen_witnesses": dict(sorted(collections.Counter(
                r["witnesses"] for r in rs if not r["fallback"]).items())),
            "candidate_witnesses_range": [min(c["witnesses"] for r in rs for c in r["candidates"]),
                                          max(c["witnesses"] for r in rs for c in r["candidates"])],
            "connector_chosen": sum(r["chosen"].startswith(":") for r in rs),
            "claim_range": [min(r["claim"] for r in rs if "claim" in r),
                            max(r["claim"] for r in rs if "claim" in r)],
        }
        out.append(s)
        print(f"{cfg:18s} runs {s['runs']:3d}  observed {s['observed_median']:g} "
              f"[{s['observed_range'][0]}-{s['observed_range'][1]}]  candidates {s['candidates']}  "
              f"fewest-witness {fewest}/{len(rs)}  fallbacks {s['fallbacks']}  "
              f"chosen witnesses {s['chosen_witnesses']}  "
              f"all candidates {s['candidate_witnesses_range'][0]}-{s['candidate_witnesses_range'][1]}  "
              f"connector {s['connector_chosen']}  "
              f"claim {s['claim_range'][0]:.2f}-{s['claim_range'][1]:.2f}")
    if a.json:
        Path(a.json).write_text(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
