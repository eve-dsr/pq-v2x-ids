#!/usr/bin/env python3
"""
compare_builds.py — compare re-runs of released runs with the released runs.

  compare_builds.py OLD_DIR NEW_DIR [--logs DIR] [--json FILE] [CONFIG ...]

For every run in NEW_DIR (one <config>_run<N>_rsu00.db per run), optionally
only the given configs:
  tables   the three per-RSU tables (telemetry, ids_events, geo_checks) of
           every DB, compared as multisets of rows
  .prom    both metrics files; changes are split into witness counters
           (ioav_witness_*) and all others
  .sca     the scalars; changes are split into process-time and memory scalars
           (names containing Cpu or Rss), which differ between any two runs,
           and all others
  log      the witness lines of the run's log (<logs>/<config>_run<N>.log.gz)
Expected for the witness-fix build against the released build: identical
tables, only witness counters changed, only process-time scalars changed.
"""
import argparse
import collections
import glob
import gzip
import hashlib
import json
import os
import re
import sqlite3
import sys

TABLES = ("telemetry", "ids_events", "geo_checks")
TIMING = re.compile(r"Cpu|Rss")


def table_digest(db, table):
    """(rows, order-independent digest): the sum of a hash of every row, so
    equal digests mean equal multisets of rows."""
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    n, acc = 0, 0
    try:
        for row in con.execute(f"SELECT * FROM {table}"):
            acc += int.from_bytes(hashlib.blake2b(repr(row).encode(), digest_size=16).digest(), "big")
            n += 1
    finally:
        con.close()
    return n, acc % (1 << 128)


def counters(path):
    if not os.path.exists(path):
        return {}
    out = {}
    for line in open(path):
        if line.strip() and not line.startswith("#"):
            k, v = line.split()
            out[k] = float(v)
    return out


def sca_file(d, cfg, run):
    """The run's .sca. Parameter studies name it after the iteration
    (ClaimSweep-claim=7.0-#0.sca is run 2), so it is found by the run number
    recorded inside it."""
    for f in sorted(glob.glob(os.path.join(d, f"{cfg}-*.sca"))):
        with open(f) as fh:
            if f"\nattr runnumber {run}\n" in fh.read(4096):
                return f
    return None


def scalars(path):
    out = {}
    if path and os.path.exists(path):
        for line in open(path):
            if line.startswith("scalar "):
                _, module, name, value = line.split(None, 3)
                out[(module, name)] = value.strip()
    return out


def witness_log(path):
    if not os.path.exists(path):
        return None
    with gzip.open(path, "rt", errors="replace") as f:
        log = f.read()
    return {"accepted": log.count(" CLEAR at t="),
            "sig_fail": log.count("witness signature invalid"),
            "aead_fail": log.count("no established session to open its payload")
                         + log.count("REJECTED — AES-256-GCM verification failed"),
            "self_witness": log.count("tried to witness own claim"),
            "corroboration": [int(m) for m in re.findall(r"peer corroboration: (\d+) vehicle", log)]}


def compare_run(old_dir, new_dir, cfg, run, logs=None):
    tag = f"{cfg}_run{run}"
    r = {"run": tag, "tables": 0, "tables_same": 0, "table_diffs": []}
    for db in sorted(glob.glob(os.path.join(new_dir, f"{tag}_rsu*.db"))):
        old = os.path.join(old_dir, os.path.basename(db))
        for t in TABLES:
            r["tables"] += 1
            a, b = table_digest(old, t), table_digest(db, t)
            if a == b:
                r["tables_same"] += 1
            else:
                r["table_diffs"].append(f"{os.path.basename(db)} {t}: {a[0]} -> {b[0]} rows")
    r["prom_witness"], r["prom_other"] = {}, {}
    for kind in ("rsu", "vehicle"):
        a = counters(os.path.join(old_dir, f"{tag}_{kind}.prom"))
        b = counters(os.path.join(new_dir, f"{tag}_{kind}.prom"))
        for k in sorted(set(a) | set(b)):
            if a.get(k, 0.0) != b.get(k, 0.0):
                bucket = r["prom_witness"] if k.startswith("ioav_witness_") else r["prom_other"]
                bucket[f"{kind}:{k}"] = [a.get(k, 0.0), b.get(k, 0.0)]
    new_sca = sca_file(new_dir, cfg, run)
    sa = scalars(os.path.join(old_dir, os.path.basename(new_sca)) if new_sca else None)
    sb = scalars(new_sca)
    changed = collections.Counter(k[1] for k in set(sa) | set(sb) if sa.get(k) != sb.get(k))
    r["sca"] = len(sb)
    r["sca_timing"] = {n: c for n, c in changed.items() if TIMING.search(n)}
    r["sca_other"] = {n: c for n, c in changed.items() if not TIMING.search(n)}
    rsu = counters(os.path.join(new_dir, f"{tag}_rsu.prom"))
    r["witness_accepted"] = rsu.get("ioav_witness_accepted_total", 0.0)
    r["witness_rejected"] = sum(v for k, v in rsu.items() if k.startswith("ioav_witness_reject_"))
    r["released_sig_invalid"] = counters(os.path.join(old_dir, f"{tag}_rsu.prom")).get(
        "ioav_witness_reject_sig_invalid_total", 0.0)
    r["log"] = witness_log(os.path.join(logs, f"{tag}.log.gz")) if logs else None
    return r


def runs_in(new_dir, configs=None):
    out = []
    for p in glob.glob(os.path.join(new_dir, "*_rsu00.db")):
        cfg, run = os.path.basename(p)[:-len("_rsu00.db")].rsplit("_run", 1)
        if not configs or cfg in configs:
            out.append((cfg, int(run)))
    return sorted(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("old_dir")
    ap.add_argument("new_dir")
    ap.add_argument("--logs", help="log directory of the re-runs")
    ap.add_argument("--json", help="write the per-run results here")
    ap.add_argument("configs", nargs="*")
    a = ap.parse_args()
    results = [compare_run(a.old_dir, a.new_dir, c, r, a.logs) for c, r in runs_in(a.new_dir, a.configs)]
    per_cfg = collections.defaultdict(lambda: collections.Counter())
    for r in results:
        line = (f"{r['run']}: {r['tables_same']}/{r['tables']} tables identical; witness "
                f"{r['released_sig_invalid']:g} rejected -> {r['witness_accepted']:g} accepted, "
                f"{r['witness_rejected']:g} rejected")
        if r["prom_other"]:
            line += f"; OTHER COUNTERS CHANGED {r['prom_other']}"
        if r["sca_other"]:
            line += f"; OTHER SCALARS CHANGED {r['sca_other']}"
        if r["log"]:
            line += (f"; log {r['log']['accepted']} accepted, {r['log']['sig_fail']} sig_fail, "
                     f"{r['log']['aead_fail']} aead_fail")
        print(line)
        for d in r["table_diffs"]:
            print("  DIFF", d)
        c = per_cfg[r["run"].rsplit("_run", 1)[0]]
        c["runs"] += 1
        c["tables"] += r["tables"]
        c["tables_same"] += r["tables_same"]
        c["accepted"] += r["witness_accepted"]
        c["rejected"] += r["witness_rejected"]
        c["released_rejected"] += r["released_sig_invalid"]
        c["other_counter_runs"] += bool(r["prom_other"])
        c["other_scalar_runs"] += bool(r["sca_other"])
    print()
    for cfg, c in sorted(per_cfg.items()):
        print(f"{cfg:16s} runs {c['runs']:3d}  tables {c['tables_same']}/{c['tables']}  witness "
              f"{c['released_rejected']:g} rejected -> {c['accepted']:g} accepted, {c['rejected']:g} rejected  "
              f"runs with other counter / scalar changes {c['other_counter_runs']} / {c['other_scalar_runs']}")
    tot = sum(per_cfg.values(), collections.Counter())
    print(f"{'TOTAL':16s} runs {tot['runs']:3d}  tables {tot['tables_same']}/{tot['tables']}  witness "
          f"{tot['released_rejected']:g} rejected -> {tot['accepted']:g} accepted, {tot['rejected']:g} rejected  "
          f"runs with other counter / scalar changes {tot['other_counter_runs']} / {tot['other_scalar_runs']}")
    if a.json:
        with open(a.json, "w") as f:
            json.dump(results, f, indent=1)
    ok = (tot["tables_same"] == tot["tables"] and not tot["other_counter_runs"] and not tot["other_scalar_runs"])
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
