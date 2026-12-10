#!/usr/bin/env python3
"""
aggregate_v2.py — revision analysis.

Counts UNIQUE messages, not per-RSU receptions: a BSM is received by ~17–20
RSUs and logged once per RSU, so receptions are not independent samples.

Per run (config, run number) it reads the 21 per-RSU SQLite DBs and the .sca:
  detection      : the run's fabricated BSM(s) blocked by at least one RSU
  layer          : which verdict blocked it (BLOCK_FAKE_CONG = Layer 5, BLOCK_PHYS,
                   BLOCK_ML, BLOCK_DRIFT = Layer 6; BLOCK_ML in the submitted build
                   also covers the physics veto)
  latency        : first block time - first fabricated reception
  FPR            : unique benign BSMs blocked at >= 1 RSU / unique benign BSMs
  isolations     : honest vehicles with a BLOCK event at any RSU (any layer)
  L0 rejects     : REJECT events for honest vehicles (revised build: Layer-0
                   failures drop the message without isolating its sender)
  vehicle-hours  : sum over honest vehicles of (last - first reception time)
  resources      : RSU CPU per BSM, utilisation, peak RSS, handshake CPU, PDR (.sca)
  CPU per evaluated BSM : the same RSU CPU divided by the BSMs the IDS evaluated
                   (telemetry rows), not by every frame received. The RSU also
                   receives each vehicle's pairwise V2V frames, one per peer, and
                   discards them unverified; they are most of its frames at
                   higher densities and dilute rsuBsmOnlyCpuPerBsmUs
  CORE handshake CPU : handshake CPU at the RSUs that complete handshakes (the
                   CORE) per completed handshake. handshakeCpuPerVehicleUs also
                   counts every RSU's cost of discarding overheard V2V handshake
                   frames
  channel load   : frames sent per BSM (one to the RSU plus one per V2V peer),
                   vehicle-side channel-busy fraction, and the share of frames the
                   crypto-queue model counts as waiting over its 50 ms bound (the
                   model charges every signed frame, including those V2V frames)

Per config: detection k/n with a Wilson 95 % interval; pooled unique-message FPR
with a Wilson interval; false isolations per vehicle-hour with a Garwood
(exact Poisson) interval; resource means with t-based 95 % CIs.

With --calibration it also reports, per (RSU, honest vehicle), the longest run
of consecutive receptions whose Mahalanobis score exceeds tau: mlIsolateStreak
must lie above every such run (omnetpp.ini explains the value used).

  aggregate_v2.py RESULTS_DIR OUTDIR Scale06 Scale12 Scale20 ...
  aggregate_v2.py RESULTS_DIR OUTDIR --calibration Calib06 Calib12 Calib20 Calib50
"""
import argparse
import collections
import csv
import glob
import json
import math
import re
import sqlite3
import statistics
from pathlib import Path

ATTACKER = "V6"
TAU = 200.0
SCALARS = ["rsuBsmOnlyCpuPerBsmUs", "rsuCpuUtilization", "rsuIdsStateBytes",
           "procPeakRssKb", "cryptoQueueMeanWaitS",
           "rsuHandshakeCpuSecondsTotal", "rsuHandshakesCompleted"]
RSU_COUNTERS = ["rsuCpuSecondsTotal", "rsuHandshakeCpuSecondsTotal", "rsuBsmProcessed",
                "rsuHandshakeMsgsProcessed", "rsuHandshakesCompleted", "cryptoPacketsCharged",
                "cryptoQueueOverflows"]
RE_MODULE = re.compile(r"\.(rsu|node)\[(\d+)\]\.")
RESOURCES = ["rsuBsmOnlyCpuPerBsmUs", "rsuCpuPerIdsBsmUs", "rsuCpuUtilization", "procPeakRssMB",
             "handshakeCpuPerVehicleUs", "coreHandshakeCpuPerVehicleUs", "pdr", "cryptoQueueMeanWaitS",
             "unevaluatedFrameShare", "framesPerBsm", "channelBusy", "cryptoQueueOverflowShare"]


# ── statistics ───────────────────────────────────────────────────────────
def wilson(k, n, z=1.96):
    if n == 0:
        return (math.nan, math.nan)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def _pois_cdf(k, mu):
    term = math.exp(-mu)
    s = term
    for i in range(1, k + 1):
        term *= mu / i
        s += term
    return s


def garwood(k, alpha=0.05):
    """Exact Poisson interval for a count k (bisection, no scipy)."""
    def solve(f, lo, hi):
        for _ in range(200):
            mid = (lo + hi) / 2
            if f(mid):
                hi = mid
            else:
                lo = mid
        return (lo + hi) / 2
    lo = 0.0 if k == 0 else solve(lambda mu: _pois_cdf(k - 1, mu) <= 1 - alpha / 2, 0.0, 10 * k + 10)
    hi = solve(lambda mu: _pois_cdf(k, mu) <= alpha / 2, 0.0, 10 * k + 50)
    return lo, hi


def mean_ci(xs):
    xs = [x for x in xs if x is not None and not math.isnan(x)]
    if not xs:
        return (math.nan, math.nan)
    m = statistics.fmean(xs)
    if len(xs) < 2:
        return (m, 0.0)
    return (m, 1.96 * statistics.stdev(xs) / math.sqrt(len(xs)))


# ── input readers ────────────────────────────────────────────────────────
def ro(db):
    return sqlite3.connect(f"file:{db}?mode=ro", uri=True)


def table_exists(c, name):
    return c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone() is not None


def sca_files(res, cfg):
    """Map run number -> .sca path for one config (parses the attr lines)."""
    out = {}
    for path in glob.glob(str(res / f"{cfg}-*.sca")):
        cfgname = runnumber = None
        with open(path, errors="ignore") as f:
            for line in f:
                if line.startswith("attr configname "):
                    cfgname = line.split()[2]
                elif line.startswith("attr runnumber "):
                    runnumber = int(line.split()[2])
                if cfgname and runnumber is not None:
                    break
        if cfgname == cfg and runnumber is not None:
            out[runnumber] = path
    return out


def parse_sca(path):
    vals = {k: [] for k in SCALARS}
    recv, lost = {}, {}
    rsu = collections.defaultdict(dict)   # RSU index -> RSU_COUNTERS
    veh = collections.defaultdict(dict)   # vehicle index -> frames sent, channel busy
    with open(path, errors="ignore") as f:
        for line in f:
            if not line.startswith("scalar"):
                continue
            p = line.split()
            if len(p) < 4:
                continue
            module, name = p[1], p[2]
            try:
                v = float(p[3])
            except ValueError:
                continue
            if name in vals:
                vals[name].append(v)
            if ".rsu[" in module and "mac1609_4" in module:
                if name == "ReceivedBroadcasts":
                    recv[module] = v
                elif name == "TotalLostPackets":
                    lost[module] = v
            m = RE_MODULE.search(module)
            if not m:
                continue
            i = int(m[2])
            if m[1] == "rsu" and module.endswith(".appl") and name in RSU_COUNTERS:
                rsu[i][name] = v
            elif m[1] == "node" and module.endswith(".appl") and name in ("generatedWSMs", "generatedBSMs"):
                veh[i][name] = v
            elif m[1] == "node" and module.endswith("mac1609_4") and name == "channelBusy:timeavg":
                veh[i]["busy"] = v
    out = {"_rsu": dict(rsu)}
    for k in ("rsuBsmOnlyCpuPerBsmUs", "rsuCpuUtilization", "rsuIdsStateBytes", "cryptoQueueMeanWaitS"):
        out[k] = statistics.fmean(vals[k]) if vals[k] else math.nan
    out["procPeakRssMB"] = max(vals["procPeakRssKb"]) / 1024 if vals["procPeakRssKb"] else math.nan
    hs_cpu, hs_done = sum(vals["rsuHandshakeCpuSecondsTotal"]), sum(vals["rsuHandshakesCompleted"])
    out["handshakeCpuPerVehicleUs"] = hs_cpu / hs_done * 1e6 if hs_done else math.nan
    core = [d for d in rsu.values() if d.get("rsuHandshakesCompleted", 0.0) > 0]
    core_done = sum(d["rsuHandshakesCompleted"] for d in core)
    out["coreHandshakeCpuPerVehicleUs"] = (sum(d.get("rsuHandshakeCpuSecondsTotal", 0.0) for d in core)
                                           / core_done * 1e6 if core_done else math.nan)
    prr = [r / (r + lost.get(m, 0.0)) for m, r in recv.items() if r + lost.get(m, 0.0) > 0]
    out["pdr"] = statistics.fmean(prr) if prr else math.nan
    bsms = sum(d.get("generatedBSMs", 0.0) for d in veh.values())
    out["framesPerBsm"] = sum(d.get("generatedWSMs", 0.0) for d in veh.values()) / bsms if bsms else math.nan
    busy = [d["busy"] for d in veh.values() if "busy" in d]
    out["channelBusy"] = statistics.fmean(busy) if busy else math.nan
    charged = sum(d.get("cryptoPacketsCharged", 0.0) for d in rsu.values())
    out["cryptoQueueOverflowShare"] = (sum(d.get("cryptoQueueOverflows", 0.0) for d in rsu.values()) / charged
                                       if charged else math.nan)
    return out


def evaluated_bsm_cost(rsu, ids_rx):
    """Mean over RSUs of non-handshake CPU per BSM the IDS evaluated, and the
    share of non-handshake frames it did not evaluate (mostly pairwise V2V
    frames, which the RSU discards unverified). The CPU still includes those
    discards, so the per-BSM figure is an upper bound."""
    cost, frames, evaluated = [], 0.0, 0
    for i, d in rsu.items():
        n = ids_rx.get(i, 0)
        frames += d.get("rsuBsmProcessed", 0.0) - d.get("rsuHandshakeMsgsProcessed", 0.0)
        evaluated += n
        if n and "rsuCpuSecondsTotal" in d:
            cost.append((d["rsuCpuSecondsTotal"] - d.get("rsuHandshakeCpuSecondsTotal", 0.0)) / n * 1e6)
    return (statistics.fmean(cost) if cost else math.nan,
            1 - evaluated / frames if frames else math.nan)


def analyse_run(dbs):
    benign, benign_fp, attack, attack_blocked = set(), set(), set(), set()
    rx_benign = rx_attack = rx_fp = 0
    first_attack_t, first_block_t = math.inf, math.inf
    block_verdicts = collections.Counter()
    span = {}
    isolated = {}          # honest vid -> earliest BLOCK time
    attacker_codes = collections.Counter()
    codes = collections.Counter()
    rejects = collections.Counter()   # Layer-0 REJECT events (revised build) for honest vehicles
    geo = collections.Counter()
    ids_rx = {}                       # RSU index -> receptions the IDS evaluated
    # Layers 1 and 2 (duplicate identity, frequency) block before the
    # telemetry row is written, so the blocked reception has no row. The
    # same broadcast is identified by its rows at the other RSUs, which
    # receive it within microseconds; it then counts as blocked.
    prelog = []                       # (vid, time) of BLOCK events of honest vehicles
    for db in dbs:
        c = ro(db)
        for t, vid in c.execute("SELECT time, vehicleId FROM ids_events WHERE eventType='BLOCK'"):
            if vid and vid != ATTACKER and not c.execute(
                    "SELECT 1 FROM telemetry WHERE vehicleId=? AND ABS(time-?)<1e-3", (vid, t)).fetchone():
                prelog.append((vid, t))
        c.close()
    for db in dbs:
        c = ro(db)
        n = 0
        for t, vid, seq, verdict, gt in c.execute(
                "SELECT time, vehicleId, packetSeq, verdict, isGroundTruthAttack FROM telemetry"):
            n += 1
            blk = verdict is not None and verdict.startswith("BLOCK")
            lo, hi = span.get(vid, (t, t))
            span[vid] = (min(lo, t), max(hi, t))
            if gt == 1:
                rx_attack += 1
                attack.add((vid, seq))
                first_attack_t = min(first_attack_t, t)
                if blk:
                    attack_blocked.add((vid, seq))
                    first_block_t = min(first_block_t, t)
                    block_verdicts[verdict] += 1
            else:
                rx_benign += 1
                benign.add((vid, seq))
                if blk or any(v == vid and abs(t - tb) < 1e-3 for v, tb in prelog):
                    if blk:
                        rx_fp += 1
                    benign_fp.add((vid, seq))
        ids_rx[int(re.search(r"rsu(\d+)\.db$", db).group(1))] = n
        for t, vid, code in c.execute("SELECT time, vehicleId, attackCode FROM ids_events WHERE eventType='BLOCK'"):
            codes[code] += 1
            if vid == ATTACKER:
                attacker_codes[code] += 1
            elif vid:
                isolated[vid] = min(isolated.get(vid, math.inf), t)
        for vid, code in c.execute("SELECT vehicleId, attackCode FROM ids_events WHERE eventType='REJECT'"):
            if vid != ATTACKER:
                rejects[code] += 1
        if table_exists(c, "geo_checks"):
            for verdict, vcount, n in c.execute(
                    "SELECT verdict, vehicleCount > 0, COUNT(*) FROM geo_checks GROUP BY 1, 2"):
                geo[f"{verdict}|{'occupied' if vcount else 'empty'}"] += n
        c.close()
    honest = [v for v in span if v != ATTACKER and v]
    veh_hours = sum(span[v][1] - span[v][0] for v in honest) / 3600.0
    return {
        "attack_msgs": len(attack), "attack_rx": rx_attack,
        "attack_blocked_msgs": len(attack_blocked),
        "detected": 1 if attack_blocked else 0,
        "latency_s": (first_block_t - first_attack_t) if attack_blocked else None,
        "block_verdicts": dict(block_verdicts),
        "benign_msgs": len(benign), "benign_rx": rx_benign,
        "fp_msgs": len(benign_fp), "fp_rx": rx_fp + len(prelog),
        "rx_per_bsm": rx_benign / len(benign) if benign else None,
        "honest_vehicles": len(honest), "isolated_honest": len([v for v in isolated if v in span]),
        "vehicle_hours": veh_hours,
        "attacker_codes": dict(attacker_codes), "codes": dict(codes), "geo": dict(geo),
        "honest_rejects": sum(rejects.values()), "reject_codes": dict(rejects),
        "_ids_rx": ids_rx,
    }


def runs_of(res, cfg):
    runs = collections.defaultdict(list)
    for db in glob.glob(str(res / f"{cfg}_run*_rsu*.db")):
        m = re.search(rf"{re.escape(cfg)}_run(\d+)_rsu\d+\.db$", db)
        if m:
            runs[int(m.group(1))].append(db)
    return dict(sorted(runs.items()))


def run_record(r, dbs, sca=None):
    """Everything known about one run: its DBs and, if it exists, its .sca."""
    x = analyse_run(dbs)
    x["run"] = r
    ids_rx = x.pop("_ids_rx")
    if sca:
        x.update(parse_sca(sca))
        x["rsuCpuPerIdsBsmUs"], x["unevaluatedFrameShare"] = evaluated_bsm_cost(x.pop("_rsu"), ids_rx)
    return x


def summarise(res, cfg):
    runs = runs_of(res, cfg)
    scas = sca_files(res, cfg)
    per = [run_record(r, dbs, scas.get(r)) for r, dbs in runs.items()]
    return combine(cfg, per), per


def combine(cfg, per):
    """Per-config statistics from the per-run records."""
    n = len(per)
    with_attack = [p for p in per if p["attack_msgs"] > 0]
    k = sum(p["detected"] for p in with_attack)
    B = sum(p["benign_msgs"] for p in per)
    F = sum(p["fp_msgs"] for p in per)
    iso = sum(p["isolated_honest"] for p in per)
    vh = sum(p["vehicle_hours"] for p in per)
    honest_runs = sum(p["honest_vehicles"] for p in per)
    lat = [p["latency_s"] for p in per if p["latency_s"] is not None]
    verdicts = collections.Counter()
    for p in per:
        verdicts.update(p["block_verdicts"].keys())
    geo = collections.Counter()
    for p in per:
        geo.update(p["geo"])
    s = {
        "config": cfg, "runs": n, "runs_with_attack": len(with_attack),
        "detected": k, "det_rate": k / len(with_attack) if with_attack else math.nan,
        "det_wilson": wilson(k, len(with_attack)),
        "blocking_verdict_runs": dict(verdicts),
        "latency_median_s": statistics.median(lat) if lat else None,
        "attack_msgs_per_run": statistics.fmean([p["attack_msgs"] for p in per]) if per else math.nan,
        "benign_msgs": B, "fp_msgs": F,
        "fpr_unique": F / B if B else math.nan, "fpr_unique_wilson": wilson(F, B),
        "fpr_rx": (sum(p["fp_rx"] for p in per) / sum(p["benign_rx"] for p in per)) if B else math.nan,
        "rx_per_bsm_mean": statistics.fmean([p["rx_per_bsm"] for p in per if p["rx_per_bsm"]]) if per else math.nan,
        "isolated_honest": iso, "honest_vehicle_runs": honest_runs,
        "runs_with_isolation": sum(1 for p in per if p["isolated_honest"] > 0),
        "vehicle_hours": vh,
        "isolations_per_vh": iso / vh if vh else math.nan,
        "isolations_per_vh_ci": tuple(b / vh for b in garwood(iso)) if vh else (math.nan, math.nan),
        "geo_checks": dict(geo),
        "honest_rejects": sum(p["honest_rejects"] for p in per),
    }
    for key in RESOURCES:
        s[key] = mean_ci([p.get(key) for p in per])
    return s


def calibration(res, cfgs):
    rows = []
    for cfg in cfgs:
        for r, dbs in runs_of(res, cfg).items():
            for db in dbs:
                rsu = re.search(r"rsu(\d+)\.db$", db).group(1)
                c = ro(db)
                streak = collections.defaultdict(int)
                best = collections.defaultdict(int)
                for vid, m in c.execute(
                        "SELECT vehicleId, mahalScore FROM telemetry WHERE isGroundTruthAttack=0 "
                        "AND vehicleId != ? ORDER BY time", (ATTACKER,)):
                    if m is not None and m > TAU:
                        streak[vid] += 1
                        best[vid] = max(best[vid], streak[vid])
                    else:
                        streak[vid] = 0
                c.close()
                for vid in set(best) | set(streak):
                    rows.append((cfg, r, rsu, vid, best.get(vid, 0)))
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("results")
    ap.add_argument("outdir")
    ap.add_argument("--calibration", action="store_true")
    ap.add_argument("configs", nargs="+")
    a = ap.parse_args()
    res, out = Path(a.results), Path(a.outdir)
    out.mkdir(parents=True, exist_ok=True)

    if a.calibration:
        rows = calibration(res, a.configs)
        with open(out / "calibration_streaks.csv", "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["config", "run", "rsu", "vehicle", "longest_streak_above_tau"])
            w.writerows(rows)
        by_cfg = collections.defaultdict(list)
        for cfg, _, _, _, b in rows:
            by_cfg[cfg].append(b)
        overall = max((b for *_, b in rows), default=0)
        for cfg, bs in by_cfg.items():
            hist = collections.Counter(bs)
            print(f"{cfg}: {len(bs)} (RSU, vehicle) pairs; longest benign streak {max(bs)}; "
                  f"pairs with streak >= 2: {sum(v for k, v in hist.items() if k >= 2)}")
        print(f"smallest mlIsolateStreak above every honest streak here = {overall + 1}")
        return

    summaries, allruns = [], []
    for cfg in a.configs:
        s, per = summarise(res, cfg)
        summaries.append(s)
        for p in per:
            allruns.append({"config": cfg, **{k: (json.dumps(v) if isinstance(v, dict) else v) for k, v in p.items()}})
        lo, hi = s["det_wilson"]
        flo, fhi = s["fpr_unique_wilson"]
        print(f"{cfg:18s} det {s['detected']}/{s['runs_with_attack']} [{lo:.2f},{hi:.2f}]  "
              f"FPR/msg {s['fpr_unique']:.2e} [{flo:.1e},{fhi:.1e}]  "
              f"isolated {s['isolated_honest']}/{s['honest_vehicle_runs']} "
              f"({s['isolations_per_vh']:.2f}/veh-h)  L0-rejects {s['honest_rejects']}  "
              f"layers {s['blocking_verdict_runs']}")
    with open(out / "summary.json", "w") as f:
        json.dump(summaries, f, indent=1, default=float)
    if allruns:
        keys = sorted({k for r in allruns for k in r})
        with open(out / "runs.csv", "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=keys)
            w.writeheader()
            w.writerows(allruns)


if __name__ == "__main__":
    main()
