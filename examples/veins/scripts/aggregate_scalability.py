#!/usr/bin/env python3
"""
aggregate_scalability.py  —  scalability study (6 / 12 / 20 vehicles)

Reads, for each config {Scale06, Scale12, Scale20} and each seed run:
  * the .sca scalar file -> per-RSU REAL metrics, averaged over the 21 RSUs:
        rsuBsmOnlyCpuPerBsmUs (real IDS+crypto CPU per BSM, us)
        rsuCpuUtilization     (real CPU-s / sim-s, fraction of one core)
        rsuIdsStateBytes      (real per-RSU IDS state, bytes)
        procPeakRssKb         (whole-process peak RSS, kB)  [process-global]
        cryptoQueueMeanWaitS  (modeled IDS processing/queue wait, s)
        rsuHandshakeCpuPerVehicleUs (real TLS handshake CPU per vehicle, us)
    + PDR (packet delivery ratio) from the MAC layer of every RSU:
        pdr = mean_rsu  ReceivedBroadcasts / (ReceivedBroadcasts + TotalLostPackets)
  * the per-RSU telemetry DBs -> detection rate (per-seed) and FPR (packet-level).

Then aggregates mean / std / 95% CI over the seeds and writes
  results/figures/scalability.csv  and  scalability.{pdf,png}

DETECTION (R1/R3): per-seed binary -- was the attacker BLOCKED by any RSU in
that seed (1) or not (0). detRate = mean over seeds.  A seed where the attack
BSM never reached any RSU (lost to wireless collision) counts as detected=0 AND
is reported separately as "attackDelivered" so the network-loss cases are NOT
hidden (the previous nan-filter silently dropped them, inflating detRate).
Real data only. Run AFTER the Scale06/12/20 batch completes.
"""
import glob, re, sqlite3, csv, math
from pathlib import Path
import numpy as np
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = Path(__file__).resolve().parent.parent
RES  = HERE / "results"
FIG  = RES / "figures"; FIG.mkdir(exist_ok=True)

CONFIGS = [("Scale06", 6), ("Scale12", 12), ("Scale20", 20)]
SCALARS = ["rsuBsmOnlyCpuPerBsmUs", "rsuCpuPerBsmUs", "rsuCpuUtilization",
           "rsuIdsStateBytes", "procPeakRssKb", "cryptoQueueMeanWaitS",
           "rsuHandshakeCpuPerVehicleUs", "rsuHandshakesCompleted",
           "rsuHandshakeCpuSecondsTotal"]
HANDSHAKE_US = 1310.0  # modeled HANDSHAKE_PIPELINE_S reference (Cortex-A72)

def parse_sca(path):
    """mean of each scalar over the 21 RSUs, plus RSU-side PDR, for one run."""
    vals = {k: [] for k in SCALARS}
    procrss = []
    recv, lost = {}, {}   # rsu MAC module -> ReceivedBroadcasts / TotalLostPackets
    with open(path, errors="ignore") as f:
        for line in f:
            if not line.startswith("scalar"):
                continue
            p = line.split()
            if len(p) < 4:
                continue
            module, name, v = p[1], p[2], p[3]
            try:
                fv = float(v)
            except ValueError:
                continue
            if name in vals:
                if name == "procPeakRssKb":
                    procrss.append(fv)
                else:
                    vals[name].append(fv)
            # PDR: RSU MAC-layer broadcast reception
            if ".rsu[" in module and "mac1609_4" in module:
                if name == "ReceivedBroadcasts":
                    recv[module] = fv
                elif name == "TotalLostPackets":
                    lost[module] = fv
    out = {k: (float(np.mean(v)) if v else math.nan) for k, v in vals.items()
           if k != "procPeakRssKb"}
    out["procPeakRssKb"] = max(procrss) if procrss else math.nan
    hs_cpu  = sum(vals.get("rsuHandshakeCpuSecondsTotal", []))
    hs_done = sum(vals.get("rsuHandshakesCompleted", []))
    out["rsuHandshakeCpuPerVehicleUs"] = (hs_cpu / hs_done * 1e6) if hs_done else math.nan
    # PDR: per-RSU packet-reception ratio, averaged over RSUs that saw traffic
    prrs = []
    for m, r in recv.items():
        l = lost.get(m, 0.0)
        if (r + l) > 0:
            prrs.append(r / (r + l))
    out["pdr"] = float(np.mean(prrs)) if prrs else math.nan
    return out

def detection_fpr(cfg, run):
    """Per-seed detection + packet-level FPR across the 21 per-RSU DBs of one run.

    Returns (detected, fpr, attack_delivered):
      detected        = 1.0 if the attacker was BLOCKED by >=1 RSU, else 0.0
      fpr             = honest packets blocked / honest packets seen (packet-level)
      attack_delivered= 1.0 if any attack packet reached any RSU, else 0.0
    """
    tp = fp = tn = fn = 0
    for db in glob.glob(str(RES / f"{cfg}_run{run}_rsu*.db")):
        try:
            c = sqlite3.connect(db).cursor()
            for gt, blk, n in c.execute(
                "SELECT isGroundTruthAttack, "
                "       CASE WHEN verdict LIKE 'BLOCK%' THEN 1 ELSE 0 END, "
                "       COUNT(*) FROM telemetry GROUP BY 1,2"):
                if gt == 1 and blk == 1: tp += n
                elif gt == 1 and blk == 0: fn += n
                elif gt == 0 and blk == 1: fp += n
                else: tn += n
        except sqlite3.Error:
            pass
    detected = 1.0 if tp > 0 else 0.0
    attack_delivered = 1.0 if (tp + fn) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    return detected, fpr, attack_delivered

def ci95(a):
    a = np.asarray([x for x in a if not math.isnan(x)], float)
    if len(a) == 0: return (math.nan, math.nan, math.nan)
    m, s = a.mean(), (a.std(ddof=1) if len(a) > 1 else 0.0)
    h = 1.96 * s / math.sqrt(len(a)) if len(a) > 1 else 0.0
    return m, s, h

rows = []
agg = {}
for cfg, nveh in CONFIGS:
    metrics = {k: [] for k in SCALARS + ["pdr", "detRate", "fpr", "attackDelivered"]}
    for sca in sorted(glob.glob(str(RES / f"{cfg}-#*.sca"))):
        run = int(re.search(r"#(\d+)\.sca", sca).group(1))
        s = parse_sca(sca)
        det, fpr, deliv = detection_fpr(cfg, run)
        for k in SCALARS: metrics[k].append(s.get(k, math.nan))
        metrics["pdr"].append(s.get("pdr", math.nan))
        metrics["detRate"].append(det)
        metrics["fpr"].append(fpr)
        metrics["attackDelivered"].append(deliv)
    agg[(cfg, nveh)] = metrics
    n_seeds = len(metrics["detRate"])
    for k, v in metrics.items():
        m, sd, h = ci95(v)
        rows.append([cfg, nveh, n_seeds, k, f"{m:.6g}", f"{sd:.4g}", f"{h:.4g}"])

with open(FIG / "scalability.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["config", "vehicles", "seeds", "metric", "mean", "std", "ci95_halfwidth"])
    w.writerows(rows)
print("wrote", FIG / "scalability.csv")

# transparency: flag any seed where the attack BSM was never delivered
for cfg, nveh in CONFIGS:
    deliv = agg[(cfg, nveh)]["attackDelivered"]
    lost_seeds = [i for i, d in enumerate(deliv) if d == 0.0]
    if lost_seeds:
        print(f"  NOTE {cfg}: attack BSM not delivered to any RSU in {len(lost_seeds)} "
              f"seed(s) {lost_seeds} (counted as detected=0, NOT hidden)")

# ---- plots: each metric vs vehicle count, with 95% CI error bars ----
panels = [
    ("rsuHandshakeCpuPerVehicleUs", "TLS handshake CPU / vehicle (us, REAL)"),
    ("rsuBsmOnlyCpuPerBsmUs", "IDS+crypto CPU / BSM (us, REAL)"),
    ("rsuCpuUtilization",   "RSU CPU utilisation (cores)"),
    ("procPeakRssKb",       "Process peak RSS (kB)"),
    ("pdr",                 "Packet delivery ratio (PDR)"),
    ("cryptoQueueMeanWaitS","IDS queue wait / BSM (s, modeled)"),
    ("detRate",             "Detection rate (per seed)"),
    ("fpr",                 "False-positive rate"),
]
xs = [n for _, n in CONFIGS]
fig, axes = plt.subplots(2, 4, figsize=(16, 7)); axes = axes.ravel()
for ax, (key, ylab) in zip(axes, panels):
    ys, es = [], []
    for cfg, n in CONFIGS:
        m, sd, h = ci95(agg[(cfg, n)][key]); ys.append(m); es.append(h)
    ax.errorbar(xs, ys, yerr=es, marker="o", capsize=4, lw=2)
    ax.set_xlabel("Number of vehicles"); ax.set_ylabel(ylab)
    ax.set_xticks(xs); ax.grid(alpha=0.3)
    if key in ("detRate", "pdr"):
        ax.set_ylim(-0.05, 1.05)
    if key == "rsuHandshakeCpuPerVehicleUs":
        ax.axhline(HANDSHAKE_US, color="gray", ls="--", lw=1,
                   label=f"modeled ref {HANDSHAKE_US:.0f}us")
        ax.legend(fontsize=7)
fig.suptitle("Scalability vs. vehicle count (mean +/- 95% CI over seeds) — real CPU/mem/PDR")
fig.tight_layout(rect=[0, 0, 1, 0.96])
fig.savefig(FIG / "scalability.pdf"); fig.savefig(FIG / "scalability.png", dpi=130)
print("wrote", FIG / "scalability.pdf")
