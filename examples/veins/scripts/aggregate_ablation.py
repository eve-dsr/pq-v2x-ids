#!/usr/bin/env python3
"""
aggregate_ablation.py  —  layer ablation + single-layer baselines at 20 vehicles.

For each IDS configuration, aggregates over seeds:
  * detRate  = per-seed binary (attacker BLOCKED by >=1 RSU) -> mean over seeds
  * fpr      = honest packets blocked / honest packets seen (packet-level)
  * attackDelivered = fraction of seeds where the attack BSM reached an RSU

Ablation (full 7-layer system, then layers removed):
  Full (7 layers)        = Scale20      (reused — identical config, no re-run)
  No-Geo (L5 off)        = Ab20-NoGeo
  No-L6 (phys/ML/drift)  = Ab20-NoL6
  Crypto-only            = Ab20-CryptoOnly
Single-layer baselines (only that one IDS layer active):
  Physics-only           = Base20-PhysOnly
  Mahalanobis-only       = Base20-MahalOnly
  Geographic-only        = Base20-GeoOnly

Writes results/figures/ablation.csv and ablation.{pdf,png}. Real data only.
"""
import glob, re, sqlite3, csv, math
from pathlib import Path
import numpy as np
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = Path(__file__).resolve().parent.parent
RES  = HERE / "results"
FIG  = RES / "figures"; FIG.mkdir(exist_ok=True)

# label -> config name used in results/ filenames
CONFIGS = [
    ("Full (7 layers)",   "Scale20"),
    ("No-Geo (L5 off)",   "Ab20-NoGeo"),
    ("No-L6 (phys+ML)",   "Ab20-NoL6"),
    ("Crypto-only",       "Ab20-CryptoOnly"),
    ("Physics-only",      "Base20-PhysOnly"),
    ("Mahalanobis-only",  "Base20-MahalOnly"),
    ("Geo-only",          "Base20-GeoOnly"),
]

def detection_fpr(cfg, run):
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

rows = []; summary = []
for label, cfg in CONFIGS:
    det, fpr, deliv = [], [], []
    runs = sorted(int(re.search(r"_run(\d+)_", p).group(1))
                  for p in glob.glob(str(RES / f"{cfg}_run*_rsu00.db")))
    for r in runs:
        d, fp, dl = detection_fpr(cfg, r)
        det.append(d); fpr.append(fp); deliv.append(dl)
    dm, ds, dh = ci95(det)
    fm, fs, fh = ci95(fpr)
    vm, vs, vh = ci95(deliv)
    rows.append([label, cfg, len(runs), "detRate", f"{dm:.4f}", f"{ds:.4f}", f"{dh:.4f}"])
    rows.append([label, cfg, len(runs), "fpr",     f"{fm:.6f}", f"{fs:.6f}", f"{fh:.6f}"])
    rows.append([label, cfg, len(runs), "attackDelivered", f"{vm:.4f}", f"{vs:.4f}", f"{vh:.4f}"])
    summary.append((label, len(runs), dm, dh, fm, fh, vm))

with open(FIG / "ablation.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["label", "config", "seeds", "metric", "mean", "std", "ci95_halfwidth"])
    w.writerows(rows)
print("wrote", FIG / "ablation.csv")
print(f"{'config':20s} {'seeds':>5s} {'detRate':>16s} {'FPR':>14s} {'delivered':>9s}")
for label, n, dm, dh, fm, fh, vm in summary:
    print(f"{label:20s} {n:5d}  {dm:5.3f}+/-{dh:5.3f}   {fm:8.6f}+/-{fh:7.6f}   {vm:5.3f}")

# ---- grouped bar chart: detection rate + FPR per config ----
labels = [s[0] for s in summary]
det_m  = [s[2] for s in summary]; det_e = [s[3] for s in summary]
fpr_m  = [s[4] for s in summary]; fpr_e = [s[5] for s in summary]
x = np.arange(len(labels))
fig, (a1, a2) = plt.subplots(1, 2, figsize=(15, 5))
a1.bar(x, det_m, yerr=det_e, capsize=4, color="#2c7fb8")
a1.set_xticks(x); a1.set_xticklabels(labels, rotation=30, ha="right")
a1.set_ylabel("Detection rate"); a1.set_ylim(0, 1.05)
a1.set_title("Detection rate by IDS configuration (20 veh)"); a1.grid(axis="y", alpha=0.3)
a2.bar(x, fpr_m, yerr=fpr_e, capsize=4, color="#d95f0e")
a2.set_xticks(x); a2.set_xticklabels(labels, rotation=30, ha="right")
a2.set_ylabel("False-positive rate")
a2.set_title("False-positive rate by IDS configuration (20 veh)"); a2.grid(axis="y", alpha=0.3)
fig.tight_layout()
fig.savefig(FIG / "ablation.pdf"); fig.savefig(FIG / "ablation.png", dpi=130)
print("wrote", FIG / "ablation.pdf")
