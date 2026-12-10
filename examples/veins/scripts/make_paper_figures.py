#!/usr/bin/env python3
"""
make_paper_figures.py — regenerate the paper's data-driven figures from
the completed 20-seed run data, in ONE consistent publication style.

Reads (already aggregated, real data only):
  results/figures/scalability.csv   (scalability: per-metric, per-vehicle-count, 20 seeds)
  results/figures/ablation.csv      (ablation/baselines: per-config detection + FPR, 20 seeds)

Writes (to BOTH results/figures/ and ~/paper/figures/ so the paper picks them up):
  scalability.{pdf,png}   every metric vs. number of vehicles (6/12/20)
  ablation.{pdf,png}      detection + FPR per IDS configuration
  roc_baselines.{pdf,png} upgraded with the SAME ablation figure (the new-data
                          replacement for the earlier flat single-corner ROC;
                          the main paper already \includegraphics it)

Also removes the stale, inconsistent-style roc_baselines_new.{pdf,png}.
"""
import csv
from pathlib import Path
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Patch

RES_FIG = Path(__file__).resolve().parent.parent / "results" / "figures"
PAPER_FIG = Path.home() / "paper" / "figures"
OUT_DIRS = [d for d in (RES_FIG, PAPER_FIG) if d.exists() or d == RES_FIG]
PAPER_FIG.mkdir(parents=True, exist_ok=True)

# ---- ONE shared, consistent, publication style -----------------------------
plt.rcParams.update({
    "font.size": 13,
    "axes.titlesize": 13.5,
    "axes.labelsize": 13,
    "xtick.labelsize": 12,
    "ytick.labelsize": 12,
    "legend.fontsize": 11.5,
    "axes.grid": True,
    "grid.alpha": 0.30,
    "grid.linestyle": "--",
    "axes.axisbelow": True,
    "axes.edgecolor": "0.4",
    "figure.dpi": 150,
    "savefig.bbox": "tight",
    "savefig.dpi": 200,
})
ACCENT = "#2c7fb8"        # primary line/marker colour (used everywhere)
GREEN  = "#2ca02c"        # detects
ORANGE = "#ff7f0e"        # geo-carried / partial
RED    = "#d62728"        # fails


def save(fig, stem):
    for d in {RES_FIG, PAPER_FIG}:
        fig.savefig(d / f"{stem}.pdf")
        fig.savefig(d / f"{stem}.png")
    print(f"wrote {stem}.{{pdf,png}}  ->  {RES_FIG}  &  {PAPER_FIG}")


# ============================================================================
# Figure 1 — scalability: every metric vs. number of vehicles
# ============================================================================
S = {}
for r in csv.DictReader(open(RES_FIG / "scalability.csv")):
    S[(r["config"], r["metric"])] = (float(r["mean"]), float(r["ci95_halfwidth"]))

cfgs = [("Scale06", 6), ("Scale12", 12), ("Scale20", 20)]
xs = [n for _, n in cfgs]


def series(metric, scale=1.0):
    ys = [S[(c, metric)][0] / scale for c, _ in cfgs]
    es = [S[(c, metric)][1] / scale for c, _ in cfgs]
    return ys, es


def vlabel(v):
    """Readable point label: integers for big numbers, decimals for small."""
    av = abs(v)
    if av >= 100:
        return f"{v:,.0f}"
    if av >= 10:
        return f"{v:.1f}"
    if av >= 1:
        return f"{v:.2f}"
    return f"{v:.3g}"


# (metric key, y-label, scale divisor, panel tag)
panels = [
    ("rsuHandshakeCpuPerVehicleUs", "TLS handshake CPU\nper vehicle ($\\mu$s)", 1.0,    "(a)"),
    ("rsuBsmOnlyCpuPerBsmUs",       "IDS+crypto CPU\nper BSM ($\\mu$s)",         1.0,    "(b)"),
    ("rsuCpuUtilization",           "RSU CPU utilisation\n(cores)",              1.0,    "(c)"),
    ("procPeakRssKb",               "RSU peak memory\n(MB)",                     1000.0, "(d)"),
    ("pdr",                         "Packet-delivery ratio",                     1.0,    "(e)"),
    ("detRate",                     "Detection rate",                            1.0,    "(f)"),
    ("fpr",                         "False-positive rate\n($\\times10^{-4}$)",   1e-4,   "(g)"),
]

fig, axes = plt.subplots(2, 4, figsize=(17, 8.4))
axes = axes.ravel()
for ax, (key, ylab, sc, tag) in zip(axes, panels):
    ys, es = series(key, sc)
    ax.errorbar(xs, ys, yerr=es, marker="o", ms=8, lw=2.2, capsize=6,
                capthick=1.6, color=ACCENT, ecolor="0.30", mfc="white",
                mec=ACCENT, mew=2.0, zorder=3)
    ax.set_xlabel("Number of vehicles")
    ax.set_ylabel(ylab)
    ax.set_xticks(xs)
    ax.set_xlim(3, 23)
    ax.set_title(tag, loc="left", fontweight="bold", color="0.35")
    if key in ("pdr", "detRate"):
        ax.set_ylim(-0.03, 1.06)
    # value labels at each marker
    for x, y, e in zip(xs, ys, es):
        ax.annotate(vlabel(y), (x, y), textcoords="offset points",
                    xytext=(0, 11), ha="center", fontsize=10.5, color="0.25")

# 8th cell: clean summary / reading guide (not a cramped panel)
ax = axes[-1]
ax.axis("off")
ax.text(0.02, 0.95,
        "Scalability vs. fleet size",
        ha="left", va="top", fontsize=14, fontweight="bold")
ax.text(0.02, 0.80,
        "Mean $\\pm$ 95% CI over 20 seeds\n"
        "(300 s, $\\alpha=2.0$, 1 attacker = V6)\n\n"
        "Compute (a–d) scales comfortably:\n"
        "CPU $\\leq 0.11$ core, memory $\\leq 108$ MB.\n\n"
        "The bottleneck is the shared 6 Mbps\n"
        "DSRC channel — PDR (e) falls from\n"
        "99.1% to 90.1% as beacon load rises.\n\n"
        "Detection (f) is 1.0 at 6 veh, easing to\n"
        "0.75–0.95 as the slower corridor lets the\n"
        "attacker's fixed 3 m/s claim evade the\n"
        "geographic threshold; FPR (g) stays\n"
        "$\\leq 6\\times10^{-4}$.",
        ha="left", va="top", fontsize=11.0, linespacing=1.45,
        bbox=dict(boxstyle="round,pad=0.6", fc="#f4f7fa", ec="0.6"))

fig.suptitle("Scalability of the seven-layer pipeline with vehicle density "
             "(6 / 12 / 20 vehicles)", fontsize=15.5, y=0.995, fontweight="bold")
fig.tight_layout(rect=[0, 0, 1, 0.965])
save(fig, "scalability")
plt.close(fig)


# ============================================================================
# Figure 2 — layer ablation + single-layer baselines (single canonical figure, one style)
#            Also written over roc_baselines.{pdf,png}: this is the new-data
#            replacement for the earlier flat single-corner ROC.
# ============================================================================
A = {}
for r in csv.DictReader(open(RES_FIG / "ablation.csv")):
    A.setdefault(r["label"], {})[r["metric"]] = (float(r["mean"]),
                                                 float(r["ci95_halfwidth"]))

# top -> bottom, grouped: full pipeline, then ablations, then single-layer
order = ["Full (7 layers)", "No-Geo (L5 off)", "No-L6 (phys+ML)", "Crypto-only",
         "Physics-only", "Geo-only", "Mahalanobis-only"]
short = {
    "Full (7 layers)":  "Full (7 layers)",
    "No-Geo (L5 off)":  "No geo (L5 off)",
    "No-L6 (phys+ML)":  "No L6 (phys/ML off)",
    "Crypto-only":      "Crypto only (L0–L4)",
    "Physics-only":     "Physics only",
    "Geo-only":         "Geographic only",
    "Mahalanobis-only": "Mahalanobis only",
}
det  = [A[k]["detRate"][0]       for k in order]
detc = [A[k]["detRate"][1]       for k in order]
fpr  = [A[k]["fpr"][0] * 1e4     for k in order]
fprc = [A[k]["fpr"][1] * 1e4     for k in order]


def col(v):
    return RED if v < 0.5 else (GREEN if v > 0.975 else ORANGE)


cols = [col(v) for v in det]
y = np.arange(len(order))[::-1]

fig, (axA, axB) = plt.subplots(1, 2, figsize=(13.5, 5.0), sharey=True)

axA.barh(y, det, xerr=detc, color=cols, height=0.64, capsize=5,
         error_kw=dict(lw=1.5, ecolor="black"), zorder=3)
axA.set_yticks(y)
axA.set_yticklabels([short[k] for k in order])
axA.set_xlim(0, 1.34)
axA.set_xlabel("Detection rate")
axA.set_title("(a) Detection rate", loc="left", fontweight="bold")
axA.grid(axis="y", visible=False)
for yi, v, c in zip(y, det, detc):
    axA.text(v + c + 0.04, yi, f"{v:.2f}", va="center", ha="left", fontsize=11)

axB.barh(y, fpr, xerr=fprc, color=cols, height=0.64, capsize=5,
         error_kw=dict(lw=1.5, ecolor="black"), zorder=3)
axB.set_xlim(0, 8.6)
axB.set_xlabel(r"False-positive rate ($\times10^{-4}$)")
axB.set_title("(b) False-positive rate", loc="left", fontweight="bold")
axB.grid(axis="y", visible=False)
for yi, v, c in zip(y, fpr, fprc):
    axB.text(v + c + 0.2, yi, f"{v:.2f}" if v > 0 else "0",
             va="center", ha="left", fontsize=11)

axA.legend(handles=[Patch(facecolor=GREEN,  label="detects (1.00)"),
                    Patch(facecolor=ORANGE, label="geo-carried (0.95)"),
                    Patch(facecolor=RED,    label="fails (0.00)")],
           loc="lower right", framealpha=0.96)

fig.suptitle("Layer ablation and single-layer baselines at 20 vehicles "
             "\n(mean $\\pm$ 95% CI over 20 seeds)",
             fontsize=13.5, y=1.02, fontweight="bold")
fig.tight_layout(rect=[0, 0, 1, 0.94])
save(fig, "ablation")
save(fig, "roc_baselines")   # upgrade the paper's existing flat figure in place
plt.close(fig)


# ============================================================================
# Cleanup — remove the stale duplicate-style file
# ============================================================================
for stem in ("roc_baselines_new",):
    for d in {RES_FIG, PAPER_FIG}:
        for ext in (".pdf", ".png"):
            p = d / f"{stem}{ext}"
            if p.exists():
                p.unlink()
                print(f"removed stale {p}")
