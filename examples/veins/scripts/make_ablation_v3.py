#!/usr/bin/env python3
"""
make_ablation_v3.py — Figure "ablation" of the revised paper, final build (results_v3).

Same layout and style as the submitted figure (make_paper_figures.py, "Figure 2 — layer
ablation + single-layer baselines"): two horizontal-bar panels, the same seven rows in the same
order, the same colours and fonts. Only the data and the interval type change:
  (a) detection: k/n over the runs in which the report reached an RSU, Wilson 95 %;
      bar colour = the layer that blocked it (from blocking_verdict_runs)
  (b) false-positive rate: benign BSMs falsely blocked per unique benign BSM
      (x 10^-6), Wilson 95 % (all zero in the final build; the bar shows the bound)
The Full row is Scale20, as in Table tab:ablation_multi.

  make_ablation_v3.py OUT_DIR      -> OUT_DIR/ablation.{pdf,png}
"""
import json
import math
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.patches import Patch

ROOT = Path(__file__).resolve().parent.parent / "results_v3"

# ---- style of the submitted figure (make_paper_figures.py) ------------------
plt.rcParams.update({
    "font.size": 13, "axes.titlesize": 13.5, "axes.labelsize": 13,
    "xtick.labelsize": 12, "ytick.labelsize": 12, "legend.fontsize": 11.5,
    "axes.grid": True, "grid.alpha": 0.30, "grid.linestyle": "--",
    "axes.axisbelow": True, "axes.edgecolor": "0.4",
    "figure.dpi": 150, "savefig.bbox": "tight", "savefig.dpi": 200,
    "pdf.fonttype": 42, "ps.fonttype": 42,
})
GREEN, ORANGE, RED = "#2ca02c", "#ff7f0e", "#d62728"

ROWS = [  # (config, label) top -> bottom, the submitted figure's order and labels
    ("Scale20", "Full (7 layers)"),
    ("Ab20-NoGeo", "No geo (L5 off)"),
    ("Ab20-NoL6", "No L6 (phys/ML off)"),
    ("Ab20-CryptoOnly", "Crypto only (L0–L4)"),
    ("Base20-PhysOnly", "Physics only"),
    ("Base20-GeoOnly", "Geographic only"),
    ("Base20-MahalOnly", "Mahalanobis only"),
]
LAYER = {"BLOCK_FAKE_CONG": ("Layer 5 (geographic)", ORANGE),
         "BLOCK_PHYS": ("Layer 6 physics veto", GREEN)}


def wilson(k, n, z=1.96):
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def load():
    rows = {}
    for name in ("summary_ablation", "summary_scale"):
        for s in json.loads((ROOT / name / "summary.json").read_text()):
            rows[s["config"]] = s
    return rows


def main(out):
    data = load()
    y = np.arange(len(ROWS))[::-1]
    det, dlo, dhi, cols, klab, fp, fhi, flab = [], [], [], [], [], [], [], []
    for cfg, _ in ROWS:
        s = data[cfg]
        k, n = s["detected"], s["runs_with_attack"]
        lo, hi = wilson(k, n)
        det.append(k / n); dlo.append(k / n - lo); dhi.append(hi - k / n)
        verdicts = s.get("blocking_verdict_runs") or {}
        assert len(verdicts) <= 1, (cfg, verdicts)   # one deciding layer per configuration
        cols.append(LAYER[next(iter(verdicts))][1] if verdicts else RED)
        klab.append(f"{k}/{n}")
        f, b = s["fp_msgs"], s["benign_msgs"]
        flo, fh = wilson(f, b)
        fp.append(f / b * 1e6); fhi.append(fh * 1e6 - f / b * 1e6)
        flab.append(f"{f} of {b:,}")
        print(f"{cfg:18s} {k}/{n} [{lo:.2f}, {hi:.2f}] {verdicts}  fp {f}/{b} <{fh:.2e}")

    fig, (axA, axB) = plt.subplots(1, 2, figsize=(13.5, 5.0), sharey=True)

    axA.barh(y, det, xerr=[dlo, dhi], color=cols, height=0.64, capsize=5,
             error_kw=dict(lw=1.5, ecolor="black"), zorder=3)
    axA.set_yticks(y)
    axA.set_yticklabels([lab for _, lab in ROWS])
    axA.set_xlim(0, 1.34)
    axA.set_xlabel("Detection rate (runs in which the report reached an RSU)")
    axA.set_title("(a) Detection rate", loc="left", fontweight="bold")
    axA.grid(axis="y", visible=False)
    for yi, v, h, t in zip(y, det, dhi, klab):
        axA.text(v + h + 0.04, yi, t, va="center", ha="left", fontsize=11)

    axB.barh(y, fp, xerr=[[0] * len(fp), fhi], color=cols, height=0.64, capsize=5,
             error_kw=dict(lw=1.5, ecolor="black"), zorder=3)
    axB.set_xlim(0, 10.5)
    axB.set_xlabel(r"Benign BSMs falsely blocked (per unique BSM, $\times10^{-6}$)")
    axB.set_title("(b) False-positive rate", loc="left", fontweight="bold")
    axB.grid(axis="y", visible=False)
    for yi, v, h, t in zip(y, fp, fhi, flab):
        axB.text(v + h + 0.25, yi, t, va="center", ha="left", fontsize=11)

    fig.legend(handles=[Patch(facecolor=ORANGE, label="detected by Layer 5 (geographic)"),
                        Patch(facecolor=GREEN, label="detected by the Layer 6 physics veto")],
               loc="lower center", ncol=2, frameon=False, bbox_to_anchor=(0.5, -0.01))
    fig.suptitle("Layer ablation and single-layer baselines at 20 vehicles"
                 "\n(20 runs per configuration; Wilson 95% intervals)",
                 fontsize=13.5, y=0.97, fontweight="bold")
    fig.subplots_adjust(left=0.14, right=0.97, top=0.80, bottom=0.22, wspace=0.06)
    out.mkdir(parents=True, exist_ok=True)
    for ext in ("pdf", "png"):
        fig.savefig(out / f"ablation.{ext}")
    print(f"wrote {out}/ablation.{{pdf,png}}")


if __name__ == "__main__":
    main(Path(sys.argv[1]) if len(sys.argv) > 1 else Path("."))
