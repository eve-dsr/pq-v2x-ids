#!/usr/bin/env python3
"""
make_ablation_split_v3.py - Figure "ablation" as two separate images, final build (results_v3).

The co-author's manuscript places the ablation figure as two subfigures side by side:
  \\begin{subfigure}[t]{0.53\\columnwidth} Fig7/Ablation.png   (a) Detection rate by IDS configuration
  \\begin{subfigure}[t]{0.4\\columnwidth}  Fig7/Ablation1.png  (b) False isolations per vehicle-hour
This script writes those two files from the same summary.json as Table tab:ablation_multi:
  (a) detection: k/n over the runs in which the report reached an RSU, Wilson 95 %;
      bar colour and label = the layer that blocked it (from blocking_verdict_runs)
  (b) honest vehicles isolated per vehicle-hour, Garwood 95 % (all zero in the final build;
      the bar is the upper bound)
Both images have the same height when placed at 0.53 and 0.40 of the column width, and the
same top/bottom margins, so their rows line up. The row order is that of Table tab:ablation_multi.
No bbox="tight": the canvas size is fixed so the two heights stay equal.

  make_ablation_split_v3.py OUT_DIR   -> OUT_DIR/Ablation.{png,pdf}, OUT_DIR/Ablation1.{png,pdf}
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

plt.rcParams.update({
    "font.size": 8, "axes.labelsize": 8, "xtick.labelsize": 7.5, "ytick.labelsize": 7.5,
    "legend.fontsize": 7.5, "axes.grid": True, "grid.alpha": 0.30, "grid.linestyle": "--",
    "axes.axisbelow": True, "axes.edgecolor": "0.4", "savefig.dpi": 300,
    "pdf.fonttype": 42, "ps.fonttype": 42,
})
GREEN, ORANGE, GREY = "#2ca02c", "#ff7f0e", "0.35"

ROWS = [  # (config, label) top -> bottom, order of Table tab:ablation_multi
    ("Scale20", "Full (all layers)"),
    ("Ab20-NoGeo", "No geographic (L5 off)"),
    ("Ab20-NoL6", "No L6 (physics/ML/drift off)"),
    ("Ab20-CryptoOnly", "Crypto-only (L0–L4)"),
    ("Base20-PhysOnly", "Physics-only"),
    ("Base20-MahalOnly", "Mahalanobis-only"),
    ("Base20-GeoOnly", "Geographic-only"),
]
LAYER = {"BLOCK_FAKE_CONG": ("L5", ORANGE), "BLOCK_PHYS": ("physics", GREEN)}

H = 2.7                       # common height (in)
WA = 3.9                      # width of (a)
WB = WA * 0.40 / 0.53         # width of (b): same height at 0.53 / 0.40 column width
TOP, BOTTOM = 0.84, 0.17      # identical vertical margins -> rows line up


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
    out.mkdir(parents=True, exist_ok=True)

    # ---------------- (a) detection rate ----------------
    det, dlo, dhi, cols, labs = [], [], [], [], []
    for cfg, _ in ROWS:
        s = data[cfg]
        k, n = s["detected"], s["runs_with_attack"]
        lo, hi = wilson(k, n)
        verdicts = s.get("blocking_verdict_runs") or {}
        assert len(verdicts) <= 1, (cfg, verdicts)
        layer, col = LAYER[next(iter(verdicts))] if verdicts else (None, GREY)
        det.append(k / n); dlo.append(k / n - lo); dhi.append(hi - k / n); cols.append(col)
        labs.append(f"{k}/{n}" + (f" ({layer})" if layer else ""))
        print(f"(a) {cfg:17s} {k}/{n} Wilson [{lo:.2f}, {hi:.2f}] {verdicts}")

    fig = plt.figure(figsize=(WA, H))
    ax = fig.add_axes([0.40, BOTTOM, 0.58, TOP - BOTTOM])
    ax.barh(y, det, xerr=[dlo, dhi], color=cols, height=0.62, capsize=2.5,
            error_kw=dict(lw=0.9, ecolor="black"), zorder=3)
    ax.set_yticks(y)
    ax.set_yticklabels([lab for _, lab in ROWS])
    ax.set_ylim(-0.6, len(ROWS) - 0.4)
    ax.set_xlim(0, 1.55)
    ax.set_xticks([0, 0.25, 0.5, 0.75, 1.0])
    ax.set_xlabel("Detection rate (runs with delivery)")
    ax.grid(axis="y", visible=False)
    for yi, v, h, t in zip(y, det, dhi, labs):
        ax.text(v + h + 0.03, yi, t, va="center", ha="left", fontsize=7.5)
    fig.legend(handles=[Patch(facecolor=ORANGE, label="blocked by Layer 5 (geographic)"),
                        Patch(facecolor=GREEN, label="blocked by Layer 6 physics veto")],
               loc="upper center", ncol=1, frameon=False, bbox_to_anchor=(0.62, 1.0),
               handlelength=1.2, borderaxespad=0.2, labelspacing=0.25)
    for ext in ("png", "pdf"):
        fig.savefig(out / f"Ablation.{ext}")
    plt.close(fig)

    # ---------------- (b) false isolations per vehicle-hour ----------------
    val, up, labs = [], [], []
    for cfg, _ in ROWS:
        s = data[cfg]
        lo, hi = s["isolations_per_vh_ci"]
        val.append(s["isolations_per_vh"]); up.append(hi - s["isolations_per_vh"])
        labs.append(f"{s['isolated_honest']} in {s['vehicle_hours']:.1f} veh-h")
        print(f"(b) {cfg:17s} isolated {s['isolated_honest']} / {s['vehicle_hours']:.2f} veh-h "
              f"Garwood [{lo:.3f}, {hi:.3f}]")

    fig = plt.figure(figsize=(WB, H))
    ax = fig.add_axes([0.06, BOTTOM, 0.90, TOP - BOTTOM])
    ax.errorbar(val, y, xerr=[[0] * len(val), up], fmt="o", color="black", ms=3.5,
                capsize=2.5, lw=0.9, zorder=3)
    ax.set_yticks(y)
    ax.set_yticklabels([])
    ax.set_ylim(-0.6, len(ROWS) - 0.4)
    ax.set_xlim(-0.005, 0.30)
    ax.set_xticks([0, 0.1, 0.2, 0.3])
    ax.set_xlabel("Honest vehicles isolated per vehicle-hour")
    ax.grid(axis="y", visible=False)
    for yi, v, u, t in zip(y, val, up, labs):
        ax.text(v + u + 0.008, yi, t, va="center", ha="left", fontsize=7.5)
    fig.text(0.06, TOP + 0.03, "Garwood 95% upper bound shown", fontsize=7, color="0.3",
             ha="left", va="bottom")
    for ext in ("png", "pdf"):
        fig.savefig(out / f"Ablation1.{ext}")
    plt.close(fig)
    print(f"wrote {out}/Ablation.{{png,pdf}} and {out}/Ablation1.{{png,pdf}}")


if __name__ == "__main__":
    main(Path(sys.argv[1]) if len(sys.argv) > 1 else Path("."))
