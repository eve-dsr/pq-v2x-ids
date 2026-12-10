#!/usr/bin/env python3
"""
make_revision_figures.py — figures for the revised manuscript, drawn from aggregate_v2.py summaries.

Every quantity is per run or per unique message, with the intervals the
revision reports: detection k/n with a Wilson 95 % interval, false positives
per unique benign BSM with a Wilson interval, false isolations per
vehicle-hour with a Garwood (exact Poisson) interval, RSU CPU per BSM the IDS
evaluated (aggregate_v2.py rsuCpuPerIdsBsmUs) with a t-based 95 % interval. The submitted build and the revised build are drawn
side by side; a build that was not run at a fleet size is simply absent.

  make_revision_figures.py --out DIR \\
      --ablation  SUBMITTED_ABLATION.json REVISED_ABLATION.json \\
      [--scale    SUBMITTED_SCALE.json    REVISED_SCALE.json]

Writes ablation_revision.{pdf,png} and, with --scale, scalability_revision.{pdf,png}.
"""
import argparse
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

# Two categorical slots (validated: CVD ΔE 24.7, normal-vision ΔE 33.6 on white).
BUILDS = [("submitted", "Submitted build", "#eb6834"),
          ("revised", "Revised build", "#2a78d6")]
INK, INK2, GRID = "#0b0b0b", "#52514e", "#e4e3df"

plt.rcParams.update({
    "font.size": 11, "axes.labelsize": 11, "axes.titlesize": 11.5,
    "xtick.labelsize": 10, "ytick.labelsize": 10, "legend.fontsize": 10,
    "axes.edgecolor": INK2, "axes.labelcolor": INK, "text.color": INK,
    "xtick.color": INK2, "ytick.color": INK2,
    "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.8, "grid.linestyle": "-",
    "axes.axisbelow": True, "axes.spines.top": False, "axes.spines.right": False,
    "savefig.bbox": "tight", "savefig.dpi": 220, "figure.dpi": 110,
})
MARK = dict(marker="o", markersize=6.5, markeredgecolor="white", markeredgewidth=1.4,
            linestyle="none", zorder=3)
ERR = dict(elinewidth=1.5, capsize=0, zorder=2)

ABLATION_ROWS = [  # (config, label) — top to bottom
    ("Scale20", "Full pipeline"),
    ("Ab20-NoGeo", "No geographic layer"),
    ("Base20-PhysOnly", "Physics veto only"),
    ("Ab20-NoL6", "No Layer 6"),
    ("Base20-GeoOnly", "Geographic layer only"),
    ("Base20-MahalOnly", "Mahalanobis only"),
    ("Ab20-CryptoOnly", "Cryptography only"),
]
SCALE_ROWS = [("Scale06", 6), ("Scale12", 12), ("Scale20", 20), ("Scale50", 50)]
REPEATS_20 = {"Scale50"}  # attack fires at t~46 s, before the extra vehicles are heard


def load(paths):
    out = {}
    for key, p in zip(("submitted", "revised"), paths):
        out[key] = {s["config"]: s for s in json.loads(Path(p).read_text())} if p else {}
    return out


def save(fig, out, stem):
    for ext in ("pdf", "png"):
        fig.savefig(out / f"{stem}.{ext}")
    print(f"wrote {out / stem}.{{pdf,png}}")


def interval(value, lo_hi):
    lo, hi = lo_hi
    return [[max(0.0, value - lo)], [max(0.0, hi - value)]]


def ablation_figure(data, out):
    labels = [lab for _, lab in ABLATION_ROWS]
    fig, (ax_d, ax_i) = plt.subplots(1, 2, figsize=(9.6, 3.9), sharey=True,
                                     gridspec_kw={"width_ratios": [1.15, 1]})
    for j, (key, name, color) in enumerate(BUILDS):
        dy = -0.14 if j == 0 else 0.14
        for i, (cfg, _) in enumerate(ABLATION_ROWS):
            s = data[key].get(cfg)
            if not s or not s["runs_with_attack"]:
                continue
            y = i + dy
            ax_d.errorbar(s["det_rate"], y, xerr=interval(s["det_rate"], s["det_wilson"]),
                          color=color, **ERR)
            ax_d.plot(s["det_rate"], y, color=color, label=name, **MARK)
            v = s["isolations_per_vh"]
            ax_i.errorbar(v, y, xerr=interval(v, s["isolations_per_vh_ci"]), color=color, **ERR)
            ax_i.plot(v, y, color=color, **MARK)
    ax_d.set_yticks(range(len(labels)), labels)
    ax_d.invert_yaxis()
    ax_d.set_xlim(-0.03, 1.03)
    ax_d.set_xlabel("Fraction of runs detected")
    ax_d.set_title("Detection (Wilson 95 % interval)", loc="left")
    ax_i.set_xlabel("Honest vehicles isolated per vehicle-hour")
    ax_i.set_title("False isolations (Garwood 95 % interval)", loc="left")
    ax_i.set_xlim(left=-0.5)
    for ax in (ax_d, ax_i):
        ax.grid(axis="y", visible=False)
        ax.tick_params(axis="y", length=0)
    handles, labs = ax_d.get_legend_handles_labels()
    uniq = dict(zip(labs, handles))
    fig.legend(uniq.values(), uniq.keys(), loc="upper center", ncol=2, frameon=False,
               bbox_to_anchor=(0.55, 1.04))
    fig.tight_layout()
    save(fig, out, "ablation_revision")
    plt.close(fig)


def scale_figure(data, out):
    xs = {n: k for k, (_, n) in enumerate(SCALE_ROWS)}
    panels = [
        ("det", "Detection", "Fraction of runs detected", None),
        ("fpr", "False positives per unique benign BSM", r"Rate ($\times 10^{-4}$)", 1e4),
        ("iso", "Honest vehicles wrongly isolated", "Per vehicle-hour", None),
        ("cpu", "RSU CPU per evaluated BSM", r"$\mu$s", None),
    ]
    fig, axes = plt.subplots(1, 4, figsize=(13.2, 3.3))
    for ax, (kind, title, ylabel, scale) in zip(axes, panels):
        for j, (key, name, color) in enumerate(BUILDS):
            dx = -0.09 if j == 0 else 0.09
            for cfg, n in SCALE_ROWS:
                s = data[key].get(cfg)
                if not s:
                    continue
                x = xs[n] + dx
                if kind == "det":
                    if not s["runs_with_attack"]:
                        continue
                    v, ci = s["det_rate"], s["det_wilson"]
                elif kind == "fpr":
                    v, ci = s["fpr_unique"] * scale, [c * scale for c in s["fpr_unique_wilson"]]
                elif kind == "iso":
                    v, ci = s["isolations_per_vh"], s["isolations_per_vh_ci"]
                else:
                    if "rsuCpuPerIdsBsmUs" not in s:
                        continue
                    m, half = s["rsuCpuPerIdsBsmUs"]
                    v, ci = m, (m - half, m + half)
                ax.errorbar(x, v, yerr=interval(v, ci), color=color, **ERR)
                # Hollow: Scale50's attack fires before its extra vehicles enter, so it
                # repeats the 20-vehicle attack (state this in the figure caption).
                hollow = dict(markerfacecolor="white", markeredgecolor=color) if (
                    kind == "det" and cfg in REPEATS_20) else {}
                ax.plot(x, v, color=color, label=name if (kind == "det" and n == 6) else None,
                        **{**MARK, **hollow})
        ax.set_xticks(range(len(SCALE_ROWS)), [str(n) for _, n in SCALE_ROWS])
        ax.set_xlim(-0.5, len(SCALE_ROWS) - 0.5)
        ax.set_xlabel("Vehicles")
        ax.set_ylabel(ylabel)
        ax.set_title(title, loc="left")
        ax.grid(axis="x", visible=False)
        ax.set_ylim(bottom=0)
    axes[0].set_ylim(-0.03, 1.05)
    fig.legend(*axes[0].get_legend_handles_labels(), loc="upper center", ncol=2,
               frameon=False, bbox_to_anchor=(0.5, 1.07))
    fig.tight_layout()
    save(fig, out, "scalability_revision")
    plt.close(fig)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--ablation", nargs=2, metavar=("SUBMITTED", "REVISED"), required=True)
    ap.add_argument("--scale", nargs=2, metavar=("SUBMITTED", "REVISED"))
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)

    abl = load(a.ablation)
    if a.scale:
        scale = load(a.scale)
        for key in abl:  # the full pipeline at 20 vehicles is Scale20
            if "Scale20" in scale[key]:
                abl[key]["Scale20"] = scale[key]["Scale20"]
        scale_figure(scale, out)
    ablation_figure(abl, out)


if __name__ == "__main__":
    main()
