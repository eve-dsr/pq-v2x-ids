#!/usr/bin/env python3
"""
make_scalability_v3.py — Figure 7 (scalability vs. fleet size) for the revised
manuscript, from the final-build runs in results_v3 (aggregate_v2.py summaries).

Same seven panels as the submitted figure (make_paper_figures.py), extended to
50 vehicles and drawn with the revised definitions:
  (a) handshake CPU per vehicle at the CORE RSU (coreHandshakeCpuPerVehicleUs)
  (b) RSU CPU per BSM the IDS evaluated (rsuCpuPerIdsBsmUs)
  (c) RSU CPU utilization (mean over RSUs), (d) peak memory of the simulation process
      (getrusage ru_maxrss: the whole process, not one RSU), (e) RSU PDR
  (f) detection: runs in which the false report reached an RSU, Wilson 95 %;
      the attack at the 50-vehicle peak (Late50) is drawn beside it
  (g) benign BSMs falsely blocked per unique BSM, Wilson 95 %
(a)-(e): mean +- 95 % CI over 20 runs, as aggregate_v2.py reports them.

  make_scalability_v3.py [--results results_v3] [--out results_v3/figures] [--separate]

Without --separate: scalability_v3.{pdf,png}, all panels in one figure.
With --separate: also fig7/fig7{a..g}_*.{eps,pdf,png}, one single-column figure
per panel (fonts embedded as Type 42, no transparency, which EPS cannot hold).
"""
import argparse
import json
import math
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ACCENT, PEAK = "#2c7fb8", "#eb6834"   # same blue as the submitted figure; orange for the peak-load point
SIZES = [("Scale06", 6), ("Scale12", 12), ("Scale20", 20), ("Scale50", 50)]

plt.rcParams.update({
    "axes.grid": True, "grid.color": "#e4e3df", "grid.linewidth": 0.8,
    "axes.axisbelow": True, "axes.spines.top": False, "axes.spines.right": False,
    "savefig.bbox": "tight", "savefig.dpi": 200,
    "ps.fonttype": 42, "pdf.fonttype": 42,   # embed outline fonts, not Type 3
})

# Sizes for the combined figure and for one panel at single-column width.
COMBINED = dict(font=12, label=12.5, tick=11, legend=10, value=10.5, note=9.5, ms=8, lw=2, cap=5, mew=2)
SINGLE = dict(font=8.5, label=9, tick=8, legend=7, value=7.5, note=7, ms=5, lw=1.4, cap=3, mew=1.4)

PANELS = [  # key, y-label, scale, tag, file stem
    ("coreHandshakeCpuPerVehicleUs", "Handshake CPU per vehicle\nat the CORE RSU ($\\mu$s)", 1.0, "(a)", "fig7a_handshake_cpu"),
    ("rsuCpuPerIdsBsmUs", "RSU CPU per\nevaluated BSM ($\\mu$s)", 1.0, "(b)", "fig7b_cpu_per_bsm"),
    ("rsuCpuUtilization", "Mean RSU CPU utilization\n($\\times10^{-3}$ cores)", 1e-3, "(c)", "fig7c_cpu_utilization"),
    ("procPeakRssMB", "Simulation process\npeak memory (MB)", 1.0, "(d)", "fig7d_peak_memory"),
    ("pdr", "RSU packet-delivery ratio", 1.0, "(e)", "fig7e_pdr"),
]


def wilson(k, n, z=1.96):
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def vlabel(v):
    av = abs(v)
    if av >= 100:
        return f"{v:,.0f}"
    if av >= 10:
        return f"{v:.1f}"
    if av >= 1:
        return f"{v:.2f}"
    return f"{v:.3g}"


def label(ax, st, x, y, text, below=False):
    """Value label just beyond the error bar, on an opaque white patch."""
    ax.annotate(text, (x, y), textcoords="offset points", xytext=(0, -5 if below else 5),
                ha="center", va="top" if below else "bottom", fontsize=st["value"], color="0.2",
                bbox=dict(boxstyle="round,pad=0.12", fc="white", ec="none"), zorder=4)


def series(ax, st, xs, ys, err, **kw):
    ax.errorbar(xs, ys, yerr=err, marker="o", ms=st["ms"], lw=st["lw"], capsize=st["cap"],
                capthick=st["lw"] * 0.75, color=ACCENT, ecolor="0.35", mfc="white", mec=ACCENT,
                mew=st["mew"], zorder=3, **kw)


def finish(ax, st, xs, ylabel, tag=None):
    ax.set_ylabel(ylabel, fontsize=st["label"])
    ax.set_xlabel("Number of vehicles", fontsize=st["label"])
    ax.set_xticks(xs)
    ax.set_xlim(2, 57)
    ax.tick_params(labelsize=st["tick"])
    if tag:
        ax.set_title(tag, loc="left", fontweight="bold", color="0.35", fontsize=st["label"] + 0.5)


def draw_resource(ax, st, S, xs, key, ylab, sc, tag=None):
    ys = [s[key][0] / sc for s in S]
    es = [s[key][1] / sc for s in S]
    series(ax, st, xs, ys, es)
    for i, (x, y, e) in enumerate(zip(xs, ys, es)):
        # below the point where the line rises to it from the left and away from it to the right
        nxt = ys[i + 1] if i + 1 < len(ys) else None
        prv = ys[i - 1] if i else None
        below = (nxt is not None and nxt > y) and (prv is None or prv > y)
        label(ax, st, x, y - e if below else y + e, vlabel(y), below)
    if key == "pdr":
        ax.set_ylim(0, 1.1)
    else:
        lo = min(y - e for y, e in zip(ys, es)); hi = max(y + e for y, e in zip(ys, es))
        ax.set_ylim(lo - 0.25 * (hi - lo), hi + 0.25 * (hi - lo))
    finish(ax, st, xs, ylab, tag)


def draw_detection(ax, st, S, xs, tag=None):
    """k/n over runs in which the false report reached an RSU, and the peak-load configuration."""
    det = [(s["detected"], s["runs_with_attack"]) for s in S]
    ci = [wilson(k, n) for k, n in det]
    ys = [k / n for k, n in det]
    series(ax, st, xs, ys, [[y - lo for y, (lo, _) in zip(ys, ci)], [hi - y for y, (_, hi) in zip(ys, ci)]],
           label="attack at $t\\approx46$ s (all sizes)")
    for i, (x, (k, n), (lo_, _)) in enumerate(zip(xs, det, ci)):
        label(ax, st, x, lo_ if i == 1 else 1.0, f"{k}/{n}", below=(i == 1))
    # Peak-load configuration: 16/16 (15 at Layer 5, 1 at Layer 2 before logging; letter check 2.32).
    k_pk, n_pk = 16, 16
    lo_pk, hi_pk = wilson(k_pk, n_pk)
    ax.errorbar([53.5], [1.0], yerr=[[1.0 - lo_pk], [hi_pk - 1.0]], marker="D", ms=st["ms"] - 1, lw=0,
                elinewidth=st["lw"] * 0.75, capsize=st["cap"], capthick=st["lw"] * 0.75, color=PEAK,
                ecolor=PEAK, mfc="white", mec=PEAK, mew=st["mew"], zorder=3,
                label="50 veh., attack at the peak ($t\\approx79$ s)")
    label(ax, st, 53.5, lo_pk, f"{k_pk}/{n_pk}", below=True)
    ax.set_ylim(0, 1.13)
    ax.legend(loc="lower left", frameon=False, fontsize=st["legend"])
    finish(ax, st, xs, "Detection rate\n(runs with delivery)", tag)


def draw_false_blocks(ax, st, S, xs, tag=None):
    """Benign BSMs falsely blocked, per unique BSM, x 10^-6, Wilson 95 %."""
    fp = [(s["fp_msgs"], s["benign_msgs"]) for s in S]
    ys = [k / n * 1e6 for k, n in fp]
    lo = [wilson(k, n)[0] * 1e6 for k, n in fp]
    hi = [wilson(k, n)[1] * 1e6 for k, n in fp]
    series(ax, st, xs, ys, [[y - l for y, l in zip(ys, lo)], [h - y for y, h in zip(ys, hi)]])
    for x, (k, n), h in zip(xs, fp, hi):
        side = x == 20   # 12 and 20 sit close together: put the 20-vehicle count beside its whisker
        edge = x == xs[0]   # the leftmost count would run into the y-axis labels: let it extend right
        ax.annotate(f"{k} of\n{n:,}", (x, h), textcoords="offset points",
                    xytext=(6, -2) if side else (-2, 4) if edge else (0, 4),
                    ha="left" if side or edge else "center", va="center" if side else "bottom",
                    fontsize=st["note"], color="0.2", linespacing=1.1,
                    bbox=dict(boxstyle="round,pad=0.12", fc="white", ec="none"), zorder=4)
    ax.set_ylim(-0.8, 19.5)
    finish(ax, st, xs, "Benign BSMs falsely blocked\n(per unique BSM, $\\times10^{-6}$)", tag)


def combined(S, xs, out):
    st = COMBINED
    fig, axes = plt.subplots(2, 4, figsize=(17.5, 8.6))
    axes = axes.ravel()
    for ax, (key, ylab, sc, tag, _) in zip(axes, PANELS):
        draw_resource(ax, st, S, xs, key, ylab, sc, tag)
    draw_detection(axes[5], st, S, xs, "(f)")
    draw_false_blocks(axes[6], st, S, xs, "(g)")

    # (h) reading guide.
    cpu = [s["rsuCpuPerIdsBsmUs"][0] for s in S]
    util = max(s["rsuCpuUtilization"][0] for s in S)
    busy = [s["channelBusy"][0] * 100 for s in S]
    pdr = [s["pdr"][0] for s in S]
    ax = axes[7]
    ax.axis("off")
    ax.text(0.0, 0.98, "Scalability vs. fleet size", ha="left", va="top", fontsize=14, fontweight="bold")
    ax.text(0.0, 0.86,
            "Final build, 20 runs per size\n"
            "(300 s, one attacker = V6).\n"
            "(a)-(e): mean $\\pm$ 95% CI;\n"
            "(f), (g): Wilson 95% intervals.\n\n"
            f"Compute stays small: an RSU uses\n{util:.3f} core or less on average,\nand CPU per evaluated BSM is flat\n"
            f"({min(cpu):.0f}-{max(cpu):.0f} $\\mu$s).\n\n"
            f"The channel is the bottleneck: busy\n{busy[0]:.0f}% $\\rightarrow$ {busy[-1]:.0f}% of the time, PDR\n"
            f"{pdr[0]:.2f} $\\rightarrow$ {pdr[-1]:.2f}, mostly from per-peer\nV2V copies of each BSM.\n\n"
            "Detection (f): every run in which the\n"
            "false report reached an RSU.\n"
            "False blocks (g): none up to 20\n"
            "vehicles; 1 BSM at 50.",
            ha="left", va="top", fontsize=11, linespacing=1.4,
            bbox=dict(boxstyle="round,pad=0.6", fc="#f4f7fa", ec="0.6"))

    fig.suptitle("Scalability of the seven-layer pipeline with vehicle density (6 / 12 / 20 / 50 vehicles)",
                 fontsize=15.5, y=0.995, fontweight="bold")
    fig.tight_layout(rect=[0, 0, 1, 0.965])
    for ext in ("pdf", "png"):
        fig.savefig(out / f"scalability_v3.{ext}")
    plt.close(fig)
    print("wrote", out / "scalability_v3.pdf", "and .png")


def separate(S, xs, out):
    """One single-column figure per panel; the panel letters come from the paper's subcaptions."""
    st = SINGLE
    d = out / "fig7"
    d.mkdir(parents=True, exist_ok=True)
    jobs = [(stem, lambda ax, k=key, y=ylab, s=sc: draw_resource(ax, st, S, xs, k, y, s))
            for key, ylab, sc, _, stem in PANELS]
    jobs += [("fig7f_detection", lambda ax: draw_detection(ax, st, S, xs)),
             ("fig7g_false_blocks", lambda ax: draw_false_blocks(ax, st, S, xs))]
    for stem, draw in jobs:
        fig, ax = plt.subplots(figsize=(3.5, 2.6))
        draw(ax)
        fig.tight_layout()
        for ext in ("eps", "pdf", "png"):
            fig.savefig(d / f"{stem}.{ext}", dpi=600 if ext == "png" else None)
        plt.close(fig)
    print("wrote", len(jobs), "panels to", d, "(eps, pdf, png)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default="results_v3")
    ap.add_argument("--out", default="results_v3/figures")
    ap.add_argument("--separate", action="store_true", help="also write one figure per panel (EPS, PDF, PNG)")
    a = ap.parse_args()
    res, out = Path(a.results), Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    rows = {c["config"]: c for d in ("summary_scale", "summary_late")
            for c in json.load(open(res / d / "summary.json"))}
    xs = [n for _, n in SIZES]
    S = [rows[c] for c, _ in SIZES]
    combined(S, xs, out)
    if a.separate:
        separate(S, xs, out)


if __name__ == "__main__":
    main()
