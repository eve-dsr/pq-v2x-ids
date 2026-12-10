#!/usr/bin/env python3
"""
make_mahal_figures_v3.py -- Figures 3, 5 and 11 of the revised paper, from the
final build (Mahalanobis-only claim-speed sweeps, results_v3_mahal/).

Inputs (per-RSU SQLite logs, table `telemetry`):
  ClaimSweep-MahalOnly_run{0..4}_rsuNN.db        single-step attacker (default):
      the claim is an extra message sent at a random point between two BSMs
  ClaimSweep-MahalOnly-Timed_run{0..4}_rsuNN.db  timing-matched attacker:
      the claim replaces the next BSM slot (~0.1 s after the previous BSM)
  run r <-> claimed speed 3, 5, 7, 9, 12 m/s; six vehicles, SUMO seed 0,
  claim sent at ~t=66 s; every IDS layer off except the Mahalanobis detector.

Classes (per RSU reception with a Mahalanobis score, mahalScore >= 0):
  attack  : isGroundTruthAttack = 1
  benign  : V1..V5
  V6 other: the attacker's own genuine BSMs (shown separately; the two BSMs
            that follow the fabricated one score high because the features
            |dv/dt| and |da/dt| see the jump back to the true speed)

Outputs (to OUT, default ../../manuscripts):
  claim_sweep.{pdf,png}          Figure 5
  mahalanobis_scatter.{pdf,png}  Figure 3   (single-step attacker, claim 3 m/s)
  ml_operating_curve.{pdf,png}   Figure 11  (same run)
  mahal_v3_numbers.csv           every number used in the captions / Table 8
"""
import csv
import glob
import sqlite3
import sys
from pathlib import Path

import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

SIM = Path(__file__).resolve().parent.parent
RES = SIM / "results_v3_mahal"
OUT = Path(sys.argv[1]) if len(sys.argv) > 1 else SIM.parent.parent / "manuscripts"
CLAIMS = [3.0, 5.0, 7.0, 9.0, 12.0]
TAU = 200.0
L5_THRESHOLD = 13.89 / 2         # half the 13.89 m/s reference speed logged for the claimed segment (geo_checks.refSpeed)
RED, ACCENT, GREEN, BLUE, PURPLE, GREY = "#d62728", "#2c7fb8", "#2ca02c", "#3a75b0", "#7b3294", "0.45"


def load(cfg, run):
    att, ben, v6 = [], [], []          # (speed, score) per scored reception
    att_dt, n_att_rx = [], 0
    for f in sorted(glob.glob(str(RES / f"{cfg}_run{run}_rsu[0-9][0-9].db"))):
        con = sqlite3.connect(f)
        rows = con.execute("select time, vehicleId, packetSeq, speed, isGroundTruthAttack, mahalScore "
                           "from telemetry order by time").fetchall()
        con.close()
        last_v6 = None
        for t, vid, seq, spd, gt, sc in rows:
            if gt == 1:
                n_att_rx += 1
                if last_v6 is not None:
                    att_dt.append(t - last_v6)
                if sc is not None and sc >= 0:
                    att.append((spd, sc))
                continue
            if vid == "V6":
                last_v6 = t
            if sc is None or sc < 0:
                continue
            (v6 if vid == "V6" else ben).append((spd, sc))
    return np.array(att), np.array(ben), np.array(v6), np.array(att_dt), n_att_rx


def auc(att, ben):
    """Per-reception AUC (probability a random attack score exceeds a random benign one)."""
    b = np.sort(ben)
    return float(np.mean([np.searchsorted(b, a, side="left") / len(b) for a in att]))


plt.rcParams.update({
    "font.size": 11, "axes.grid": True, "grid.alpha": 0.30, "grid.linestyle": "--",
    "axes.axisbelow": True, "savefig.bbox": "tight", "savefig.dpi": 200,
})

# ---------------------------------------------------------------- numbers
rows = []
data = {}
for cfg, name in (("ClaimSweep-MahalOnly", "single-step"), ("ClaimSweep-MahalOnly-Timed", "timing-matched")):
    for r, c in enumerate(CLAIMS):
        att, ben, v6, dt, nrx = load(cfg, r)
        data[(name, c)] = (att, ben, v6)
        a, b = att[:, 1], ben[:, 1]
        v6s = v6[:, 1]
        rows.append(dict(
            attacker=name, claim=c, rx_attack=nrx, scored_attack=len(a),
            dt_prev_ms_min=1000 * dt.min(), dt_prev_ms_max=1000 * dt.max(),
            attack_min=a.min(), attack_median=float(np.median(a)), attack_max=a.max(),
            benign_n=len(b), benign_max=b.max(), benign_over_tau=int((b > TAU).sum()),
            gap_factor=a.min() / b.max(), auc=auc(a, b),
            v6_other_n=len(v6s), v6_other_over_tau=int((v6s > TAU).sum()), v6_other_max=v6s.max()))
OUT.mkdir(parents=True, exist_ok=True)
with open(OUT / "mahal_v3_numbers.csv", "w", newline="") as fh:
    w = csv.DictWriter(fh, fieldnames=list(rows[0]))
    w.writeheader()
    w.writerows(rows)
for x in rows:
    print(f"{x['attacker']:15s} claim {x['claim']:4.1f}: dt {x['dt_prev_ms_min']:.0f}-{x['dt_prev_ms_max']:.0f} ms, "
          f"attack {x['scored_attack']}/{x['rx_attack']} scored, D2 {x['attack_min']:.3g}-{x['attack_max']:.3g} "
          f"(med {x['attack_median']:.3g}); benign n={x['benign_n']} max={x['benign_max']:.0f} >tau={x['benign_over_tau']}; "
          f"gap {x['gap_factor']:.0f}x; AUC {x['auc']:.4f}; V6 other >tau {x['v6_other_over_tau']} (max {x['v6_other_max']:.3g})")

# ---------------------------------------------------------------- Figure 5: claim sweep
fig, ax = plt.subplots(figsize=(7.0, 4.8))
for name, col, mk, lab in (("timing-matched", RED, "o", "timing-matched attacker"),
                           ("single-step", PURPLE, "D", "single-step attacker")):
    sel = [x for x in rows if x["attacker"] == name]
    lo = [x["attack_min"] for x in sel]; hi = [x["attack_max"] for x in sel]
    med = [x["attack_median"] for x in sel]
    ax.fill_between(CLAIMS, lo, hi, color=col, alpha=0.25, lw=0)
    ax.plot(CLAIMS, med, color=col, marker=mk, lw=2.0, ms=7,
            ls="-" if name == "timing-matched" else "--",
            label=f"{lab}: median and range ({sel[0]['scored_attack']} receptions)")
    if name == "single-step":
        for x in sel:
            ax.annotate(f"{x['dt_prev_ms_min']:.1f} ms" if x["dt_prev_ms_min"] < 10 else f"{x['dt_prev_ms_min']:.0f} ms",
                        (x["claim"], x["attack_median"]),
                        textcoords="offset points", xytext=(8, 4), fontsize=8.5, color=PURPLE)
bmax = [max(x["benign_max"] for x in rows if x["claim"] == c) for c in CLAIMS]
ax.plot(CLAIMS, bmax, color=BLUE, marker="s", lw=2.0, ms=7, label="benign score max (V1--V5)")
ax.axhline(TAU, color="black", ls=":", lw=1.2, label=r"ML threshold $\tau = 200$")
ax.axvline(L5_THRESHOLD, color="#f0a030", ls="--", lw=1.3,
           label="L5 geo threshold (6.94 m/s)")
ax.set_yscale("log")
ax.set_xlabel("Attacker claimed speed (m/s)")
ax.set_ylabel("Mahalanobis squared distance (log scale)")
ax.set_title("Attack-vs-benign score separation")
ax.set_ylim(80, 1e14)
ax.legend(fontsize=8.5, loc="upper center", bbox_to_anchor=(0.5, -0.14), ncol=2, framealpha=0.95)
fig.savefig(OUT / "claim_sweep.pdf")
fig.savefig(OUT / "claim_sweep.png")
plt.close(fig)

# ---------------------------------------------------------------- Figure 3: scatter (single-step, 3 m/s)
att, ben, v6 = data[("single-step", 3.0)]
fig, (axL, axR) = plt.subplots(1, 2, figsize=(8.4, 3.6), gridspec_kw={"width_ratios": [2.0, 1.0]})
axL.scatter(ben[:, 0], ben[:, 1], s=3, alpha=0.25, color="#1f77b4", rasterized=True,
            label=f"Benign, V1--V5 (n={len(ben):,})")
axL.scatter(v6[:, 0], v6[:, 1], s=3, alpha=0.35, color="#ff7f0e", rasterized=True,
            label=f"V6, genuine BSMs (n={len(v6):,})")
axL.scatter(att[:, 0], att[:, 1], s=45, marker="x", color=RED, linewidths=1.6,
            label=f"Fabricated BSM (n={len(att)})")
axL.axhline(TAU, ls="--", color="grey", lw=1.0)
axL.text(17.3, TAU * 1.5, r"$\tau = 200$", fontsize=8, color="grey", ha="right")
axL.set_yscale("symlog", linthresh=10)
axL.set_xlabel("Authenticated speed (m/s)")
axL.set_ylabel(r"Mahalanobis squared distance $D^2$")
axL.set_title("(a) Per-reception scores", fontsize=9)
axL.legend(loc="upper center", fontsize=7.5, markerscale=1.0)
axL.set_ylim(-1, 3e10)
groups = [np.log10(ben[:, 1] + 1e-9), np.log10(v6[:, 1] + 1e-9)]
parts = axR.violinplot(groups, positions=[0, 1], widths=0.7, showmedians=True, showextrema=True)
for pc, c in zip(parts["bodies"], ("#1f77b4", "#ff7f0e")):
    pc.set_facecolor(c); pc.set_alpha(0.5)
for k in ("cmedians", "cmins", "cmaxes", "cbars"):
    parts[k].set_color("0.3")
rng = np.random.default_rng(0)
axR.scatter(2 + rng.uniform(-0.10, 0.10, size=len(att)), np.log10(att[:, 1]),
            s=45, marker="x", color=RED, linewidths=1.6)
axR.axhline(np.log10(TAU), ls="--", color="grey", lw=1.0)
axR.text(2.45, np.log10(TAU) + 0.15, r"$\tau$", fontsize=9, color="grey")
axR.set_xticks([0, 1, 2])
axR.set_xticklabels(["Benign", "V6\ngenuine", "Fabri-\ncated"], fontsize=8.5)
axR.set_ylabel(r"$\log_{10} D^2$")
axR.set_title("(b) Score distributions", fontsize=9)
axR.set_xlim(-0.6, 2.6)
fig.tight_layout()
fig.savefig(OUT / "mahalanobis_scatter.pdf", dpi=200)
fig.savefig(OUT / "mahalanobis_scatter.png", dpi=150)
plt.close(fig)

# ---------------------------------------------------------------- Figure 11: operating curve (same run)
plt.rcParams.update({"font.size": 13, "axes.titlesize": 13.5, "axes.labelsize": 13,
                     "xtick.labelsize": 11.5, "ytick.labelsize": 11.5, "legend.fontsize": 11})
benign, attack = ben[:, 1], att[:, 1]
b_max, a_min = benign.max(), attack.min()
tau = np.logspace(0, np.log10(attack.max()) + 0.3, 600)
fpr = np.array([(benign >= t).mean() for t in tau])
tpr = np.array([(attack >= t).mean() for t in tau])
fpr_tau = (benign >= TAU).mean()
fig, ax = plt.subplots(figsize=(8.2, 4.8))
ax.axvspan(b_max, a_min, color=GREEN, alpha=0.10, lw=0, label="operating window (FPR$=$0, TPR$=$1)")
ax.semilogx(tau, fpr, color=RED, lw=2.4, label="FPR$(\\tau)$ — benign flagged")
ax.semilogx(tau, tpr, color=ACCENT, lw=2.4, label="TPR$(\\tau)$ — attacks caught")
ax.axvline(TAU, color="0.25", ls=":", lw=1.8)
m, e = f"{fpr_tau:.1e}".split("e")
ax.annotate(f"deployed $\\tau=200$\nFPR $={m}\\times10^{{{int(e)}}}$",
            xy=(TAU, 0.5), xytext=(22, 0.62), fontsize=10.5, ha="center", color="0.25",
            arrowprops=dict(arrowstyle="->", color="0.45", lw=1.2))
ax.annotate(f"benign max\n$\\approx${b_max:.0f}", xy=(b_max, 0.0), xytext=(b_max * 1.15, 0.20),
            fontsize=10, ha="left", color=RED)
ax.annotate(f"attack min\n$\\approx${a_min:.2g}", xy=(a_min, 1.0), xytext=(a_min * 0.85, 0.80),
            fontsize=10, ha="right", color=ACCENT)
ax.set_xlim(1, tau.max()); ax.set_ylim(-0.03, 1.06)
ax.set_xlabel("Mahalanobis threshold $\\tau$ (squared distance $D^2$)")
ax.set_ylabel("Rate over scored receptions")
ax.set_title("ML-layer operating characteristic vs. threshold "
             f"({benign.size:,} benign + {attack.size} attack, 6 veh, 300 s)", fontsize=12)
ax.legend(loc="center right", framealpha=0.96)
fig.tight_layout()
fig.savefig(OUT / "ml_operating_curve.pdf")
fig.savefig(OUT / "ml_operating_curve.png")
plt.close(fig)
print(f"Fig 11: benign n={benign.size} max={b_max:.1f}, attack n={attack.size} min={a_min:.4g}, "
      f"FPR(tau=200)={fpr_tau:.3e} ({int((benign >= TAU).sum())} receptions), window {a_min / b_max:.0f}x")
print("wrote", OUT)
