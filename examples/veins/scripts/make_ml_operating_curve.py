#!/usr/bin/env python3
"""
make_ml_operating_curve.py — honest operating-characteristic curve for the ML
(Mahalanobis) layer, traced by sweeping the decision threshold tau over the
already-stored per-packet scores (results/claim_sweep/3.0/scores_labels.csv).
No new simulation: this is a re-analysis of data we already have.

Unlike the flat single-point ROC, this shows real curves:
  FPR(tau) = fraction of benign packets with score >= tau   (smooth CCDF tail)
  TPR(tau) = fraction of attack packets with score >= tau
and the wide operating window between them (the detection margin). Marks the
deployed threshold tau = 200. Writes ml_operating_curve.{pdf,png} to BOTH
results/figures/ and ~/paper/figures/.
"""
import csv
from pathlib import Path
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

SIM   = Path(__file__).resolve().parent.parent
CSV   = SIM / "results" / "claim_sweep" / "3.0" / "scores_labels.csv"
RESF  = SIM / "results" / "figures"
PAPER = Path.home() / "paper" / "figures"
PAPER.mkdir(parents=True, exist_ok=True)

plt.rcParams.update({
    "font.size": 13, "axes.titlesize": 13.5, "axes.labelsize": 13,
    "xtick.labelsize": 11.5, "ytick.labelsize": 11.5, "legend.fontsize": 11,
    "axes.grid": True, "grid.alpha": 0.30, "grid.linestyle": "--",
    "axes.axisbelow": True, "figure.dpi": 150, "savefig.bbox": "tight",
    "savefig.dpi": 200,
})
ACCENT = "#2c7fb8"; RED = "#d62728"; GREEN = "#2ca02c"

benign, attack = [], []
for r in csv.DictReader(open(CSV)):
    s = float(r["mahalScore"])
    (attack if r["isGroundTruthAttack"] == "1" else benign).append(s)
benign = np.asarray(benign); attack = np.asarray(attack)
b_max, a_min = benign.max(), attack.min()
print(f"benign n={benign.size} max={b_max:.1f} | attack n={attack.size} "
      f"min={a_min:.3g} | margin={a_min/b_max:.0f}x")

tau = np.logspace(0, np.log10(attack.max()) + 0.3, 500)
fpr = np.array([(benign >= t).mean() for t in tau])
tpr = np.array([(attack >= t).mean() for t in tau])

fig, ax = plt.subplots(figsize=(8.2, 4.8))
# operating window: FPR has hit 0 but TPR still 1
ax.axvspan(b_max, a_min, color=GREEN, alpha=0.10, lw=0,
           label="operating window (FPR$=$0, TPR$=$1)")
ax.semilogx(tau, fpr, color=RED,  lw=2.4, label="FPR$(\\tau)$ — benign flagged")
ax.semilogx(tau, tpr, color=ACCENT, lw=2.4, label="TPR$(\\tau)$ — attacks caught")
ax.axvline(200, color="0.25", ls=":", lw=1.8)
ax.annotate("deployed\n$\\tau=200$", xy=(200, 0.5), xytext=(26, 0.62),
            fontsize=10.5, ha="center", color="0.25",
            arrowprops=dict(arrowstyle="->", color="0.45", lw=1.2))
ax.annotate(f"benign max\n$\\approx${b_max:.0f}", xy=(b_max, 0.0),
            xytext=(b_max*0.9, 0.20), fontsize=10, ha="right", color=RED)
ax.annotate(f"attack min\n$\\approx${a_min:.2g}", xy=(a_min, 1.0),
            xytext=(a_min*1.1, 0.80), fontsize=10, ha="left", color=ACCENT)
ax.set_xlim(1, tau.max()); ax.set_ylim(-0.03, 1.06)
ax.set_xlabel("Mahalanobis threshold $\\tau$ (squared distance $D^2$)")
ax.set_ylabel("Rate over scored packets")
ax.set_title("ML-layer operating characteristic vs. threshold "
             f"({benign.size:,} benign + {attack.size} attack, 6 veh, 300 s)")
ax.legend(loc="center right", framealpha=0.96)
fig.tight_layout()
for d in {RESF, PAPER}:
    fig.savefig(d / "ml_operating_curve.pdf")
    fig.savefig(d / "ml_operating_curve.png")
print(f"wrote ml_operating_curve.{{pdf,png}} -> {RESF} & {PAPER}")
