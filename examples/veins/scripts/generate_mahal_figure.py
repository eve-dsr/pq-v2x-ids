#!/usr/bin/env python3
"""Redraw fig:mahal from REAL data (Harrison review: the old single
scatter overstated separation; show scatter + distribution side by side).

Input : results/claim_sweep/3.0/scores_labels.csv
        (real telemetry: mahalScore, isGroundTruthAttack, speed, vehicleId
         — 256,911 benign + 17 attack = 256,928 scored packets)
Output: results/figures/mahalanobis_scatter.pdf/.png
        and a copy to ~/paper/figures/mahalanobis_scatter.pdf
"""
import csv
import shutil
from pathlib import Path

import numpy as np
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

CSV = Path(__file__).resolve().parent.parent / 'results' / 'claim_sweep' / '3.0' / 'scores_labels.csv'
OUT_DIR = Path(__file__).resolve().parent.parent / 'results' / 'figures'
OUT_DIR.mkdir(parents=True, exist_ok=True)
PAPER_FIG = Path.home() / 'paper' / 'figures' / 'mahalanobis_scatter.pdf'
TAU = 200.0

b_speed, b_d2, a_speed, a_d2 = [], [], [], []
with open(CSV) as f:
    r = csv.reader(f)
    next(r)
    for score, label, speed, vid in r:
        if int(label):
            a_speed.append(float(speed)); a_d2.append(float(score))
        else:
            b_speed.append(float(speed)); b_d2.append(float(score))

b_speed = np.array(b_speed); b_d2 = np.array(b_d2)
a_speed = np.array(a_speed); a_d2 = np.array(a_d2)
print(f'benign n={len(b_d2)} max={b_d2.max():.1f} | '
      f'attack n={len(a_d2)} range=[{a_d2.min():.3g},{a_d2.max():.3g}]')

fig, (axL, axR) = plt.subplots(
    1, 2, figsize=(8.4, 3.6), gridspec_kw={'width_ratios': [2.0, 1.0]})

# ── Left: D² vs speed scatter (symlog) ──
axL.scatter(b_speed, b_d2, s=3, alpha=0.25, color='#1f77b4',
            rasterized=True, label=f'Benign (n={len(b_d2):,})')
axL.scatter(a_speed, a_d2, s=45, marker='x', color='#d62728',
            linewidths=1.6, label=f'Attack (n={len(a_d2)})')
axL.axhline(TAU, ls='--', color='grey', lw=1.0)
axL.text(16.8, TAU * 1.5, r'$\tau = 200$', fontsize=8, color='grey',
         ha='right')
axL.set_yscale('symlog', linthresh=10)
axL.set_xlabel('Authenticated speed (m/s)')
axL.set_ylabel(r'Mahalanobis squared distance $D^2$')
axL.set_title('(a) Per-packet scores', fontsize=9)
axL.legend(loc='center left', fontsize=7.5)
axL.set_ylim(-1, 2e7)

# ── Right: distribution comparison on log axis ──
b_log = np.log10(b_d2 + 1e-9)
parts = axR.violinplot([b_log], positions=[0], widths=0.7,
                       showmedians=True, showextrema=True)
for pc in parts['bodies']:
    pc.set_facecolor('#1f77b4'); pc.set_alpha(0.5)
for k in ('cmedians', 'cmins', 'cmaxes', 'cbars'):
    parts[k].set_color('#1f77b4')

rng = np.random.default_rng(0)
jit = rng.uniform(-0.10, 0.10, size=len(a_d2))
axR.scatter(1 + jit, np.log10(a_d2), s=45, marker='x', color='#d62728',
            linewidths=1.6)
axR.axhline(np.log10(TAU), ls='--', color='grey', lw=1.0)
axR.text(1.42, np.log10(TAU) + 0.12, r'$\tau$', fontsize=9, color='grey')
axR.set_xticks([0, 1])
axR.set_xticklabels(['Benign', 'Attack'])
axR.set_ylabel(r'$\log_{10} D^2$')
axR.set_title('(b) Score distributions', fontsize=9)
axR.set_xlim(-0.6, 1.6)

fig.tight_layout()
out_pdf = OUT_DIR / 'mahalanobis_scatter.pdf'
fig.savefig(out_pdf, dpi=200, bbox_inches='tight')
fig.savefig(OUT_DIR / 'mahalanobis_scatter.png', dpi=150,
            bbox_inches='tight')
plt.close(fig)
print(f'wrote {out_pdf}')

if PAPER_FIG.parent.is_dir():
    shutil.copy(out_pdf, PAPER_FIG)
    print(f'copied to {PAPER_FIG}')
