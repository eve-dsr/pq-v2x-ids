#!/usr/bin/env python3
"""Summarise claim-speed sweep: ROC family + score-distribution decay.

Reads:   results/claim_sweep/<speed>/scores_labels.csv
Writes:  results/claim_sweep/combined_rocs.pdf   (2-panel figure)
         results/claim_sweep/sweep_summary.csv
"""
import csv, sys
from pathlib import Path

import numpy as np
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt


SWEEP_DIR = Path('results/claim_sweep')
OUT_PDF   = SWEEP_DIR / 'combined_rocs.pdf'
OUT_CSV   = SWEEP_DIR / 'sweep_summary.csv'

L5_THRESHOLD = 7.5  # 0.5 × 15 m/s mean road speed
ML_TAU       = 200.0  # Mahalanobis threshold (IdsConfig::ML_MAHAL_THRESHOLD)


def compute_roc(scores, labels):
    order = np.argsort(-scores)
    s = scores[order]; y = labels[order]
    P = y.sum(); N = len(y) - P
    if P == 0 or N == 0: return np.array([0, 1]), np.array([0, 1]), float('nan')
    tp = fp = 0; tprs, fprs = [0.0], [0.0]
    for i in range(len(y)):
        if y[i] == 1: tp += 1
        else:         fp += 1
        if i == len(y) - 1 or s[i] != s[i + 1]:
            tprs.append(tp / P); fprs.append(fp / N)
    return np.array(fprs), np.array(tprs), float(np.trapezoid(tprs, fprs))


def load(csv_path):
    s, y = [], []
    with open(csv_path) as f:
        r = csv.reader(f); next(r)
        for row in r:
            s.append(float(row[0])); y.append(int(row[1]))
    return np.array(s), np.array(y)


def main():
    dirs = sorted(SWEEP_DIR.iterdir(), key=lambda p: float(p.name) if p.is_dir() else 1e9)
    dirs = [d for d in dirs if d.is_dir() and (d / 'scores_labels.csv').exists()]
    if not dirs:
        print(f'ERROR: no sweep data under {SWEEP_DIR}'); sys.exit(1)

    fig, (ax_roc, ax_dist) = plt.subplots(1, 2, figsize=(11, 4.3))
    cmap = plt.cm.viridis

    summary = []   # (speed, auc, atk_min, atk_max, atk_med, bgn_max)
    for i, d in enumerate(dirs):
        speed = float(d.name)
        s, y = load(d / 'scores_labels.csv')
        atk = s[y == 1]; bgn = s[y == 0]
        if len(atk) == 0:
            summary.append((speed, float('nan'), *([float('nan')] * 4))); continue
        fpr, tpr, auc = compute_roc(s, y)
        color = cmap(i / max(len(dirs) - 1, 1))
        above_l5 = speed > L5_THRESHOLD
        style = '-' if not above_l5 else '--'
        lbl = f'claim = {speed:g} m/s  (AUC {auc:.3f})'
        if above_l5: lbl += ' [above L5]'
        # Offset overlapping curves a hair so all 5 are visible
        offset = i * 0.004
        ax_roc.plot(fpr + offset, tpr - offset, style, color=color, lw=1.6, label=lbl)
        summary.append((speed, auc, atk.min(), atk.max(), np.median(atk), bgn.max()))

    # ── ROC panel ──
    ax_roc.plot([0, 1], [0, 1], 'k--', lw=0.7, alpha=0.4)
    ax_roc.set_xlabel('False Positive Rate')
    ax_roc.set_ylabel('True Positive Rate')
    ax_roc.set_title('ROC family under claim-speed sweep')
    ax_roc.set_xlim(-0.03, 1.03); ax_roc.set_ylim(-0.03, 1.04)
    ax_roc.grid(True, alpha=0.3, ls='--')
    ax_roc.legend(loc='lower right', fontsize=7)
    ax_roc.text(0.97, 0.05,
                '(curves offset 0.004 apart for visibility)',
                transform=ax_roc.transAxes, ha='right', va='bottom',
                fontsize=6, color='gray', style='italic')

    # ── Score-distribution panel (the real finding) ──
    xs = np.array([row[0] for row in summary if not np.isnan(row[1])])
    mins = np.array([row[2] for row in summary if not np.isnan(row[1])])
    maxs = np.array([row[3] for row in summary if not np.isnan(row[1])])
    meds = np.array([row[4] for row in summary if not np.isnan(row[1])])
    bmax = np.array([row[5] for row in summary if not np.isnan(row[1])])
    # Shaded band: min–max of attack scores
    ax_dist.fill_between(xs, mins, maxs, alpha=0.3, color='#d62728',
                         label='attack score range (17 pkts)')
    ax_dist.plot(xs, meds, 'o-', color='#d62728', lw=1.8,
                 label='attack score median')
    ax_dist.plot(xs, bmax, 's-', color='#1f77b4', lw=1.8,
                 label='benign score max (V1–V5)')
    ax_dist.axhline(ML_TAU, color='black', lw=1.0, ls=':',
                    label=f'ML threshold $\\tau = {ML_TAU:g}$')
    ax_dist.axvline(L5_THRESHOLD, color='orange', lw=1.0, ls='--',
                    label=f'L5 geo threshold ({L5_THRESHOLD:g} m/s)')
    ax_dist.set_yscale('log')
    ax_dist.set_xlabel('Attacker claimed speed (m/s)')
    ax_dist.set_ylabel('Mahalanobis squared distance (log scale)')
    ax_dist.set_title('Attack-vs-benign score separation')
    ax_dist.grid(True, alpha=0.3, ls='--', which='both')
    ax_dist.legend(loc='lower left', fontsize=7)

    fig.tight_layout()
    fig.savefig(OUT_PDF, dpi=150)
    plt.close(fig)

    with open(OUT_CSV, 'w', newline='') as f:
        w = csv.writer(f)
        w.writerow(['claim_mps', 'auc', 'atk_min', 'atk_max', 'atk_median', 'benign_max'])
        for row in summary: w.writerow(row)

    print(f'\nWrote {OUT_PDF}')
    print(f'Wrote {OUT_CSV}\n')
    print(f"{'claim':>7} {'AUC':>8} {'atk_min':>14} {'atk_max':>14} {'atk_med':>14} {'bgn_max':>10}")
    for row in summary:
        print(f'{row[0]:>7.1f} {row[1]:>8.4f} {row[2]:>14.1f} {row[3]:>14.1f} {row[4]:>14.1f} {row[5]:>10.1f}')


if __name__ == '__main__':
    main()
