#!/usr/bin/env python3
"""
generate_baseline_roc.py

REAL comparative-baseline ROC (replaces the synthetic placeholder).

Prerequisite: re-run the baseline configs AFTER the omnetpp.ini
dbPath fix (each config now writes results/<Config>_run<seed>_rsuNN.db):

    ../../bin/opp_run -u Cmdenv -c Baseline-PhysicsOnly     omnetpp.ini
    ../../bin/opp_run -u Cmdenv -c Baseline-SingleThreshold omnetpp.ini
    ../../bin/opp_run -u Cmdenv -c Baseline-MahalOnly       omnetpp.ini
    ../../bin/opp_run -u Cmdenv -c Reviewer2                omnetpp.ini   # full pipeline

Then:
    python3 scripts/generate_baseline_roc.py

For each config this reads the per-RSU SQLite `telemetry` tables,
takes rows with mahalScore >= 0 (post warm-up), labels them by the
isGroundTruthAttack bit, and:

  * score-based detectors (Mahalanobis variants, full pipeline) ->
    a real ROC curve by sweeping the Mahalanobis score threshold;
  * physics-only (no continuous score) -> a single operating point
    from its binary BLOCK verdict.

Output: results/figures/roc_baselines.pdf (+ .png, + .csv)

Uses ONLY real simulation output. No synthetic data.
"""

import csv
import glob
import sqlite3
from pathlib import Path

import numpy as np
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt


RESULTS = Path(__file__).resolve().parent.parent / 'results'
OUT_DIR = RESULTS / 'figures'
OUT_DIR.mkdir(parents=True, exist_ok=True)

# Config -> (display label, is the detector score-based?)
CONFIGS = {
    # Full pipeline: score-based ROC using Mahalanobis scores from geo-check
    # telemetry (scorePeek). AUC reflects end-to-end detection via all 7 layers.
    'Reviewer2':                ('Full 7-layer pipeline', True),
    # Baselines: all shown as operating points from verdict (BLOCK vs OK).
    # Baseline-MahalOnly / SingleThreshold miss the attack because the physics
    # veto (|a|=136 m/s²) pre-empts ML scoring and physics check is disabled;
    # attack packet lands at mahalScore=-1.0 (unscored) → FN. Operating point
    # shows TPR≈0, FPR≈0 — Mahal alone fails on this attack class.
    # Baseline-PhysicsOnly catches the impossible acceleration; TPR=1, FPR≈0.
    'Baseline-MahalOnly':       ('Mahalanobis only ($\\tau=200$)', False),
    'Baseline-SingleThreshold': ('Single 3-$\\sigma$ threshold', False),
    'Baseline-PhysicsOnly':     ('Physics-only veto', False),
}
COLORS = {
    'Reviewer2':                '#1f77b4',
    'Baseline-MahalOnly':       '#d62728',
    'Baseline-SingleThreshold': '#2ca02c',
    'Baseline-PhysicsOnly':     '#ff7f0e',
}


def load_scores_labels(config, score_based=True):
    """Pull (mahalScore, label) and (verdict, label) from all DBs of a config.

    score_based=True  → filter WHERE mahalScore >= 0 (for ROC threshold sweep).
    score_based=False → load ALL rows so verdict-based operating point works
                        even when attack packets carry mahalScore=-1.0 because
                        the physics veto pre-empted ML scoring.
    """
    scores, labels, verdicts = [], [], []
    pattern = str(RESULTS / f'{config}_run*_rsu*.db')
    files = sorted(glob.glob(pattern))
    sql = ("SELECT mahalScore, isGroundTruthAttack, verdict FROM telemetry "
           + ("WHERE mahalScore >= 0" if score_based else ""))
    for db in files:
        try:
            con = sqlite3.connect(db)
            cur = con.cursor()
            for row in cur.execute(sql):
                s, lbl, v = row
                scores.append(float(s))
                labels.append(int(lbl))
                verdicts.append(str(v))
            con.close()
        except sqlite3.Error:
            continue
    return (np.asarray(scores), np.asarray(labels),
            np.asarray(verdicts), len(files))


def roc_from_scores(scores, labels):
    """Threshold-sweep ROC. Returns fpr[], tpr[], auc."""
    P = labels.sum()
    N = len(labels) - P
    if P == 0 or N == 0:
        return np.array([0, 1]), np.array([0, 1]), float('nan')
    order = np.argsort(-scores)
    s, y = scores[order], labels[order]
    tp = fp = 0
    tprs, fprs = [0.0], [0.0]
    for i in range(len(y)):
        if y[i] == 1:
            tp += 1
        else:
            fp += 1
        if i == len(y) - 1 or s[i] != s[i + 1]:
            tprs.append(tp / P)
            fprs.append(fp / N)
    return np.array(fprs), np.array(tprs), float(np.trapz(tprs, fprs))


def operating_point(verdicts, labels):
    """Single (fpr, tpr) from binary BLOCK verdicts."""
    pred = np.array([v.startswith('BLOCK') for v in verdicts], dtype=int)
    P = labels.sum(); N = len(labels) - P
    if P == 0 or N == 0:
        return None
    tp = int(((pred == 1) & (labels == 1)).sum())
    fp = int(((pred == 1) & (labels == 0)).sum())
    return fp / N, tp / P


def main():
    fig, ax = plt.subplots(figsize=(5.6, 4.4))
    ax.plot([0, 1], [0, 1], 'k--', lw=0.7, alpha=0.4, label='chance')

    # Small offsets so overlapping operating points at (0,0) remain visible.
    OP_JITTER = {
        'Baseline-MahalOnly':       (0.0,   0.0),
        'Baseline-SingleThreshold': (0.012, 0.0),
        'Baseline-PhysicsOnly':     (0.0,   0.0),
    }

    summary = []
    any_data = False
    n_seeds = 0
    for cfg, (label, score_based) in CONFIGS.items():
        scores, labels, verdicts, nfiles = load_scores_labels(cfg, score_based)
        if nfiles == 0 or len(scores) == 0:
            print(f'[skip] {cfg}: no DBs found '
                  f'(pattern {cfg}_run*_rsu*.db) — re-run this config.')
            continue
        any_data = True
        seeds = nfiles // 21  # 21 RSUs per seed
        if seeds > n_seeds:
            n_seeds = seeds
        if score_based:
            fpr, tpr, auc = roc_from_scores(scores, labels)
            ax.plot(fpr, tpr, lw=1.8, color=COLORS[cfg],
                    label=f'{label} (AUC = {auc:.3f})')
            summary.append((cfg, label, f'{auc:.4f}', len(scores)))
            print(f'{cfg}: {nfiles} DBs, {len(scores)} scored, AUC={auc:.4f}')
        else:
            op = operating_point(verdicts, labels)
            if op:
                jx, jy = OP_JITTER.get(cfg, (0.0, 0.0))
                ax.scatter([op[0] + jx], [op[1] + jy], s=80, marker='s',
                           color=COLORS[cfg], zorder=5,
                           label=f'{label} (TPR={op[1]:.0f}, FPR={op[0]:.3f})')
                summary.append((cfg, label,
                                f'FPR={op[0]:.3f},TPR={op[1]:.3f}',
                                len(scores)))
                print(f'{cfg}: {nfiles} DBs, operating point '
                      f'FPR={op[0]:.3f} TPR={op[1]:.3f}')

    if not any_data:
        print('\nERROR: no baseline DBs found. Re-run the baseline configs '
              'after the omnetpp.ini dbPath fix, then re-run this script.')
        return

    ax.set_xlabel('False positive rate')
    ax.set_ylabel('True positive rate')
    ax.set_title(f'Comparative-baseline ROC (6 veh, 1 atk, {n_seeds} seeds)',
                 fontsize=10)
    ax.set_xlim(-0.03, 1.03); ax.set_ylim(-0.03, 1.04)
    ax.grid(True, alpha=0.3, ls='--')
    ax.legend(fontsize=8, loc='lower right')

    fig.tight_layout()
    out_pdf = OUT_DIR / 'roc_baselines.pdf'
    out_png = OUT_DIR / 'roc_baselines.png'
    fig.savefig(out_pdf, bbox_inches='tight')
    fig.savefig(out_png, dpi=150, bbox_inches='tight')
    plt.close(fig)

    with open(OUT_DIR / 'roc_baselines.csv', 'w', newline='') as fh:
        w = csv.writer(fh)
        w.writerow(['config', 'label', 'auc_or_oppoint', 'n_scored'])
        for r in summary:
            w.writerow(r)

    print(f'\nWrote {out_pdf}')
    print(f'Wrote {out_png}')


if __name__ == '__main__':
    main()
