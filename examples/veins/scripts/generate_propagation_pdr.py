#!/usr/bin/env python3
"""
generate_propagation_pdr.py

REAL path-loss sensitivity figure (replaces the synthetic placeholder).

Reads the OMNeT++ .sca scalar files produced by the Alpha20..Alpha33
sweep configs (5 path-loss exponents x 30 seeds = 150 files) and
computes, for each alpha:

    relative PDR = mean_seed( total RSU receivedBSMs )
                   normalised to the alpha = 2.0 baseline

with a 95% confidence interval over the 30 seeds.

This uses ONLY real simulation output. No synthetic data.

Output: results/figures/propagation_pdr.pdf  (+ .png preview)
        results/figures/propagation_pdr.csv  (raw numbers)
"""

import csv
import glob
import math
import re
from pathlib import Path

import numpy as np
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt


RESULTS = Path(__file__).resolve().parent.parent / 'results'
OUT_DIR = RESULTS / 'figures'
OUT_DIR.mkdir(parents=True, exist_ok=True)

# Config name -> path-loss exponent alpha
ALPHA_CONFIGS = {
    'Alpha20': 2.0,
    'Alpha25': 2.5,
    'Alpha28': 2.8,
    'Alpha30': 3.0,
    'Alpha33': 3.3,
}

# Matches:  scalar Scenario.rsu[7].appl receivedBSMs 42
RSU_RECV_RE = re.compile(
    r'^scalar\s+\S*rsu\[\d+\]\.appl\s+receivedBSMs\s+(\d+(?:\.\d+)?)',
    re.MULTILINE)


def total_rsu_received(sca_path):
    """Sum receivedBSMs across all RSUs in one .sca file."""
    try:
        text = Path(sca_path).read_text(errors='ignore')
    except OSError:
        return None
    vals = [float(m) for m in RSU_RECV_RE.findall(text)]
    if not vals:
        return None
    return sum(vals)


def mean_ci95(samples):
    """Return (mean, half-width of 95% CI) for a list of samples."""
    a = np.asarray(samples, dtype=float)
    n = len(a)
    if n == 0:
        return float('nan'), 0.0
    m = a.mean()
    if n == 1:
        return m, 0.0
    sd = a.std(ddof=1)
    # 1.96 normal approx (n=30 is adequate); use t if you prefer.
    half = 1.96 * sd / math.sqrt(n)
    return m, half


def main():
    rows = []          # (alpha, mean_received, ci95, n_seeds)
    per_alpha_raw = {}

    for cfg, alpha in sorted(ALPHA_CONFIGS.items(), key=lambda kv: kv[1]):
        files = sorted(glob.glob(str(RESULTS / f'{cfg}-#*.sca')))
        seed_totals = []
        for f in files:
            t = total_rsu_received(f)
            if t is not None:
                seed_totals.append(t)
        per_alpha_raw[alpha] = seed_totals
        m, ci = mean_ci95(seed_totals)
        rows.append((alpha, m, ci, len(seed_totals)))
        print(f'{cfg} (alpha={alpha}): {len(seed_totals)} seeds, '
              f'mean RSU-received = {m:.1f} +/- {ci:.1f}')

    if not rows:
        print('ERROR: no Alpha*.sca files found under', RESULTS)
        return

    # Normalise to the alpha = 2.0 baseline -> relative PDR
    base_mean = next((m for (a, m, _, _) in rows if abs(a - 2.0) < 1e-6), None)
    if not base_mean:
        base_mean = rows[0][1]

    alphas   = [r[0] for r in rows]
    rel_pdr  = [r[1] / base_mean for r in rows]
    rel_ci   = [r[2] / base_mean for r in rows]

    # ── Plot ──
    fig, ax = plt.subplots(figsize=(5.2, 3.6))
    ax.errorbar(alphas, rel_pdr, yerr=rel_ci,
                marker='o', markersize=6, lw=1.8,
                color='#2e7d32', ecolor='#2e7d32',
                capsize=4, capthick=1.2,
                label='Edge-RSU relative PDR (30 seeds)')

    ax.axvline(2.8, color='gray', ls='--', lw=0.8, alpha=0.6)
    
    # UPDATED: Changed text color to 'black' and lowered vertical placement slightly for better alignment
    ax.text(2.81, 0.88, 'urban-LOS\n($\\alpha\\!=\\!2.8$)',
            fontsize=8, color='black', va='top')

    ax.set_xlabel(r'Path-loss exponent $\alpha$')
    ax.set_ylabel('Relative BSM Packet-Delivery-Ratio\n(normalised to $\\alpha=2.0$)')
    ax.set_title('Edge-RSU PDR vs.\\ propagation regime (95\\% CI)',
                 fontsize=10)
    ax.set_ylim(-0.03, 1.08)
    ax.set_xlim(1.9, 3.4)
    ax.grid(True, alpha=0.3, ls='--')
    ax.legend(fontsize=8, loc='upper right')

    fig.tight_layout()
    out_pdf = OUT_DIR / 'propagation_pdr.pdf'
    out_png = OUT_DIR / 'propagation_pdr.png'
    fig.savefig(out_pdf, bbox_inches='tight')
    fig.savefig(out_png, dpi=150, bbox_inches='tight')
    plt.close(fig)

    # ── CSV ──
    out_csv = OUT_DIR / 'propagation_pdr.csv'
    with open(out_csv, 'w', newline='') as fh:
        w = csv.writer(fh)
        w.writerow(['alpha', 'mean_rsu_received', 'ci95',
                    'n_seeds', 'relative_pdr', 'relative_ci95'])
        for (a, m, ci, n), rp, rc in zip(rows, rel_pdr, rel_ci):
            w.writerow([a, f'{m:.2f}', f'{ci:.2f}', n,
                        f'{rp:.4f}', f'{rc:.4f}'])

    print(f'\nWrote {out_pdf}')
    print(f'Wrote {out_png}')
    print(f'Wrote {out_csv}')


if __name__ == '__main__':
    main()
