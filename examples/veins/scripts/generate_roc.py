#!/usr/bin/env python3
"""Generate ROC curve and confusion matrix from replication SQLite DBs.

Usage:
    python3 generate_roc.py results/r2_run*_rsu*.db

Outputs:
    results/roc_curve.pdf
    results/confusion_matrix.pdf
    results/ids_metrics.csv
"""
import sys
import os
import sqlite3
import numpy as np

# Matplotlib with non-interactive backend (no display needed)
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt


def load_telemetry(db_paths):
    """Load telemetry rows with Mahalanobis scores from all DBs."""
    rows = []
    for path in db_paths:
        if not os.path.exists(path):
            print(f"WARN: {path} not found, skipping", file=sys.stderr)
            continue
        try:
            conn = sqlite3.connect(path)
            # Check if new columns exist (backward compat)
            cur = conn.execute("PRAGMA table_info(telemetry)")
            cols = {r[1] for r in cur.fetchall()}
            if 'mahalScore' not in cols or 'isGroundTruthAttack' not in cols:
                print(f"WARN: {path} missing R2 columns, skipping", file=sys.stderr)
                conn.close()
                continue
            cur = conn.execute(
                "SELECT verdict, isGroundTruthAttack, mahalScore "
                "FROM telemetry WHERE mahalScore >= 0"
            )
            rows.extend(cur.fetchall())
            conn.close()
        except sqlite3.Error as e:
            print(f"WARN: {path}: {e}", file=sys.stderr)
    return rows


def load_ids_events(db_paths):
    """Load IDS block events for confusion matrix (detected attacks)."""
    events = []
    for path in db_paths:
        if not os.path.exists(path):
            continue
        try:
            conn = sqlite3.connect(path)
            cur = conn.execute(
                "SELECT vehicleId, attackCode FROM ids_events "
                "WHERE eventType = 'BLOCK'"
            )
            events.extend(cur.fetchall())
            conn.close()
        except sqlite3.Error:
            pass
    return events


def main():
    db_paths = sys.argv[1:]
    if not db_paths:
        print("Usage: generate_roc.py results/r2_run*_rsu*.db")
        sys.exit(1)

    rows = load_telemetry(db_paths)
    if not rows:
        print("ERROR: No scored telemetry rows found. Run simulation first.")
        sys.exit(1)

    verdicts = [r[0] for r in rows]
    y_true = np.array([r[1] for r in rows])
    scores = np.array([r[2] for r in rows])

    # Binary prediction from full pipeline: BLOCKED=1, OK=0
    y_pred = np.array([1 if v != "OK" else 0 for v in verdicts])

    # ── ROC curve (continuous Mahalanobis score) ──
    # Sort by descending score, compute TPR/FPR at each threshold
    sorted_idx = np.argsort(-scores)
    y_sorted = y_true[sorted_idx]
    s_sorted = scores[sorted_idx]

    total_pos = np.sum(y_true == 1)
    total_neg = np.sum(y_true == 0)

    if total_pos == 0 or total_neg == 0:
        print(f"WARN: Cannot compute ROC (pos={total_pos}, neg={total_neg})")
        print("Skipping ROC curve generation.")
    else:
        tpr_list = [0.0]
        fpr_list = [0.0]
        tp_cum = 0
        fp_cum = 0

        for i in range(len(y_sorted)):
            if y_sorted[i] == 1:
                tp_cum += 1
            else:
                fp_cum += 1
            # Only record when threshold changes
            if i == len(y_sorted) - 1 or s_sorted[i] != s_sorted[i + 1]:
                tpr_list.append(tp_cum / total_pos)
                fpr_list.append(fp_cum / total_neg)

        fpr_arr = np.array(fpr_list)
        tpr_arr = np.array(tpr_list)

        # AUC via trapezoidal rule
        roc_auc = np.trapz(tpr_arr, fpr_arr)

        fig, ax = plt.subplots(figsize=(6, 5))
        ax.plot(fpr_arr, tpr_arr, 'b-', lw=2,
                label=f'ML Layer (AUC = {roc_auc:.3f})')
        ax.plot([0, 1], [0, 1], 'k--', lw=1)
        ax.set_xlabel('False Positive Rate')
        ax.set_ylabel('True Positive Rate')
        ax.set_title('IDS ROC Curve (Mahalanobis Score)')
        ax.legend(loc='lower right')
        ax.grid(True, alpha=0.3)
        fig.tight_layout()
        fig.savefig('results/roc_curve.pdf', dpi=150)
        plt.close(fig)
        print(f"ROC AUC = {roc_auc:.4f}  (saved results/roc_curve.pdf)")

    # ── Confusion matrix (binary: full pipeline) ──
    tp = int(np.sum((y_true == 1) & (y_pred == 1)))
    fp = int(np.sum((y_true == 0) & (y_pred == 1)))
    tn = int(np.sum((y_true == 0) & (y_pred == 0)))
    fn = int(np.sum((y_true == 1) & (y_pred == 0)))

    cm = np.array([[tn, fp], [fn, tp]])

    fig2, ax2 = plt.subplots(figsize=(5, 4))
    im = ax2.imshow(cm, cmap='Blues')
    ax2.set_xticks([0, 1])
    ax2.set_yticks([0, 1])
    ax2.set_xticklabels(['Benign', 'Attack'])
    ax2.set_yticklabels(['Benign', 'Attack'])
    ax2.set_xlabel('Predicted')
    ax2.set_ylabel('Actual')
    ax2.set_title('IDS Confusion Matrix')
    # Annotate cells
    for i in range(2):
        for j in range(2):
            color = 'white' if cm[i, j] > cm.max() / 2 else 'black'
            ax2.text(j, i, str(cm[i, j]), ha='center', va='center',
                     color=color, fontsize=14, fontweight='bold')
    fig2.colorbar(im)
    fig2.tight_layout()
    fig2.savefig('results/confusion_matrix.pdf', dpi=150)
    plt.close(fig2)
    print(f"Confusion matrix saved to results/confusion_matrix.pdf")

    # ── Summary metrics ──
    tpr_val = tp / (tp + fn) if (tp + fn) > 0 else 0
    fpr_val = fp / (fp + tn) if (fp + tn) > 0 else 0
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0
    f1 = (2 * precision * tpr_val / (precision + tpr_val)
          if (precision + tpr_val) > 0 else 0)

    print(f"\n=== Full-Pipeline Detection Metrics ===")
    print(f"TP={tp}  FP={fp}  TN={tn}  FN={fn}")
    print(f"TPR(recall) = {tpr_val:.4f}")
    print(f"FPR         = {fpr_val:.4f}")
    print(f"Precision   = {precision:.4f}")
    print(f"F1          = {f1:.4f}")

    with open('results/ids_metrics.csv', 'w') as f:
        f.write("metric,value\n")
        if total_pos > 0 and total_neg > 0:
            f.write(f"AUC,{roc_auc:.4f}\n")
        f.write(f"TPR,{tpr_val:.4f}\n")
        f.write(f"FPR,{fpr_val:.4f}\n")
        f.write(f"Precision,{precision:.4f}\n")
        f.write(f"F1,{f1:.4f}\n")
        f.write(f"TP,{tp}\n")
        f.write(f"FP,{fp}\n")
        f.write(f"TN,{tn}\n")
        f.write(f"FN,{fn}\n")
        f.write(f"total_scored_messages,{len(rows)}\n")
    print(f"Metrics saved to results/ids_metrics.csv")


if __name__ == '__main__':
    main()
