#!/usr/bin/env python3
"""
make_revision_tables.py — LaTeX tables for the revised manuscript, drawn from aggregate_v2.py and
select_stats.py summaries, so that no number is transcribed by hand.

  make_revision_tables.py --out DIR --scale SCALE.json --ablation ABLATION.json \\
      [--select SELECT.json]

Writes scalability_revision.tex (replaces Table 17), ablation_revision.tex
(replaces Table 18; the full-pipeline row is Scale20) and, with --select,
target_selection.tex (new table "Attacker target selection").

Detection is k/n runs with a Wilson 95 % interval. A false-positive rate or an
isolation rate of zero is printed with its 95 % upper bound (Wilson per unique
benign BSM, Garwood per vehicle-hour). Resource figures are means with t-based
95 % half-widths.
"""
import argparse
import json
from pathlib import Path

SCALE_ROWS = [("Scale06", 6), ("Scale12", 12), ("Scale20", 20), ("Scale50", 50)]
ABLATION_ROWS = [  # (config, label, group)
    ("Scale20", "Full (all layers)", "ablation"),
    ("Ab20-NoGeo", "No geographic (L5 off)", "ablation"),
    ("Ab20-NoL6", "No L6 (physics/ML/drift off)", "ablation"),
    ("Ab20-CryptoOnly", "Crypto-only (L0--L4 only)", "ablation"),
    ("Base20-PhysOnly", "Physics-only", "baseline"),
    ("Base20-MahalOnly", "Mahalanobis-only", "baseline"),
    ("Base20-GeoOnly", "Geographic-only", "baseline"),
]
LAYER = {"BLOCK_FAKE_CONG": "L5", "BLOCK_PHYS": "L6 physics", "BLOCK_ML": "L6 Mahalanobis",
         "BLOCK_DRIFT": "L6 drift"}
# The attack fires at t~46 s in every config. Scale50's extra vehicles depart
# from t=36 s and are not yet heard then, so its SELECT lines and claims are
# those of the Scale20 run with the same seed.
REPEATS_20 = {"Scale50"}
SELECT_CONFIGS = {"Scale06": 6, "Scale12": 12, "Scale20": 20}


def sci(x):
    """3.2e-06 -> 3.2\\times10^{-6}"""
    m, e = f"{x:.1e}".split("e")
    return rf"{m}\times10^{{{int(e)}}}"


def det(s):
    lo, hi = s["det_wilson"]
    return rf"{s['detected']}/{s['runs_with_attack']} [{lo:.2f}, {hi:.2f}]"


def fpr(s):
    lo, hi = s["fpr_unique_wilson"]
    if s["fp_msgs"] == 0:
        return rf"0 ($<{sci(hi)}$)"
    return rf"${sci(s['fpr_unique'])}$ [${sci(lo)}$, ${sci(hi)}$]"


def iso(s):
    lo, hi = s["isolations_per_vh_ci"]
    if s["isolated_honest"] == 0:
        return rf"0 ($<{hi:.2f}$)"
    return rf"{s['isolations_per_vh']:.2f} [{lo:.2f}, {hi:.2f}]"


def mean_ci(s, key, fmt, scale=1.0):
    if key not in s:
        return "--"
    m, half = s[key]
    return rf"${fmt.format(m * scale)}\pm{fmt.format(half * scale)}$"


def layers(s):
    v = s.get("blocking_verdict_runs") or {}
    return ", ".join(f"{LAYER.get(k, k)} ({n})" for k, n in sorted(v.items(), key=lambda kv: -kv[1])) or "--"


def table(caption, label, colspec, header, body):
    return "\n".join([
        r"\begin{table}[!htbp]", r"\centering", rf"\caption{{{caption}}}", rf"\label{{{label}}}",
        r"\setlength{\tabcolsep}{4pt}", rf"\begin{{tabular}}{{{colspec}}}", r"\toprule",
        header + r" \\", r"\midrule", *body, r"\bottomrule", r"\end{tabular}", r"\end{table}", ""])


def scalability(scale):
    cols = [(cfg, n) for cfg, n in SCALE_ROWS if cfg in scale]
    rows = [
        ("TLS handshake CPU / veh, CORE ($\\mu$s)", lambda s: mean_ci(s, "coreHandshakeCpuPerVehicleUs", "{:.0f}")),
        ("IDS+crypto CPU / evaluated BSM ($\\mu$s)", lambda s: mean_ci(s, "rsuCpuPerIdsBsmUs", "{:.1f}")),
        ("RSU CPU utilisation (\\% of a core)", lambda s: mean_ci(s, "rsuCpuUtilization", "{:.2f}", 100)),
        ("Simulator peak RSS (MB)", lambda s: mean_ci(s, "procPeakRssMB", "{:.1f}")),
        ("Frames sent per BSM", lambda s: mean_ci(s, "framesPerBsm", "{:.2f}")),
        ("Channel busy, vehicle side (\\%)", lambda s: mean_ci(s, "channelBusy", "{:.1f}", 100)),
        ("Packet-delivery ratio", lambda s: mean_ci(s, "pdr", "{:.3f}")),
        ("Honest vehicles without a session", None),
        ("Detected runs [Wilson 95\\%]", det),
        ("False positives / unique BSM", fpr),
        ("False isolations / veh-h", iso),
    ]
    body = []
    for name, fn in rows:
        cells = []
        for cfg, n in cols:
            s = scale[cfg]
            if fn is None:  # vehicles never heard by any RSU: no session, no BSM
                expected = (n - 1) * s["runs"]
                cells.append(f"{expected - s['honest_vehicle_runs']}/{expected}")
            elif fn is det and cfg in REPEATS_20:
                cells.append(fn(s) + r"$^{\dagger}$")
            else:
                cells.append(fn(s))
        body.append(f"{name} & " + " & ".join(cells) + r" \\")
    return table("Scalability vs.\\ vehicle count (20 runs per fleet size, each with its own SUMO seed; "
                 "300\\,s, $\\alpha=2.0$; $\\pm$ 95\\% CI over runs). CPU is measured on one core of the "
                 "simulation host. CPU per BSM is the RSU's non-handshake CPU divided by the BSMs its IDS "
                 "evaluated, and utilisation is its mean over the 21 RSUs; handshake CPU is the CORE RSU's "
                 "per completed handshake. A vehicle sends one frame per BSM to the RSU plus one separately "
                 "encrypted copy per V2V peer; RSUs discard the copies unverified. "
                 "$^{\\dagger}$The attack fires at $t\\approx46$\\,s, before the additional vehicles enter: "
                 "it repeats the 20-vehicle attack and does not test detection on the saturated channel",
                 "tab:scalability", "l" + "c" * len(cols),
                 "Metric & " + " & ".join(f"{n} veh" for _, n in cols), body)


def ablation(abl):
    body, group = [], None
    for cfg, lab, g in ABLATION_ROWS:
        if cfg not in abl:
            continue
        if g != group:
            if group is not None:
                body.append(r"\midrule")
            title = ("Ablation --- remove a layer from the full pipeline" if g == "ablation"
                     else "Single-layer baselines")
            body.append(rf"\multicolumn{{5}}{{l}}{{\textit{{{title}}}}} \\")
            group = g
        s = abl[cfg]
        body.append(rf"\quad {lab} & {det(s)} & {layers(s)} & {fpr(s)} & {iso(s)} \\")
    return table("Layer ablation and single-layer baselines at 20 vehicles (20 runs each)",
                 "tab:ablation_multi", "lcccc",
                 "Configuration & Detected [Wilson 95\\%] & Deciding layer (runs) & FP / unique BSM "
                 "& Isolations / veh-h", body)


def target_selection(sel):
    body = []
    for s in sorted((s for s in sel if s["config"] in SELECT_CONFIGS),
                    key=lambda s: SELECT_CONFIGS[s["config"]]):
        lo, hi = s["observed_range"]
        cw = [int(w) for w in s["chosen_witnesses"]]  # JSON keys are strings
        alo, ahi = s["candidate_witnesses_range"]
        body.append(rf"{SELECT_CONFIGS[s['config']]} & {s['runs']} & {s['observed_median']:g} ({lo}--{hi}) "
                    rf"& {s['fewest_witness_choice']}/{s['runs']} & {s['fallbacks']} "
                    rf"& {min(cw)}--{max(cw)} & {alo}--{ahi} "
                    rf"& {s['claim_range'][0]:.2f}--{s['claim_range'][1]:.2f} \\")
    return table("Attacker target selection, from the SELECT lines of the run logs (per fleet size): "
                 "vehicles in the attacker's RECON table, runs in which it chose the candidate with the "
                 "fewest witnesses, fallbacks to the last segment passed, witnesses within 100\\,m of the "
                 "chosen segment and of all candidates, and the claimed speed. The 50-vehicle runs are "
                 "not listed: their SELECT inputs, choices and claims are identical to the 20-vehicle runs "
                 "with the same seed, because the attack fires before the additional vehicles enter",
                 "tab:target_selection", "rccccccc",
                 "Veh. & Runs & Observed & Fewest-witness & Fallbacks & Witnesses (chosen) "
                 "& Witnesses (all) & Claim (m/s)", body)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--scale", required=True)
    ap.add_argument("--ablation", required=True)
    ap.add_argument("--select")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)

    scale = {s["config"]: s for s in json.loads(Path(a.scale).read_text())}
    abl = {s["config"]: s for s in json.loads(Path(a.ablation).read_text())}
    if "Scale20" in scale:  # the full pipeline at 20 vehicles is Scale20
        abl["Scale20"] = scale["Scale20"]
    tables = {"scalability_revision.tex": scalability(scale), "ablation_revision.tex": ablation(abl)}
    if a.select:
        tables["target_selection.tex"] = target_selection(json.loads(Path(a.select).read_text()))
    for name, tex in tables.items():
        (out / name).write_text(tex)
        print(f"wrote {out / name}")


if __name__ == "__main__":
    main()
