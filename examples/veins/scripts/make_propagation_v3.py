#!/usr/bin/env python3
"""
make_propagation_v3.py -- Figure 12 (propagation_pdr) of the revised paper, from
the final-build path-loss sweep PL200..PL330 (results_v3_pl/).

Scenario: Scale06 (six vehicles, SUMO seed = run number, attacker V6, 300 s,
20 runs per exponent) with the default radio model of config.xml
(SimplePathlossModel only) and its exponent alpha varied.

Per run:
  reach      = RSU receptions of the vehicles' 10 Hz application beacons
               (scalar rsu[*].appl receivedBSMs) / beacons sent
               (node[*].appl generatedBSMs): RSUs reached per beacon
  enrolled   = vehicles that sent at least one secured BSM
               (node[*].appl wireFrames:TELEMETRY > 0), of 6
  delivered  = unique secured BSMs (vehicleId, packetSeq) logged by at least
               one RSU / secured BSMs sent (sum of wireFrames:TELEMETRY)
  attack     = the fabricated BSM reached an RSU / was blocked there
Output (to OUT, default ../../manuscripts):
  propagation_pdr.{pdf,png}, propagation_v3_numbers.csv (per alpha),
  propagation_v3_runs.csv (per run)
"""
import csv
import glob
import math
import re
import sqlite3
import sys
from pathlib import Path

import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

SIM = Path(__file__).resolve().parent.parent
RES = SIM / "results_v3_pl"
OUT = Path(sys.argv[1]) if len(sys.argv) > 1 else SIM.parent.parent / "manuscripts"
CFGS = [("PL200", 2.0), ("PL2025", 2.025), ("PL205", 2.05), ("PL2075", 2.075), ("PL210", 2.1),
        ("PL220", 2.2), ("PL250", 2.5), ("PL280", 2.8), ("PL330", 3.3)]
SCALAR = re.compile(r"^scalar\s+Scenario\.(node|rsu)\[(\d+)\]\.appl\s+(\S+)\s+(\S+)", re.M)


def run_metrics(cfg, r):
    sca = RES / f"{cfg}-#{r}.sca"
    text = sca.read_text(errors="ignore")
    beacons = rx = 0.0
    tele = {}
    for kind, idx, name, val in SCALAR.findall(text):
        v = float(val)
        if kind == "node" and name == "generatedBSMs":
            beacons += v
        elif kind == "rsu" and name == "receivedBSMs":
            rx += v
        elif kind == "node" and name == "wireFrames:TELEMETRY":
            tele[idx] = v
    sent = sum(tele.values())
    enrolled = sum(1 for v in tele.values() if v > 0)
    uniq, att_rx, att_blocked = set(), 0, 0
    for f in glob.glob(str(RES / f"{cfg}_run{r}_rsu[0-9][0-9].db")):
        con = sqlite3.connect(f)
        uniq.update(con.execute("select distinct vehicleId, packetSeq from telemetry "
                                "where isGroundTruthAttack=0").fetchall())
        a = con.execute("select count(*), sum(verdict!='OK') from telemetry where isGroundTruthAttack=1").fetchone()
        att_rx += a[0]; att_blocked += (a[1] or 0)
        con.close()
    return dict(config=cfg, run=r, beacons=int(beacons), beacon_rx=int(rx),
                reach=rx / beacons if beacons else math.nan, enrolled=enrolled,
                secured_sent=int(sent), secured_delivered=len(uniq),
                delivered=len(uniq) / sent if sent else math.nan,
                attack_reached=int(att_rx > 0), attack_blocked=int(att_blocked > 0))


def mean_ci(x):
    a = np.asarray(x, float)
    if len(a) < 2:
        return float(a.mean()), 0.0
    return float(a.mean()), 1.96 * float(a.std(ddof=1)) / math.sqrt(len(a))


runs, summ = [], []
for cfg, alpha in CFGS:
    rr = [run_metrics(cfg, r) for r in range(20) if (RES / f"{cfg}-#{r}.sca").exists()]
    runs += rr
    s = dict(config=cfg, alpha=alpha, runs=len(rr))
    for k in ("reach", "enrolled"):
        s[k], s[k + "_ci"] = mean_ci([x[k] for x in rr])
    d = [x["delivered"] for x in rr if x["secured_sent"] > 0]      # runs that sent secured BSMs
    s["runs_sending"] = len(d)
    s["delivered"], s["delivered_ci"] = mean_ci(d) if d else (math.nan, 0.0)
    s["secured_delivered"] = sum(x["secured_delivered"] for x in rr)
    s["runs_any_enrolled"] = sum(x["enrolled"] > 0 for x in rr)
    s["vehicle_runs_enrolled"] = sum(x["enrolled"] for x in rr)
    s["secured_sent"] = sum(x["secured_sent"] for x in rr)
    s["attack_reached"] = sum(x["attack_reached"] for x in rr)
    s["attack_blocked"] = sum(x["attack_blocked"] for x in rr)
    summ.append(s)
    print(f"{cfg} a={alpha}: runs={s['runs']} reach/beacon={s['reach']:.2f}±{s['reach_ci']:.2f} "
          f"enrolled={s['enrolled']:.2f}±{s['enrolled_ci']:.2f} of 6 ({s['vehicle_runs_enrolled']}/{6 * s['runs']} vehicle-runs, "
          f"{s['runs_any_enrolled']} runs with any) delivered={s['delivered']:.3f}±{s['delivered_ci']:.3f} "
          f"(over {s['runs_sending']} runs) secured sent={s['secured_sent']} delivered={s['secured_delivered']} attack reached/blocked={s['attack_reached']}/{s['attack_blocked']}")

OUT.mkdir(parents=True, exist_ok=True)
for name, rows in (("propagation_v3_numbers.csv", summ), ("propagation_v3_runs.csv", runs)):
    with open(OUT / name, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader(); w.writerows(rows)

# ---------------------------------------------------------------- figure (old Fig 12 style, two panels)
plt.rcParams.update({"font.size": 10, "axes.grid": True, "grid.alpha": 0.3, "grid.linestyle": "--"})
al = [s["alpha"] for s in summ]
fig, (axA, axB) = plt.subplots(1, 2, figsize=(9.6, 3.7))
axA.errorbar(al, [s["reach"] for s in summ], yerr=[s["reach_ci"] for s in summ], marker="o", ms=5, lw=1.8,
             color="#2e7d32", ecolor="#2e7d32", capsize=4, capthick=1.2)
axA.axhline(21, color="grey", ls=":", lw=1.0)
axA.text(3.3, 21.4, "21 RSUs", fontsize=8, color="grey", ha="right")
axA.set_xlabel(r"Path-loss exponent $\alpha$")
axA.set_ylabel("RSUs reached per beacon")
axA.set_title("(a) Radio reach of a vehicle's beacon", fontsize=10)
axA.set_ylim(-0.5, 23); axA.set_xlim(1.95, 3.35)

axB.errorbar(al, [s["enrolled"] / 6 for s in summ], yerr=[s["enrolled_ci"] / 6 for s in summ], marker="o", ms=5,
             lw=1.8, color="#2e7d32", ecolor="#2e7d32", capsize=4, capthick=1.2, label="vehicles enrolled (of 6)")
dsel = [s for s in summ if s["runs_sending"] > 0]
axB.errorbar([s["alpha"] for s in dsel], [s["delivered"] for s in dsel], yerr=[s["delivered_ci"] for s in dsel],
             marker="s", ms=5, lw=1.8,
             ls="--", color="#2c7fb8", ecolor="#2c7fb8", capsize=4, capthick=1.2,
             label="secured BSMs received by an RSU\n(runs in which BSMs were sent)")
axB.set_xlabel(r"Path-loss exponent $\alpha$")
axB.set_ylabel("Share")
axB.set_title("(b) Enrollment and secured-BSM delivery", fontsize=10)
axB.set_ylim(-0.03, 1.08); axB.set_xlim(1.95, 3.35)
axB.legend(fontsize=8, loc="upper right")
ins = axB.inset_axes([0.40, 0.20, 0.56, 0.45])          # zoom on the enrollment cliff
zsel = [s for s in summ if s["alpha"] <= 2.11]
ins.errorbar([s["alpha"] for s in zsel], [s["enrolled"] / 6 for s in zsel], yerr=[s["enrolled_ci"] / 6 for s in zsel],
             marker="o", ms=4, lw=1.5, color="#2e7d32", ecolor="#2e7d32", capsize=3)
zd = [s for s in zsel if s["runs_sending"] > 0]
ins.errorbar([s["alpha"] for s in zd], [s["delivered"] for s in zd], yerr=[s["delivered_ci"] for s in zd],
             marker="s", ms=4, lw=1.5, ls="--", color="#2c7fb8", ecolor="#2c7fb8", capsize=3)
for s_ in zsel:
    ins.annotate(f"{s_['runs_any_enrolled']}/{s_['runs']}", (s_["alpha"], s_["enrolled"] / 6),
                 textcoords="offset points", xytext=(4, -11), fontsize=6.5, color="#2e7d32")
ins.set_xlim(1.99, 2.11); ins.set_ylim(-0.08, 1.12)
ins.set_xticks([2.0, 2.025, 2.05, 2.075, 2.1]); ins.tick_params(labelsize=7)
ins.set_title(r"zoom: $\alpha$ = 2.0--2.1 (runs with any vehicle enrolled)", fontsize=7)
ins.grid(True, alpha=0.3, ls="--")
fig.suptitle("Path-loss sensitivity, six vehicles (20 runs per exponent; 95% CI)", fontsize=10.5, y=1.0)
fig.tight_layout()
fig.savefig(OUT / "propagation_pdr.pdf", bbox_inches="tight")
fig.savefig(OUT / "propagation_pdr.png", dpi=150, bbox_inches="tight")
plt.close(fig)
print("wrote", OUT)
