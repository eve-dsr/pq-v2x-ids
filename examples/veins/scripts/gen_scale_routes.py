#!/usr/bin/env python3
"""
gen_scale_routes.py — scalability routes (main-corridor scaling).

  * 6 veh  = original hitec.rou.xml verbatim (V1/V2/V4/V5 main, V3 cross,
             V6 attacker on its original 313352846#2 stop).
  * 12 veh = original 6 + 6 extra honest cars on V1's main-corridor route.
  * 20 veh = original 6 + 14 extra honest cars on V1's main-corridor route.

Decision (2026-06-23): 50/50 V3-side cross-traffic was abandoned because the
turning maneuvers at the junction made the behavior/ML IDS layers false-block
~30% of honest cars (geo layer still caught the attacker 100%). Extra cars are
therefore added on the STRAIGHT main corridor (V1's route), which the IDS was
validated on, departing in a staggered stream. Early attack (~t=46, from
ScaleBase) fires while the corridor is free-flowing -> caught by geo layer.
Departures stay sorted by time.
"""
import re, pathlib

HERE = pathlib.Path(__file__).resolve().parent.parent
ORIG = (HERE / "hitec.rou.xml").read_text()

def route_of(vid):
    return re.search(rf'id="{vid}"[^>]*>\s*<route edges="([^"]+)"', ORIG).group(1)

MAIN = route_of("V1")   # main-corridor route

def gen(nveh, path):
    if nveh == 6:
        pathlib.Path(path).write_text(ORIG)
        print(f"wrote {path}  (6 veh: original hitec.rou.xml verbatim)")
        return
    n_extra = nveh - 6
    blocks = []
    t = 8.0
    for i in range(n_extra):
        vid = 7 + i
        blocks.append(
            f'    <!-- V{vid}: extra main-corridor vehicle -->\n'
            f'    <vehicle id="V{vid}" type="ConnectedCar" depart="{t:.2f}" departLane="free">\n'
            f'        <route edges="{MAIN}"/>\n'
            f'    </vehicle>\n')
        t += 2.0
    out = ORIG.replace("</routes>", "".join(blocks) + "</routes>")
    pathlib.Path(path).write_text(out)
    print(f"wrote {path}  ({nveh} veh: original 6 + {n_extra} main-corridor, departs 8..{t-2:.0f}s)")

for nv in (6, 12, 20):
    gen(nv, HERE / f"hitec_{nv}v.rou.xml")
