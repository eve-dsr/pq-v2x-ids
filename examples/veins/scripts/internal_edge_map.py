#!/usr/bin/env python3
"""Map SUMO junction-internal edges (":<junction>_<i>") to the normal edge they lead into.

Revision R1-6: a congestion claim that names a junction connector is resolved
to the road segment the connector leads into before Layer 5 looks up its
reference speed. Reads the <connection from=":..."> entries of a .net.xml and
follows chains of internal edges until a normal edge is reached.

Usage: internal_edge_map.py hitec_fixed.net.xml hitec_internal_edges.csv
"""
import csv
import sys
import xml.etree.ElementTree as ET

def main(net_path, out_path):
    nxt = {}
    for _, el in ET.iterparse(net_path, events=("end",)):
        if el.tag == "connection":
            frm, to = el.get("from", ""), el.get("to", "")
            if frm.startswith(":") and to and frm not in nxt:
                nxt[frm] = to
        el.clear()
    resolved = {}
    for edge in nxt:
        cur, seen = edge, set()
        while cur.startswith(":") and cur in nxt and cur not in seen:
            seen.add(cur)
            cur = nxt[cur]
        if not cur.startswith(":"):
            resolved[edge] = cur
    with open(out_path, "w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")  # plain LF: the C++ loader reads lines
        w.writerow(["internal_edge", "resolved_edge"])
        for k in sorted(resolved):
            w.writerow([k, resolved[k]])
    print(f"{len(resolved)} internal edges resolved -> {out_path}")

if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
