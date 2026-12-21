"""R20 — where the binary-node reading of p(AND) gets its ORs from.

Counted over the nodes that connect positive material, the corpus has 4 015 ANDs and 4 399
ORs, p(AND) = 0.477. Counted over binary nodes — a node with k positive children is k - 1
binary nodes of its kind, which is the unit Null B draws a label for — it has 5 637 ANDs
and 30 860 ORs, p(AND) = 0.154. The second count is dominated by wide ORs, and this script
says what those are, so that the difference is a measured fact and not a guess.

An OR node is classed by what sits directly beneath it:

  value list   every child is an atom and all are on one field (`Image: [a, b, c]`), or all
               are keywords
  other        anything else: selections joined by `or`, `1 of sel_*`, a list of maps

AND nodes are classed the same way; an AND of atoms on one field is `field|all: [...]` or
`contains|all`.

    python revision/r20_binary_node_composition.py

Writes r20_binary_node_composition.csv beside this file.
"""

from __future__ import annotations

import csv
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "core"))
sys.path.insert(0, str(ROOT / "paper1"))
sys.path.insert(0, str(HERE))

import null_model as nm  # noqa: E402
import r12_p_and_positive as r12  # noqa: E402
from r18_null_b_unified import load_trees  # noqa: E402


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    trees, _ = load_trees(ROOT / "corpus" / "sigma-corpus")

    nodes, binary, widest = Counter(), Counter(), Counter()

    def walk(t) -> bool:
        if r12.is_leaf(t):
            return not (t is nm.TRUE or t == nm.TRUE)
        bearing = [x for x in t[1] if walk(x)]
        k = len(bearing)
        if k >= 2:
            atoms = all(x[0] == "atom" for x in bearing)
            one_field = atoms and len({x[1][0] for x in bearing}) == 1
            key = (t[0], "value list" if one_field else "other")
            nodes[key] += 1
            binary[key] += k - 1
            widest[key] = max(widest[key], k)
        return k >= 1

    for t in trees:
        walk(t)

    ref = r12.count(trees)
    for kind in ("and", "or"):
        assert sum(v for (k, _), v in nodes.items() if k == kind) == ref["pruned"][kind]
        assert sum(v for (k, _), v in binary.items() if k == kind) == ref["pruned_binary"][kind]

    tot_n, tot_b = sum(nodes.values()), sum(binary.values())
    print(f"{'kind':5}{'beneath it':12}{'nodes':>8}{'binary nodes':>14}{'share':>8}{'widest':>8}")
    rows = []
    for key in sorted(nodes):
        rows.append([*key, nodes[key], binary[key], f"{binary[key] / tot_b * 100:.2f}",
                     widest[key]])
        print(f"{key[0]:5}{key[1]:12}{nodes[key]:>8}{binary[key]:>14}"
              f"{binary[key] / tot_b * 100:>7.2f}%{widest[key]:>8}")
    a_n = sum(v for (k, _), v in nodes.items() if k == "and")
    a_b = sum(v for (k, _), v in binary.items() if k == "and")
    o_b = tot_b - a_b
    print(f"\nnodes        AND {a_n} : OR {tot_n - a_n}   p(AND) = {a_n / tot_n:.6f}")
    print(f"binary nodes AND {a_b} : OR {o_b}   p(AND) = {a_b / tot_b:.6f}")
    vl = binary[("or", "value list")]
    print(f"value lists are {vl} of the {o_b} binary ORs, {vl / o_b * 100:.2f} %")
    print(f"binary ORs without them: {o_b - vl}; p(AND) would be "
          f"{a_b / (a_b + o_b - vl):.6f}")

    with open(HERE / "r20_binary_node_composition.csv", "w", encoding="utf-8",
              newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["kind", "beneath", "nodes", "binary_nodes", "share_of_binary_pct",
                    "widest"])
        w.writerows(rows)
    print("wrote r20_binary_node_composition.csv")
    return 0


if __name__ == "__main__":
    sys.exit(main())
