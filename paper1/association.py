"""Kendall's tau-b between min|S| and cut|F| (Section 3.1), from core/results.csv.

    python paper1/association.py

The population is the rules with a defined cut: evaluated without error and with cut|F| of at
least 1. Both coefficients are computed from the contingency table of the two measures, in exact
integer arithmetic up to the last division:

    tau-b = (C - D) / sqrt((P - Ta) (P - Tb))        gamma = (C - D) / (C + D)

C and D are the concordant and discordant pairs of rules, P is the number of all pairs, and Ta
and Tb are the pairs tied on min|S| and on cut|F|. Needs the standard library only. The script
prints the values and exits with code 1 if tau-b no longer rounds to the value of the paper.
"""

import argparse
import csv
import sys
from collections import Counter
from pathlib import Path

RESULTS = Path(__file__).resolve().parent.parent / "core" / "results.csv"
PAPER_TAU_B = -0.2571


def tied(values) -> int:
    return sum(v * (v - 1) // 2 for v in Counter(values).values())


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", type=Path, default=RESULTS)
    args = ap.parse_args()
    with open(args.results, encoding="utf-8", newline="") as fh:
        rows = [r for r in csv.DictReader(fh) if not r["error"]]
    pairs_of = [(int(r["min_s"]), int(r["cut_f"])) for r in rows
                if r["cut_f"] and int(r["cut_f"]) > 0]
    table = Counter(pairs_of)
    n = len(pairs_of)
    p = n * (n - 1) // 2
    c = sum(v * w for (a, b), v in table.items() for (a2, b2), w in table.items()
            if a2 > a and b2 > b)
    d = sum(v * w for (a, b), v in table.items() for (a2, b2), w in table.items()
            if a2 > a and b2 < b)
    ta, tb = tied(a for a, _ in pairs_of), tied(b for _, b in pairs_of)
    tau = (c - d) / ((p - ta) * (p - tb)) ** 0.5
    print(f"rules with a defined cut   {n}")
    print(f"pairs                      {p}: {c} concordant, {d} discordant, {p - c - d} tied")
    print(f"Kendall tau-b              {tau:.4f}")
    print(f"Goodman-Kruskal gamma      {(c - d) / (c + d):.4f}")
    if round(tau, 4) != PAPER_TAU_B:
        print(f"the paper gives tau-b = {PAPER_TAU_B}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
