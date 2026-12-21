"""What the rewrite of Box 1 (iv) would cost, for the 612 `all of S*` rules.

Box 1 (iv) tells an author who wants evasion resistance to add an independent detection path on a
disjoint attribute rather than another conjunct. §4.1 concedes that
conjunction is a rational answer to false-positive pressure, which authors feel continuously,
against an evasion risk they feel hypothetically. The paper then recommends the trade without
pricing either side. This prices the side that can be priced from the corpus alone.

Nothing here is telemetry. Two things are computed:

  STRUCTURE, exact.  For each rule, min|S| and the antichain size before and after rewriting
  `all of selection_*` as `1 of selection_*`. This is the triggering cost the rewrite gives
  away, measured the same way §3.1 measures it.

  VOLUME, parametric.  Alert volume needs a match probability, which no public artefact
  supplies. Rather than invent one, the multiplier is reported as a function of an assumed
  per-block probability p under independence:

      conjunction fires with  prod(p_i)          disjunction with  1 - prod(1 - p_i)
      multiplier(p, n) = (1 - (1-p)^n) / p^n

  Reported across three decades of p, so the reader supplies the operating point and reads
  off the order of magnitude. Independence is the assumption that makes this arithmetic
  rather than measurement, and it is stated, not buried: correlated blocks would make the
  conjunction fire more often than prod(p_i) and so shrink the multiplier.

Usage:  python rewrite_cost.py [--corpus ../sigma-corpus]
"""

from __future__ import annotations

import argparse
import csv
import statistics
from collections import Counter
import sys
from pathlib import Path

import yaml
from sigma.rule import SigmaRule
from sigma.conditions import ConditionAND

from null_model import to_tree, minsets, TRUE
# The measure lives in core/: this analysis belongs to the paper, the parser and the
# two measures belong to both. Importing it by path rather than through PYTHONPATH
# keeps the script runnable on its own, which is what REPRODUCE.md tells a reader to do.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "core"))
from minsupport import AntichainOverflow


def blocks_of(tree):
    """The conjuncts of a top-level AND; `all of S*` parses to exactly that."""
    if tree is TRUE or tree == TRUE or tree[0] != "and":
        return None
    return tree[1]


def stats(tree):
    m = minsets(tree)
    return (min(len(s) for s in m) if m else 0), len(m)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--corpus", default="../sigma-corpus")
    ap.add_argument("--csv", default=str(Path(__file__).resolve().parent.parent / "core" / "results.csv"))
    ap.add_argument("--out", default="rewrite_cost.csv")
    args = ap.parse_args()
    root = Path(args.corpus)

    want = {r["path"] for r in csv.DictReader(open(args.csv, encoding="utf-8"))
            if not r["error"] and r["shape"] == "all of S*"}
    print(f"{len(want)} rules of shape `all of S*`")

    rows, skipped = [], 0
    for rel in sorted(want):
        doc = next(d for d in yaml.safe_load_all((root / rel).read_text(encoding="utf-8"))
                   if isinstance(d, dict) and "detection" in d)
        try:
            rule = SigmaRule.from_dict(doc)
            t = to_tree(rule.detection.parsed_condition[0].parse())
            bl = blocks_of(t)
            if not bl or len(bl) < 2:
                skipped += 1
                continue
            before_s, before_m = stats(t)
            after_s, after_m = stats(("or", bl))
            per = [stats(b) for b in bl]
        except (AntichainOverflow, Exception):
            skipped += 1
            continue
        rows.append(dict(path=rel, n_blocks=len(bl),
                         min_s_before=before_s, min_s_after=after_s,
                         paths_before=before_m, paths_after=after_m,
                         narrowest_block_min_s=min(p[0] for p in per),
                         widest_block_paths=max(p[1] for p in per)))
    print(f"{len(rows)} priced, {skipped} skipped\n")

    with open(args.out, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    nb = Counter(r["n_blocks"] for r in rows)
    print("blocks per rule:", dict(sorted(nb.items())))
    print(f"median min|S| {statistics.median(r['min_s_before'] for r in rows):.0f} -> "
          f"{statistics.median(r['min_s_after'] for r in rows):.0f}")
    fell = sum(1 for r in rows if r["min_s_after"] < r["min_s_before"])
    print(f"min|S| falls for {fell} of {len(rows)} ({100*fell/len(rows):.1f} %)")
    print(f"median antichain {statistics.median(r['paths_before'] for r in rows):.0f} -> "
          f"{statistics.median(r['paths_after'] for r in rows):.0f}")
    print()

    print("volume multiplier (1-(1-p)^n)/p^n, by assumed per-block match probability p:")
    print(f"{'p':>8}", "".join(f"{'n='+str(k):>14}" for k in sorted(nb) if nb[k]),
          f"{'corpus median':>16}")
    for p in (1e-1, 1e-2, 1e-3):
        cells = []
        for k in sorted(nb):
            if not nb[k]:
                continue
            cells.append(f"{(1-(1-p)**k)/p**k:>14.3g}")
        med = statistics.median((1-(1-p)**r["n_blocks"])/p**r["n_blocks"] for r in rows)
        print(f"{p:>8.0e}", "".join(cells), f"{med:>16.3g}")
    print("\nIndependence assumed; correlated blocks would shrink these.")
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
