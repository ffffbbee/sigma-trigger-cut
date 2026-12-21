"""How many fields the search for cut|F| ranges over, rule by rule.

cut|F| is found by enumerating subsets of the fields a rule's positive-support paths bind,
by increasing size. The search is exhaustive, and so exact, while that universe holds at
most pins.CUT_EXACT_MAX_FIELDS fields; only above it does a budget of
pins.CUT_MAX_FIELDS fields apply. §2.5 of the paper and Supplementary S4 say the largest universe in the
corpus is seven fields, so the budget is never reached and no rule needs more than
2^7 = 128 subsets examined. That is a count, and this is where it is made.

    python paper1/cut_universe.py

Writes cut_universe_sizes.csv beside this file: the number of scored rules at each size of
universe, with the two limits and the largest number of subsets as comment lines.
"""

from __future__ import annotations

import argparse
import csv
import io
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "core"))

import yaml  # noqa: E402
from sigma.rule import SigmaRule  # noqa: E402

from minsupport import minsets  # noqa: E402
from pins import CUT_EXACT_MAX_FIELDS, CUT_MAX_FIELDS, INCLUDED_DIRS  # noqa: E402


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--corpus", default=str(ROOT / "corpus" / "sigma-corpus"))
    ap.add_argument("--out", default=str(HERE / "cut_universe_sizes.csv"))
    args = ap.parse_args()
    corpus = Path(args.corpus)

    pinned = {r["path"]: r for r in
              csv.DictReader(io.open(ROOT / "core" / "results.csv", encoding="utf-8"))}
    sizes = Counter()
    for sub in INCLUDED_DIRS:
        for p in sorted((corpus / sub).rglob("*.yml")):
            rel = p.relative_to(corpus).as_posix()
            if pinned[rel]["error"]:
                continue
            doc = next(d for d in yaml.safe_load_all(p.read_text(encoding="utf-8"))
                       if isinstance(d, dict) and "detection" in d)
            paths = minsets(SigmaRule.from_dict(doc).detection.parsed_condition[0].parse())
            # The universe as minsupport.cut_fields forms it: every field some path binds.
            sizes[len({f for s in paths for f, _ in s if f is not None})] += 1

    largest = max(sizes)
    with open(args.out, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        fh.write(f"# scored_rules,{sum(sizes.values())}\n")
        fh.write(f"# exhaustive_up_to_fields,{CUT_EXACT_MAX_FIELDS}\n")
        fh.write(f"# budget_above_that,{CUT_MAX_FIELDS}\n")
        fh.write(f"# largest_universe,{largest}\n")
        fh.write(f"# most_subsets_for_one_rule,{2 ** largest}\n")
        fh.write(f"# rules_above_exhaustive_limit,"
                 f"{sum(v for k, v in sizes.items() if k > CUT_EXACT_MAX_FIELDS)}\n")
        w.writerow(["fields_in_universe", "rules"])
        for k in sorted(sizes):
            w.writerow([k, sizes[k]])

    print(f"{sum(sizes.values())} scored rules")
    print("fields in the universe -> rules:", dict(sorted(sizes.items())))
    print(f"largest universe: {largest} fields, at most {2 ** largest} subsets for one rule; "
          f"rules above the exhaustive limit of {CUT_EXACT_MAX_FIELDS}: "
          f"{sum(v for k, v in sizes.items() if k > CUT_EXACT_MAX_FIELDS)}")
    print(f"wrote {Path(args.out).name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
