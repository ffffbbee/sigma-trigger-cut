"""What the measures would read if case and number-as-string were folded in an atom.

Sigma matches a string without regard to case unless `|cased` is given, and a backend
compares `EventID: 4688` and `EventID: '4688'` alike. The measure keeps both pairs apart:
its atom is (field, canonical value), and the canonical value renders what the author
wrote. Under Sigma's semantics those are false splits, one check counted as two atoms.

They can reach one measure only. cut|F| and the necessary fields are taken over fields,
and merging two atoms of one field leaves the field where it was. min|S| counts atoms, so
it can move, and only down: two atoms of one path that become one make the path shorter.
Three counts that are not measures move for the same reason: the number of distinct
positive atoms, the escape set, which counts negated atoms, and the number of paths.

The definition is not changed here. Every scored rule is measured as released and again
with the canonical value replaced, for this script only, by one that folds case and reads
a number as the string of its digits, and the two readings are compared column by column.
Supplementary S2 states the outcome.

    python paper1/fold_case_and_number.py

Writes fold_case_and_number.csv beside this file: one row per rule in which anything at
all differs between the two readings, with both values of every count and every measure,
and what moved. A rule in which nothing differs has no row.
"""

from __future__ import annotations

import argparse
import csv
import io
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "core"))

import yaml  # noqa: E402
from sigma import types as T  # noqa: E402

import minsupport  # noqa: E402
from pins import INCLUDED_DIRS  # noqa: E402

# What is compared between the two readings. The first three are counts; the rest are the
# measures and the classification the paper reports, and §3.2 says none of those moves.
COUNTS = ("n_positive_atoms", "escape_set", "n_antichain")
MEASURES = ("min_s", "cut_f", "necessary_fields", "possible_fields", "shape")
NAMES = {"n_positive_atoms": "positive atoms", "escape_set": "escape set",
         "n_antichain": "paths", "min_s": "min|S|", "cut_f": "cut|F|",
         "necessary_fields": "necessary fields", "possible_fields": "possible fields",
         "shape": "shape"}


def parts(s: T.SigmaString, fold: bool) -> tuple:
    return tuple((p.casefold() if fold else p) if isinstance(p, str) else repr(p) for p in s.s)


def signature(v, fold: bool = False):
    """What a value compares and how, independently of how pySigma prints it.

    `fold` reads the value as Sigma matches it by default: without regard to case, and a
    number as the string of its digits. revision/modifier_audit.py uses the same function
    unfolded, to tell a false merge from a false split.
    """
    if isinstance(v, T.SigmaCasedString):
        return ("string, case-sensitive", parts(v, False))
    if isinstance(v, T.SigmaString):
        return ("string", parts(v, fold))
    if isinstance(v, T.SigmaTimestampPart):
        return ("part of a timestamp", v.timestamp_part.name, v.number)
    if isinstance(v, T.SigmaNumber):
        return ("string", (str(v.number),)) if fold else ("number", v.number)
    if isinstance(v, T.SigmaNull):
        return ("null",)
    if isinstance(v, T.SigmaBool):
        return ("bool", v.boolean)
    if isinstance(v, T.SigmaExists):
        return ("exists", v.exists)
    if isinstance(v, T.SigmaRegularExpression):
        return ("regex", parts(v.regexp, False), tuple(sorted(f.name for f in v.flags)))
    if isinstance(v, T.SigmaCIDRExpression):
        return ("cidr", str(v.network))
    if isinstance(v, T.SigmaCompareExpression):
        return ("compare", v.op.name, v.number.number)
    if isinstance(v, T.SigmaFieldReference):
        return ("fieldref", v.field, v.starts_with, v.ends_with)
    if isinstance(v, T.SigmaExpansion):
        return ("any of", tuple(sorted(repr(signature(x, fold)) for x in v.values)))
    raise TypeError(f"no signature for {type(v).__name__}")


def folded(v) -> str:
    return repr(signature(v, fold=True))


def reading(doc, rel) -> dict:
    r = minsupport.analyse_yaml_doc(doc, rel)
    out = {k: getattr(r, k) for k in COUNTS + MEASURES}
    for k in ("necessary_fields", "possible_fields"):
        out[k] = "|".join(sorted(out[k] or ()))
    return {k: "" if v is None else str(v) for k, v in out.items()}


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--corpus", default=str(ROOT / "corpus" / "sigma-corpus"))
    ap.add_argument("--out", default=str(HERE / "fold_case_and_number.csv"))
    args = ap.parse_args()
    corpus = Path(args.corpus)

    pinned = {r["path"]: r for r in
              csv.DictReader(io.open(ROOT / "core" / "results.csv", encoding="utf-8"))}
    released = minsupport._canon
    n, rows = 0, []
    for sub in INCLUDED_DIRS:
        for p in sorted((corpus / sub).rglob("*.yml")):
            rel = p.relative_to(corpus).as_posix()
            if pinned[rel]["error"]:
                continue
            doc = next(d for d in yaml.safe_load_all(p.read_text(encoding="utf-8"))
                       if isinstance(d, dict) and "detection" in d)
            n += 1
            before = reading(doc, rel)
            minsupport._canon = folded
            try:
                after = reading(doc, rel)
            finally:
                minsupport._canon = released
            # The released reading is recomputed here and has to be the pinned one, or the
            # comparison would be between two things neither of which is the paper's.
            assert (before["min_s"], before["cut_f"]) == (pinned[rel]["min_s"],
                                                          pinned[rel]["cut_f"]), rel
            moved = [k for k in COUNTS + MEASURES if before[k] != after[k]]
            if moved:
                rows.append([rel]
                            + [x for k in COUNTS + MEASURES for x in (before[k], after[k])]
                            + ["; ".join(NAMES[k] for k in moved if k in COUNTS),
                               "; ".join(NAMES[k] for k in moved if k in MEASURES)])

    with open(args.out, "w", encoding="utf-8", newline="") as fh:
        # Every field quoted: the move columns list several names separated by "; ", which a
        # reader that guesses the delimiter would otherwise split on (review of computers-4790162).
        w = csv.writer(fh, lineterminator="\n", quoting=csv.QUOTE_ALL)
        # The population is the first line, as a comment: a table that lists only the rules
        # that moved cannot otherwise say out of how many.
        fh.write(f"# scored_rules,{n}\n")
        w.writerow(["rule"] + [c for k in COUNTS + MEASURES for c in (k, k + "_folded")]
                   + ["counts_that_move", "measures_that_move"])
        w.writerows(rows)

    counts = [r for r in rows if r[-2]]
    measures = [r for r in rows if r[-1]]
    print(f"{n} scored rules, each measured as released and with case and number-as-string "
          f"folded")
    print(f"rules in which a count moves: {len(counts)}")
    for k in COUNTS:
        print(f"    {NAMES[k]:<16} {sum(1 for r in rows if NAMES[k] in r[-2].split('; '))}")
    print(f"rules in which a measure or the shape moves: {len(measures)}")
    for r in rows:
        print(f"  {r[0].rsplit('/', 1)[-1]}: {r[-2]}" + (f" | {r[-1]}" if r[-1] else ""))
    print(f"wrote {Path(args.out).name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
