"""Count the detection constructs the manuscript draws on (Supplementary S2).

That table states which construct yields how many atoms, with the share of the corpus using
each. It is the only table in the paper whose figures were written by hand: `results.csv`
carries no column about value modifiers or selector shape, so nothing could check it, and an
audit found three of its six numbers unreproducible under any counting rule. This script is
the generator it lacked.

The counting rule is fixed here and stated in the table, because two defensible rules give
very different answers and the printed figures matched neither: `|contains` appears in far
more rules than it does once each. A **rule** is counted once if the modifier appears
anywhere in its detection block, negated items included, whatever the value shape.
Occurrence counts are emitted beside them so a reader can see the size of the difference
rather than take the choice on trust.

Modifiers are read from `minsupport.RuleResult.modifiers_all`, that is from the same
pySigma parse the measurement itself uses, rather than from the text of the YAML keys. An
earlier version of this script split key strings on `|` and so held a second, independent
notion of what modifiers a rule has -- exactly the re-implementation of the parse §2.1 leaves to pySigma, and does not
do. Selector shape (a list of maps) is still read from the document, because it is a
property of the document rather than of the parse.

The denominator is the scored corpus of §3.1, not the 3 757 documents, so shares here are
comparable with every other share in the paper.

Usage:  python construct_counts.py [--corpus ../sigma-corpus] [--out construct_counts.json]
"""

from __future__ import annotations

import argparse
import csv
import io
import json
from collections import Counter
from pathlib import Path

import yaml

from minsupport import analyse_yaml_doc, iter_rule_files
from pins import INCLUDED_DIRS

# The modifiers §3.2 tabulates. `all` is the one that changes the boolean reading of a list
# from a disjunction to a conjunction; the others are counted because the table names them.
MODIFIERS = ("contains", "endswith", "all", "windash", "base64offset", "re")


def keys_and_values(detection: dict):
    """Every (key, value) pair of every selector, whatever its shape."""
    for name, sel in detection.items():
        if name == "condition":
            continue
        for item in (sel if isinstance(sel, list) else [sel]):
            if isinstance(item, dict):
                for k, v in item.items():
                    yield str(k), v


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", default="../sigma-corpus")
    ap.add_argument("--results", default="results.csv")
    ap.add_argument("--out", default="construct_counts.json")
    args = ap.parse_args()

    root = Path(args.corpus).resolve()
    scored = {r["path"] for r in csv.DictReader(io.open(args.results, encoding="utf-8"))
              if not r["error"]}

    rules = Counter()          # rules using the construct at least once
    occurrences = Counter()    # atoms carrying the modifier
    n = 0
    for path in iter_rule_files(root, INCLUDED_DIRS):
        rel = path.relative_to(root).as_posix()
        if rel not in scored:
            continue
        doc = next((d for d in yaml.safe_load_all(path.read_text(encoding="utf-8"))
                    if isinstance(d, dict) and "detection" in d), None)
        if doc is None:
            continue
        result = analyse_yaml_doc(doc, rel)
        if result is None or result.error:
            continue
        n += 1
        for mod, count in result.modifiers_all.items():
            if mod in MODIFIERS:
                occurrences[mod] += count
                rules[mod] += 1
        # A selector written as a list of maps is a disjunction of conjunctions even when
        # the condition names a single identifier -- the construct that made O6 depart from
        # its prediction. It is a property of the document, not of the parse, so it is read
        # from the document.
        detection = doc.get("detection") or {}
        if any(isinstance(v, list) and any(isinstance(x, dict) for x in v)
               for k, v in detection.items() if k != "condition"):
            rules["list_of_maps"] += 1

    out = {
        "denominator": n,
        "counting_rule": "a rule counts once if the construct appears anywhere in it",
        "rules": {k: rules[k] for k in (*MODIFIERS, "list_of_maps")},
        "occurrences": {k: occurrences[k] for k in MODIFIERS},
        "shares_percent": {k: round(rules[k] / n * 100, 1)
                           for k in (*MODIFIERS, "list_of_maps")},
    }
    Path(args.out).write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(f"{n} scored rules -> {args.out}")
    for k in (*MODIFIERS, "list_of_maps"):
        occ = occurrences[k] if k in MODIFIERS else "-"
        print(f"  {k:14} rules {rules[k]:5} ({rules[k]/n*100:4.1f} %)   occurrences {occ}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
