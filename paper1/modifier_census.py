"""Every value modifier pySigma knows, and how much of the corpus uses each.

Supplementary S2 says the canonical value of an atom was audited against all the
modifiers pySigma knows and that only some of them occur in the corpus. Both numbers are
counts, made here: the modifiers are read from pySigma's own table, several names for one
modifier counted once, and each is looked for in every detection item of every rule
document of the pinned corpus.

    python paper1/modifier_census.py

Writes modifier_census.csv beside this file: one row per modifier, with the other names it
is written under, the rule documents and detection items that use it and the values it is
applied to. A modifier the corpus does not use has a row of zeros. The totals are the
first lines, as comments.
"""

from __future__ import annotations

import argparse
import csv
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "core"))

import yaml  # noqa: E402
from sigma.modifiers import modifier_mapping  # noqa: E402
from sigma.rule import SigmaDetection, SigmaRule  # noqa: E402

from pins import INCLUDED_DIRS  # noqa: E402

# pySigma maps several names to one class (`i` and `ignorecase`); the first is the name used.
NAME: dict[type, str] = {}
for _k, _v in modifier_mapping.items():
    NAME.setdefault(_v, _k)
ALIASES = {k: NAME[v] for k, v in modifier_mapping.items() if NAME[v] != k}


def items(det):
    for di in det.detection_items:
        if isinstance(di, SigmaDetection):
            yield from items(di)
        else:
            yield di


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--corpus", default=str(ROOT / "corpus" / "sigma-corpus"))
    ap.add_argument("--out", default=str(HERE / "modifier_census.csv"))
    args = ap.parse_args()
    corpus = Path(args.corpus)

    rules, used_items, values = Counter(), Counter(), Counter()
    n_docs = 0
    for sub in INCLUDED_DIRS:
        for p in sorted((corpus / sub).rglob("*.yml")):
            for doc in yaml.safe_load_all(p.read_text(encoding="utf-8")):
                if not isinstance(doc, dict) or "detection" not in doc:
                    continue
                n_docs += 1
                seen = set()
                for det in SigmaRule.from_dict(doc).detection.detections.values():
                    for di in items(det):
                        for m in (NAME[c] for c in di.modifiers):
                            used_items[m] += 1
                            values[m] += len(di.value)
                            seen.add(m)
                for m in seen:
                    rules[m] += 1

    known = sorted(NAME.values(), key=lambda m: (-rules[m], m))
    present = [m for m in known if used_items[m]]
    with open(args.out, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        fh.write(f"# rule_documents,{n_docs}\n")
        fh.write(f"# modifiers_known_to_pysigma,{len(known)}\n")
        fh.write(f"# further_names_that_are_aliases,{len(ALIASES)}\n")
        fh.write(f"# modifiers_in_the_corpus,{len(present)}\n")
        w.writerow(["modifier", "also_written_as", "rules", "detection_items", "values"])
        for m in known:
            w.writerow([m, " ".join(sorted(a for a, t in ALIASES.items() if t == m)),
                        rules[m], used_items[m], values[m]])

    print(f"{n_docs} rule documents")
    print(f"modifiers known to pySigma: {len(known)} ({len(ALIASES)} further names are "
          f"aliases); in the corpus: {len(present)}; not in the corpus: "
          f"{len(known) - len(present)}")
    for m in present:
        print(f"  {m:<14}{rules[m]:>6}{used_items[m]:>7}{values[m]:>7}")
    print("not in the corpus:", ", ".join(sorted(m for m in known if not used_items[m])))
    print(f"wrote {Path(args.out).name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
