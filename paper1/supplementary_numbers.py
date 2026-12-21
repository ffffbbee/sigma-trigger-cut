"""The numbers of the Supplementary and of §3.3 that no other script prints.

Every figure the paper quotes should be the output of a released script. The ones gathered
here were derived during revision from released artefacts, but by hand or by scripts that
are not part of the release. This script derives each again, from nothing but released
artefacts, the released code and the pinned corpus, and writes them to
`supplementary_numbers.csv`: one row per number, with where the paper quotes it and how it
is computed.

  S1   the positive atoms the null models are built over (40 249 over 3 752 rules)
  S2   the 120 rules with a regular expression, split into decided and undecided, and the 74
       undecided rules without one, split by cause
  S2   the summed deviation from the published shares of Uetz et al. under four counting
       units (from core/calibration.json and revision/t2_calibration_units.json)
  S3   Proposition 3 against the per-rule results
  S4   the largest antichain below the cap, the rules with more than one path of minimum
       size, and the 28 rules for which necessity over M* would claim a field M does not
  §3.3 the share of process_creation in the necessary-field occurrences of CommandLine and
       Image

    python paper1/supplementary_numbers.py

Reads ../core/results.csv, ../core/cosat.csv, ../core/calibration.json,
../revision/t2_calibration_units.json and the corpus at the pinned commit.
"""

from __future__ import annotations

import argparse
import csv
import io
import itertools
import json
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "core"))
sys.path.insert(0, str(ROOT / "revision"))

import yaml  # noqa: E402
from sigma.conditions import ConditionFieldEqualsValueExpression  # noqa: E402
from sigma.rule import SigmaRule  # noqa: E402

import cosat  # noqa: E402
from minsupport import _canon, analyse_yaml_doc, minsets, positive_atoms  # noqa: E402
from pins import INCLUDED_DIRS  # noqa: E402

sys.path.insert(0, str(ROOT / "paper1"))
import null_model as nm  # noqa: E402
from r18_null_b_unified import load_trees  # noqa: E402

FIELDS = ("CommandLine", "Image", "ParentImage")


def doc_of(corpus: Path, path: str) -> dict:
    return next(d for d in yaml.safe_load_all((corpus / path).read_text(encoding="utf-8"))
                if isinstance(d, dict) and "detection" in d)


def parse(corpus: Path, path: str):
    return SigmaRule.from_dict(doc_of(corpus, path)).detection.parsed_condition[0].parse()


def same_field_values(parsed) -> dict:
    """Each atom's value, keyed as minsets keys it, for the pairwise test of cosat.py."""
    values = {}

    def collect(node):
        if isinstance(node, ConditionFieldEqualsValueExpression):
            values[(str(node.field), _canon(node.value))] = node.value
        for a in getattr(node, "args", []):
            collect(a)
    collect(parsed)
    return values


def undecided_pairs(parsed):
    """Every same-field pair of a path whose compatibility cosat.py leaves undecided."""
    values = same_field_values(parsed)
    for s in minsets(parsed):
        by_field = {}
        for f, k in s:
            if f is not None:
                by_field.setdefault(f, []).append(values[(f, k)])
        for vs in by_field.values():
            yield from ((x, y) for x, y in itertools.combinations(vs, 2)
                        if cosat.compatible(x, y) is None)


def regex_splits(corpus: Path, rows: list, cosat_rows: dict, put) -> None:
    from sigma.types import SigmaRegularExpression
    re_rules, undecided = [], [p for p, v in cosat_rows.items() if v.startswith("undecided")]
    for r in rows:
        if analyse_yaml_doc(doc_of(corpus, r["path"]), r["path"]).modifiers_all.get("re"):
            re_rules.append(r["path"])
    put("S2", "rules using |re", len(re_rules), "modifiers_all of every scored rule")
    put("S2", "rules using |re, share of the scored corpus %",
        round(100 * len(re_rules) / len(rows), 1), "")
    decided = [p for p in re_rules if not cosat_rows[p].startswith("undecided")]
    put("S2", "|re rules decided", len(decided), "verdict in core/cosat.csv")
    put("S2", "|re rules undecided", len(re_rules) - len(decided), "")
    alone = negated = 0
    for p in decided:
        parsed = parse(corpus, p)
        values = same_field_values(parsed)
        if any(isinstance(values.get(a), SigmaRegularExpression) for a in positive_atoms(parsed)):
            alone += 1
        else:
            negated += 1
    put("S2", "|re rules decided: regex never shares its field on a path", alone,
        "a positive regex atom that no same-field pair contains")
    put("S2", "|re rules decided: regex only under a negation", negated, "")
    put("S2", "undecided rules", len(undecided), "verdict in core/cosat.csv")
    free = [p for p in undecided if p not in set(re_rules)]
    put("S2", "undecided rules without a regular expression", len(free), "")
    from sigma.types import SigmaExpansion, SigmaString
    causes = Counter()
    for p in free:
        kinds = set()
        for x, y in undecided_pairs(parse(corpus, p)):
            for v in (x, y):
                if cosat.shape_of(v) is None:
                    kinds.add("expansion" if isinstance(v, SigmaExpansion)
                              else "wildcard" if isinstance(v, SigmaString)
                              else type(v).__name__)
        causes[" + ".join(sorted(kinds))] += 1
    put("S2", "undecided without a regex: because of an encoding expansion",
        causes["expansion"], "a SigmaExpansion (|windash, |base64offset) in an undecided pair")
    put("S2", "undecided without a regex: because of a wildcard inside a value",
        causes["wildcard"], "a SigmaString with an interior * or a ? in an undecided pair")
    if set(causes) - {"expansion", "wildcard"}:
        put("S2", "undecided without a regex: other causes",
            sum(v for k, v in causes.items() if k not in ("expansion", "wildcard")), "")


def calibration_readings(put) -> None:
    cal = json.loads((ROOT / "core" / "calibration.json").read_text(encoding="utf-8"))
    units = json.loads((ROOT / "revision" / "t2_calibration_units.json").read_text(encoding="utf-8"))
    pub = cal["uetz_published"]
    s21 = cal["slices"]["uetz_2021_dir"]
    shares = {
        "per_item": {f: 100 * s21["per_item"][f] / s21["items_total"] for f in FIELDS},
        "per_value": {f: 100 * s21["per_value"][f] / s21["values_total"] for f in FIELDS},
        "per_rule": {f: units["years"]["2021"]["per_rule"][f] for f in FIELDS},
        "per_atom": {f: units["years"]["2021"]["per_atom"][f] for f in FIELDS},
    }
    for unit, sh in shares.items():
        # The deviations are summed over the three published fields from the unrounded
        # shares, and only the sum is rounded.
        put("S2", f"calibration, summed deviation from the published shares, {unit}",
            round(sum(abs(sh[f] - pub[f]) for f in FIELDS), 2),
            "sum over CommandLine, Image, ParentImage of |share at the 2021 commit - published|")


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", default=str(ROOT / "corpus" / "sigma-corpus"))
    ap.add_argument("--out", default=str(HERE / "supplementary_numbers.csv"))
    args = ap.parse_args()
    corpus = Path(args.corpus).resolve()

    all_rows = list(csv.DictReader(io.open(ROOT / "core" / "results.csv", encoding="utf-8")))
    rows = [r for r in all_rows if not r["error"]]
    cosat_rows = {r["path"]: r["verdict"]
                  for r in csv.DictReader(io.open(ROOT / "core" / "cosat.csv", encoding="utf-8"))}
    out = []

    def put(where, what, value, how):
        out.append({"where": where, "quantity": what, "value": value, "definition": how})
        print(f"  {where:5} {what:<72} {value}")

    # S1: the atoms Null A and Null B place, with multiplicity, over the rules that have one.
    trees, _ = load_trees(corpus)
    trees = [t for t in trees if nm.leaves(t)]
    put("S1", "rules the null models run over", len(trees), "rules with a positive atom")
    put("S1", "positive atoms over those rules", sum(len(nm.leaves(t)) for t in trees),
        "leaves of null_model.to_tree, with multiplicity")

    regex_splits(corpus, rows, cosat_rows, put)
    calibration_readings(put)

    # S3: the bound of Proposition 3, distinct positive atoms >= cut|F| + min|S| - 1.
    defined = [r for r in rows if int(r["cut_f"]) > 0]
    bound = lambda r: int(r["cut_f"]) + int(r["min_s"]) - 1                 # noqa: E731
    eq = [r for r in defined if int(r["n_positive_atoms"]) == bound(r)]
    put("S3", "rules with a defined cut", len(defined), "cut_f > 0 in core/results.csv")
    put("S3", "rules below the bound", sum(int(r["n_positive_atoms"]) < bound(r) for r in defined),
        "n_positive_atoms < cut_f + min_s - 1")
    put("S3", "rules at the bound", len(eq), "n_positive_atoms == cut_f + min_s - 1")
    put("S3", "rules at the bound, share %", round(100 * len(eq) / len(defined), 1), "")
    put("S3", "rules at the bound with k >= 2 and m >= 2",
        sum(int(r["min_s"]) >= 2 and int(r["cut_f"]) >= 2 for r in eq), "")
    put("S3", "rules with k >= 2 and m >= 2",
        sum(int(r["min_s"]) >= 2 and int(r["cut_f"]) >= 2 for r in defined), "")

    # S4: the antichain and the two families of paths.
    put("S4", "largest antichain below the cap", max(int(r["n_antichain"]) for r in rows),
        "max of n_antichain over the scored rules")
    put("S4", "rules with more than one minimal path", sum(int(r["n_antichain"]) > 1 for r in rows),
        "n_antichain > 1")
    put("S4", "rules with more than one path of minimum size",
        sum(int(r["n_minsets"]) > 1 for r in rows), "n_minsets > 1")
    claimed = 0
    for r in rows:
        ms = minsets(parse(corpus, r["path"]))
        k = min(len(s) for s in ms)
        cheapest = [{f for f, _ in s if f is not None} for s in ms if len(s) == k]
        if set.intersection(*cheapest) and not r["necessary_fields"]:
            claimed += 1
    put("S4", "rules with a necessary field over M* and none over M", claimed,
        "a field in every path of minimum size, none in every path")

    # §3.3: process_creation among the necessary-field occurrences of CommandLine and Image.
    pc = [r for r in all_rows if r["logsource_category"] == "process_creation"
          and r["logsource_product"] == "windows"]
    put("§3.3", "Windows process_creation rules among all rule documents", len(pc),
        f"of {len(all_rows)}")
    occ = lambda rs: sum(f in ("CommandLine", "Image")                      # noqa: E731
                         for r in rs if not r["error"]
                         for f in (r["necessary_fields"].split("|") if r["necessary_fields"] else []))
    put("§3.3", "necessary-field occurrences of CommandLine and Image", occ(all_rows), "")
    put("§3.3", "of which in Windows process_creation rules", occ(pc), "")

    with open(args.out, "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["where", "quantity", "value", "definition"])
        w.writeheader()
        w.writerows(out)
    print(f"\n{len(out)} numbers -> {Path(args.out).name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
