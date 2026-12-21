"""T2: the §4.4 calibration — error, drift, and what "search expression" has to mean.

Three things the task asks for, all on ONE selection rule so that the two years are
comparable: every file under `rules/windows/process_creation`, which is the selection Uetz
et al. describe and which yields exactly their stated 292 files at their commit.

  1. the shares of CommandLine, Image and ParentImage in 2021 and 2026;
  2. per field: the extractor error (2021 minus published), the drift (2026 minus 2021),
     and the discrepancy a check run on the 2026 slice alone would have reported
     (2026 minus published);
  3. the counting unit. Uetz et al. say "search expressions" without defining it
     numerically, so four candidate units are computed and ranked by how close each comes
     to their 45 / 29 / 10.

Units, in increasing coarseness:

  per_value   every element of a value list counted separately
  per_item    one `field: values` detection item counted once, wherever it sits
  per_atom    one positive atom of the paper's own measure, i.e. `minsupport.positive_atoms`
  per_rule    a field counted once per rule that binds it anywhere

`per_value` and `per_item` are `calibrate_2021.measure`'s own two normalisations and are
taken from it unchanged; the other two are added here. `per_rule` does not sum to 100 %
across fields, since a rule binds several, so it is also reported renormalised over the
sum of per-rule field counts, which is the only way to compare it with a share.

    python revision/t2_calibration_units.py --snapshot <2021 tree> --corpus corpus/sigma-corpus
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "core"))
sys.path.insert(0, str(ROOT / "paper1"))

import yaml  # noqa: E402
from sigma.rule import SigmaRule  # noqa: E402

from calibrate_2021 import (  # noqa: E402
    UETZ,
    detection_items,
    expand_collection_scoped,
    measure,
    read_text,
)
from minsupport import positive_atoms  # noqa: E402

SUBDIR = ("rules/windows/process_creation",)
FIELDS = ("CommandLine", "Image", "ParentImage")


def measure_extra(root: Path) -> dict:
    """per_atom and per_rule, over the same files and the same expansion as `measure`."""
    per_atom: Counter = Counter()
    per_rule: Counter = Counter()
    n_rules = 0
    base = root / SUBDIR[0]
    for p in sorted(base.rglob("*.yml")):
        try:
            docs = list(yaml.safe_load_all(read_text(p)))
        except Exception:
            continue
        for doc, own_blocks in expand_collection_scoped(docs):
            if not isinstance(doc, dict) or "detection" not in doc:
                continue
            try:
                rule = SigmaRule.from_dict(doc)
                if rule.errors:
                    continue
                n_rules += 1
                seen = set()
                for name, det in rule.detection.detections.items():
                    if own_blocks is not None and name not in own_blocks:
                        continue
                    for it in detection_items(det):
                        f = getattr(it, "field", None)
                        if f:
                            seen.add(str(f))
                for f in seen:
                    per_rule[f] += 1
                parsed = rule.detection.parsed_condition[0].parse()
                for f, _ in positive_atoms(parsed):
                    if f is not None:
                        per_atom[str(f)] += 1
            except Exception:
                continue
    return {"rules": n_rules, "per_atom": per_atom, "per_rule": per_rule}


def shares(counter: Counter) -> dict:
    t = sum(counter.values())
    return {f: counter.get(f, 0) / t * 100 for f in FIELDS} | {"_total": t}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--snapshot", required=True)
    ap.add_argument("--corpus", default=str(ROOT / "corpus" / "sigma-corpus"))
    ap.add_argument("--csv", default=str(HERE / "t2_calibration_units.csv"))
    ap.add_argument("--json", default=str(HERE / "t2_calibration_units.json"))
    args = ap.parse_args()

    years = {}
    for label, root in (("2021", Path(args.snapshot)), ("2026", Path(args.corpus))):
        m = measure(root, SUBDIR, by_dir=True)
        x = measure_extra(root)
        years[label] = {
            "files": m["total_yml"], "rules": m["rules"], "failures": m["failed"],
            "per_value": shares(m["per_value"]),
            "per_item": shares(m["per_item"]),
            "per_atom": shares(x["per_atom"]),
            "per_rule": shares(x["per_rule"]),
            "rules_extra": x["rules"],
            "raw": {"per_item": dict(m["per_item"].most_common(8)),
                    "per_value": dict(m["per_value"].most_common(8)),
                    "per_atom": dict(x["per_atom"].most_common(8)),
                    "per_rule": dict(x["per_rule"].most_common(8))},
        }
        print(f"=== {label}: {root} ===")
        print(f"  files {m['total_yml']}   rules after collection expansion {m['rules']}"
              f"   parse failures {m['failed']}")

    print("\n" + "=" * 78)
    print("  1-2. ERROR, DRIFT AND THE DISCREPANCY A 2026-ONLY CHECK WOULD REPORT")
    print("=" * 78)
    print("  unit: per detection item; selection: rules/windows/process_creation, both years")
    print(f"\n  {'field':<14}{'published':>10}{'2021':>9}{'error':>9}"
          f"{'2026':>9}{'drift':>9}{'2026-pub':>10}")
    table = []
    for f in FIELDS:
        pub = UETZ[f]
        a = years["2021"]["per_item"][f]
        b = years["2026"]["per_item"][f]
        row = dict(field=f, published=pub, y2021=a, error=a - pub,
                   y2026=b, drift=b - a, disc_2026=b - pub)
        table.append(row)
        print(f"  {f:<14}{pub:>9.0f}%{a:>8.2f}%{a - pub:>+9.2f}{b:>8.2f}%"
              f"{b - a:>+9.2f}{b - pub:>+10.2f}")
    print("\n  identity check: error + drift = 2026 - published, per field")
    for r in table:
        ok = abs((r["error"] + r["drift"]) - r["disc_2026"]) < 1e-9
        print(f"    {r['field']:<14}{r['error']:+.2f} {r['drift']:+.2f} = "
              f"{r['error'] + r['drift']:+.2f}  vs {r['disc_2026']:+.2f}  "
              f"{'OK' if ok else 'MISMATCH'}")

    print("\n" + "=" * 78)
    print("  3. WHICH COUNTING UNIT REPRODUCES 45 / 29 / 10")
    print("=" * 78)
    print("  2021 snapshot, their commit, their selection\n")
    print(f"  {'unit':<24}{'CommandLine':>13}{'Image':>9}{'ParentImage':>13}"
          f"{'total L1 gap':>14}")
    print(f"  {'Uetz et al. (published)':<24}{45.0:>12.1f}%{29.0:>8.1f}%{10.0:>12.1f}%"
          f"{'—':>14}")
    best = None
    for unit in ("per_value", "per_item", "per_atom", "per_rule"):
        sh = years["2021"][unit]
        gap = sum(abs(sh[f] - UETZ[f]) for f in FIELDS)
        if best is None or gap < best[1]:
            best = (unit, gap)
        print(f"  {unit:<24}{sh['CommandLine']:>12.2f}%{sh['Image']:>8.2f}%"
              f"{sh['ParentImage']:>12.2f}%{gap:>14.2f}")
        if unit == "per_rule":
            print(f"  {'  (unit total)':<24}{sh['_total']:>12}")
    print(f"\n  closest unit: {best[0]} (total absolute gap {best[1]:.2f} points)")
    print("\n  the same four units on the 2026 slice, for completeness\n")
    for unit in ("per_value", "per_item", "per_atom", "per_rule"):
        sh = years["2026"][unit]
        print(f"  {unit:<24}{sh['CommandLine']:>12.2f}%{sh['Image']:>8.2f}%"
              f"{sh['ParentImage']:>12.2f}%")

    with open(args.csv, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["year", "unit", "field", "count_total", "share_percent",
                    "published", "delta_vs_published"])
        for y in ("2021", "2026"):
            for unit in ("per_value", "per_item", "per_atom", "per_rule"):
                sh = years[y][unit]
                for f in FIELDS:
                    w.writerow([y, unit, f, sh["_total"], round(sh[f], 4),
                                UETZ[f], round(sh[f] - UETZ[f], 4)])
    Path(args.json).write_text(
        json.dumps({"selection": SUBDIR[0], "uetz_published": UETZ, "years": years},
                   ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"\nwrote {args.csv} and {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
