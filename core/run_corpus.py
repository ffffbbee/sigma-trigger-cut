"""Run the min|S| analysis over the pinned SigmaHQ corpus and emit the Step-2 tables.

Usage:  python run_corpus.py [--corpus ../sigma-corpus] [--csv results.csv]
"""

from __future__ import annotations

import argparse
import csv
import statistics
from collections import Counter
from pathlib import Path

from minsupport import RuleResult, analyse_corpus

INCLUDED = ("rules", "rules-emerging-threats", "rules-threat-hunting")
EXCLUDED = ("rules-compliance", "rules-placeholder", "deprecated", "unsupported")


def quantiles(xs: list[int]) -> tuple[float, float, float, float]:
    s = sorted(xs)
    if not s:
        return (0.0, 0.0, 0.0, 0.0)
    med = statistics.median(s)
    q1 = statistics.median(s[: len(s) // 2]) if len(s) > 1 else s[0]
    q3 = statistics.median(s[(len(s) + 1) // 2 :]) if len(s) > 1 else s[0]
    return q1, med, q3, q3 - q1


def hist(xs: list[int], label: str, top: int = 12) -> None:
    c = Counter(xs)
    n = len(xs)
    print(f"\n  {label}  (n={n})")
    print(f"    {'min|S|':>7} {'count':>7} {'share':>8}   {'cum':>7}")
    cum = 0
    for k in sorted(c)[:top]:
        cum += c[k]
        print(f"    {k:>7} {c[k]:>7} {c[k]/n:>7.1%}   {cum/n:>6.1%}")
    if len(c) > top:
        rest = sum(v for k, v in c.items() if k not in sorted(c)[:top])
        print(f"    {'>':>7} {rest:>7} {rest/n:>7.1%}")
    q1, med, q3, iqr = quantiles(xs)
    print(f"    mean={statistics.mean(xs):.2f}  median={med:.1f}  Q1={q1:.1f}  Q3={q3:.1f}  IQR={iqr:.1f}  max={max(xs)}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", default="../sigma-corpus")
    ap.add_argument("--csv", default="results.csv")
    args = ap.parse_args()

    root = Path(args.corpus).resolve()
    results: list[RuleResult] = analyse_corpus(root, INCLUDED)

    print("=" * 78)
    print("STEP 1 — PARSER COVERAGE")
    print("=" * 78)
    total = len(results)
    corr = [r for r in results if r.is_correlation]
    errs = [r for r in results if r.error]
    ok = [r for r in results if r.error is None and not r.is_correlation]
    print(f"  rule documents found        {total}")
    print(f"  correlation rules           {len(corr)}")
    print(f"  parse/analysis errors       {len(errs)}  ({len(errs)/total:.2%})")
    print(f"  successfully scored         {len(ok)}  ({len(ok)/total:.2%})")
    if errs:
        print("\n  error reasons:")
        for reason, n in Counter(e.error.split(":")[0] for e in errs).most_common():
            print(f"    {n:>5}  {reason}")
        print("\n  first 10 failing files:")
        for e in errs[:10]:
            print(f"    {e.path}  -> {e.error[:90]}")

    print("\n" + "=" * 78)
    print("STEP 2 — min|S| DISTRIBUTION")
    print("=" * 78)
    hist([r.min_s for r in ok], "ALL SCORED RULES")

    multi = [r for r in ok if r.n_identifiers >= 2]
    hist([r.min_s for r in multi], "MULTI-COMPONENT (>=2 named identifiers)")

    print("\n" + "-" * 78)
    print("  BY CONDITION SHAPE (D5)")
    print("-" * 78)
    print(f"    {'shape':<26} {'n':>6} {'min|S|=1':>10} {'>=2':>8} {'median':>7} {'IQR':>5}")
    by_shape: dict[str, list[RuleResult]] = {}
    for r in ok:
        by_shape.setdefault(r.shape, []).append(r)
    for shape, rs in sorted(by_shape.items(), key=lambda kv: -len(kv[1])):
        xs = [r.min_s for r in rs]
        one = sum(1 for x in xs if x == 1)
        ge2 = sum(1 for x in xs if x >= 2)
        _, med, _, iqr = quantiles(xs)
        print(f"    {shape:<26} {len(rs):>6} {one/len(xs):>9.1%} {ge2/len(xs):>7.1%} {med:>7.1f} {iqr:>5.1f}")

    # ---- THE GATE ----
    print("\n" + "=" * 78)
    print("TAUTOLOGY GATE — stratum 'S and not F'")
    print("=" * 78)
    strat = by_shape.get("S and not F", [])
    if not strat:
        print("  stratum empty — gate cannot be evaluated")
    else:
        xs = [r.min_s for r in strat]
        ge2 = sum(1 for x in xs if x >= 2) / len(xs)
        q1, med, q3, iqr = quantiles(xs)
        hist(xs, "S and not F")
        print(f"\n  criterion 1: share(min|S| >= 2) far from both 0% and 100%")
        print(f"               observed = {ge2:.1%}")
        print(f"  criterion 2: IQR >= 1")
        print(f"               observed = {iqr:.1f}")
        passed = (0.05 < ge2 < 0.95) and iqr >= 1
        print(f"\n  GATE: {'PASSED' if passed else 'FAILED'}")
        if not passed:
            print("  -> min|S| is effectively determined by the idiom; fall back to")
            print("     the pre-registered pivot (classification of condition shapes).")

    print("\n" + "=" * 78)
    print("SUPPORTING METRICS")
    print("=" * 78)

    ratios = [r.min_s / r.n_identifiers for r in multi if r.n_identifiers]
    if ratios:
        print(f"\n  collapse ratio min|S| / #identifiers (multi-component, n={len(ratios)})")
        print(f"    mean={statistics.mean(ratios):.2f}  median={statistics.median(ratios):.2f}"
              f"  share<1: {sum(1 for x in ratios if x < 1)/len(ratios):.1%}")

    esc = [r.escape_set for r in ok]
    with_f = [r for r in ok if r.escape_set > 0]
    esc_f = [r.escape_set for r in with_f]
    # Both denominators, named. The count on the first line is conditional -- rules
    # that carry a filter -- while the moments were unconditional, over every scored
    # rule including the 2 951 with no filter at all. Printed side by side and
    # unlabelled, the three read as one statistic: the manuscript quotes the
    # conditional mean (6.87) while this block printed the unconditional one (1.47)
    # from the same numerator. The sum is identical either way and only the divisor
    # differs, so both are shown and the numerator with them.
    print(f"\n  escape_set (atoms under negation)")
    print(f"    rules with >=1 filter atom: {len(with_f)} ({len(with_f)/len(ok):.1%})")
    print(f"    atoms under negation, total: {sum(esc)}")
    print(f"    over all {len(ok)} scored rules:   mean={statistics.mean(esc):.2f}  "
          f"median={statistics.median(esc):.1f}  max={max(esc)}")
    print(f"    over the {len(with_f)} with a filter: mean={statistics.mean(esc_f):.2f}  "
          f"median={statistics.median(esc_f):.1f}  max={max(esc_f)}")

    fields = Counter(f for r in ok for f in r.min_fields)
    tot_f = sum(fields.values())
    hhi = sum((v / tot_f) ** 2 for v in fields.values()) if tot_f else 0
    print(f"\n  fields carrying the minimal set (HHI = {hhi:.4f}, distinct = {len(fields)})")
    for f, n in fields.most_common(12):
        print(f"    {n:>6} {n/tot_f:>6.1%}  {f}")

    mods = Counter()
    for r in ok:
        for m, n in r.modifiers.items():
            mods[m] += n
    tot_m = sum(mods.values())
    print(f"\n  modifiers on carrying atoms (total {tot_m})")
    for m, n in mods.most_common(10):
        print(f"    {n:>6} {n/tot_m:>6.1%}  {m}")

    cats = Counter(r.logsource_category or "-" for r in ok)
    print(f"\n  top logsource categories")
    for c, n in cats.most_common(8):
        xs = [r.min_s for r in ok if (r.logsource_category or "-") == c]
        print(f"    {n:>6}  median min|S|={statistics.median(xs):>4.1f}  {c}")

    out = Path(args.csv)
    with out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["path", "id", "shape", "n_identifiers", "n_pos_terms", "n_neg_terms",
                    "min_s", "n_minsets", "n_antichain", "n_positive_atoms", "escape_set",
                    "logsource_category", "logsource_product", "min_fields",
                    "necessary_fields", "possible_fields", "cut_f", "error"])
        for r in results:
            w.writerow([r.path, r.rule_id, r.shape, r.n_identifiers, r.n_pos_terms,
                        r.n_neg_terms, r.min_s, r.n_minsets,
                        "" if r.n_antichain is None else r.n_antichain, r.n_positive_atoms,
                        r.escape_set, r.logsource_category, r.logsource_product,
                        "|".join(r.min_fields), "|".join(r.necessary_fields),
                        "|".join(r.possible_fields),
                        "" if r.cut_f is None else r.cut_f, r.error or ""])
    print(f"\n  per-rule results written to {out}")


if __name__ == "__main__":
    main()
