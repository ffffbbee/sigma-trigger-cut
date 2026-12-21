"""Step 3 — supporting metrics 3-9 and the validation sample.

Metric 3  escape_set (filters as evasion surface)
Metric 4  field concentration (Herfindahl) over carrying atoms
Metric 5  modifier fragility on carrying atoms
Metric 6  breakdown by logsource category and ATT&CK technique
Metric 7  correlation-rule share
Metric 8  corpus-level compensation (does a sibling rule cover a fragile rule?)
Metric 9  external comparison against the rule set analysed by Uetz et al. (AMIDES)
Plus       stratified sample for manual verification
"""

from __future__ import annotations

import argparse
import csv
import json
import random
import statistics
from collections import Counter, defaultdict
from pathlib import Path

import yaml

from minsupport import analyse_corpus
from pins import SEED

INCLUDED = ("rules", "rules-emerging-threats", "rules-threat-hunting")


def pct(a: int, b: int) -> str:
    return f"{a/b:.1%}" if b else "-"


def section(t: str) -> None:
    print("\n" + "=" * 78)
    print(t)
    print("=" * 78)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", default="../sigma-corpus")
    ap.add_argument("--amides", default=None, help="dir with AMIDES process_creation rules")
    ap.add_argument("--seed", type=int, default=SEED)
    ap.add_argument("--write-sample", action="store_true",
                    help="overwrite validation_sample.csv. Off by default: the released "
                         "worksheet is cited by §4.3 and by analysis/README.md, and this "
                         "script is the optional external comparison, so writing it as a "
                         "side effect of running that comparison would silently replace a "
                         "released artefact with a differently-drawn sample.")
    args = ap.parse_args()

    root = Path(args.corpus).resolve()
    results = analyse_corpus(root, INCLUDED)
    ok = [r for r in results if r.error is None and not r.is_correlation]

    # rule id -> result, and tags/paths from raw yaml
    tags: dict[str, list[str]] = {}
    for sub in INCLUDED:
        for p in sorted((root / sub).rglob("*.yml")):
            try:
                for doc in yaml.safe_load_all(p.read_text(encoding="utf-8")):
                    if isinstance(doc, dict) and doc.get("id"):
                        tags[str(doc["id"])] = [str(t) for t in (doc.get("tags") or [])]
            except Exception:
                pass

    # ---------------- Metric 3 ----------------
    section("METRIC 3 — escape_set: filters widen the evasion surface, not min|S|")
    withf = [r for r in ok if r.escape_set > 0]
    print(f"  rules with >=1 negated atom   {len(withf)} / {len(ok)}  ({pct(len(withf), len(ok))})")
    esc = [r.escape_set for r in withf]
    print(f"  escape_set among those        mean={statistics.mean(esc):.2f} "
          f"median={statistics.median(esc):.1f} max={max(esc)}")
    print(f"\n  {'min|S|':>7} {'n':>6} {'mean escape_set':>17} {'share with filters':>20}")
    by_ms = defaultdict(list)
    for r in ok:
        by_ms[r.min_s].append(r)
    for k in sorted(by_ms)[:7]:
        rs = by_ms[k]
        wf = sum(1 for r in rs if r.escape_set > 0)
        print(f"  {k:>7} {len(rs):>6} {statistics.mean([r.escape_set for r in rs]):>17.2f} "
              f"{pct(wf, len(rs)):>20}")
    frag = [r for r in ok if r.min_s == 1 and r.escape_set > 0]
    print(f"\n  single-point rules that ALSO carry filters: {len(frag)} "
          f"({pct(len(frag), len(by_ms.get(1, [])))} of min|S|=1)")
    print("  -> for these, one attribute must be matched and any one filter atom evades.")

    # ---------------- Metric 4 ----------------
    section("METRIC 4 — field concentration over carrying atoms (Herfindahl)")
    fields = Counter(f for r in ok for f in r.min_fields)
    tot = sum(fields.values())
    hhi = sum((v / tot) ** 2 for v in fields.values())
    print(f"  distinct carrying fields {len(fields)}   total carrying atoms {tot}   HHI = {hhi:.4f}")
    cum = 0
    print(f"\n  {'field':<28} {'n':>6} {'share':>8} {'cum':>8}")
    for f, n in fields.most_common(15):
        cum += n
        print(f"  {f:<28} {n:>6} {n/tot:>7.1%} {cum/tot:>7.1%}")
    top5 = sum(n for _, n in fields.most_common(5))
    print(f"\n  top-5 fields carry {pct(top5, tot)} of all detection-critical atoms")

    sp = [r for r in ok if r.min_s == 1]
    spf = Counter(f for r in sp for f in r.min_fields)
    spt = sum(spf.values())
    print(f"\n  among single-point rules only (n={len(sp)}):")
    for f, n in spf.most_common(8):
        print(f"    {f:<26} {n:>6} {n/spt:>7.1%}")

    # ---------------- Metric 5 ----------------
    section("METRIC 5 — modifier fragility on carrying atoms")
    mods: Counter = Counter()
    for r in ok:
        for m, n in r.modifiers.items():
            mods[m] += n
    tm = sum(mods.values())
    print(f"  carrying atoms with a modifier: {tm} of {tot} ({pct(tm, tot)})")
    for m, n in mods.most_common():
        print(f"    {m:<44} {n:>6} {n/tm:>7.1%}")
    sp_mod = sum(1 for r in sp if r.modifiers)
    print(f"\n  single-point rules whose one atom is substring/regex matched: "
          f"{sp_mod} ({pct(sp_mod, len(sp))} of min|S|=1)")

    # ---------------- Metric 6 ----------------
    section("METRIC 6 — by logsource category and ATT&CK technique")
    print(f"  {'category':<26} {'n':>6} {'min|S|=1':>10} {'median':>8}")
    cats = defaultdict(list)
    for r in ok:
        cats[r.logsource_category or "(none)"].append(r)
    for c, rs in sorted(cats.items(), key=lambda kv: -len(kv[1]))[:12]:
        xs = [r.min_s for r in rs]
        print(f"  {c:<26} {len(rs):>6} "
              f"{pct(sum(1 for x in xs if x == 1), len(xs)):>10} {statistics.median(xs):>8.1f}")

    tech = defaultdict(list)
    for r in ok:
        for t in tags.get(str(r.rule_id), []):
            if t.startswith("attack.t") and t[8:9].isdigit():
                tech[t].append(r.min_s)
    print(f"\n  {'technique':<20} {'n':>6} {'min|S|=1':>10} {'median':>8}")
    for t, xs in sorted(tech.items(), key=lambda kv: -len(kv[1]))[:15]:
        print(f"  {t:<20} {len(xs):>6} "
              f"{pct(sum(1 for x in xs if x == 1), len(xs)):>10} {statistics.median(xs):>8.1f}")

    # ---------------- Metric 7 ----------------
    section("METRIC 7 — correlation rules")
    corr = [r for r in results if r.is_correlation]
    print(f"  correlation rules in the public corpus: {len(corr)}")
    print(f"  => {pct(len(ok), len(ok))} of scored rules are single-event matchers;")
    print("     the corpus contains no rule requiring more than one event.")

    # ---------------- Metric 8 ----------------
    section("METRIC 8 — corpus-level compensation for fragile rules")
    print("  Question: when one rule is single-point, does another rule in the same")
    print("  logsource category independently cover the same carrying atom?")
    by_cat_atom: dict[tuple[str, str], set[str]] = defaultdict(set)
    for r in ok:
        for f in r.min_fields:
            by_cat_atom[(r.logsource_category or "(none)", f)].add(r.path)
    solo = shared = 0
    for r in sp:
        cat = r.logsource_category or "(none)"
        others = set()
        for f in r.min_fields:
            others |= by_cat_atom[(cat, f)] - {r.path}
        if others:
            shared += 1
        else:
            solo += 1
    print(f"\n  single-point rules whose carrying field is also carried by another rule")
    print(f"  in the same category: {shared} ({pct(shared, len(sp))})")
    print(f"  single-point rules whose carrying field is unique in its category: "
          f"{solo} ({pct(solo, len(sp))})")
    print("\n  NOTE: shared FIELD is a weak form of compensation - the sibling rule")
    print("  constrains the same attribute, not necessarily the same value. This is an")
    print("  upper bound on redundancy, and is reported as such.")

    # ---------------- Metric 9 ----------------
    section("METRIC 9' — structural profile of the rule set analysed by Uetz et al.")
    print("  NOT a validation of min|S| against evadability. That claim cannot be made")
    print("  from public artefacts: the paper names only 5 example rules (Table 1) and")
    print("  publishes no per-rule full/partial/none/broken labelling, while AMIDES")
    print("  withholds the evasions for ethical reasons. This compares the analysed set")
    print("  against the rest of the corpus, i.e. asks whether it was representative.")
    if not args.amides:
        print("  --amides not supplied; skipped")
    else:
        adir = Path(args.amides).resolve()
        aids: set[str] = set()
        for p in sorted(adir.rglob("*.yml")):
            try:
                for doc in yaml.safe_load_all(p.read_text(encoding="utf-8")):
                    if not isinstance(doc, dict):
                        continue
                    # AMIDES ships Logprep-converted rules, not Sigma rules: there is
                    # no top-level `id`, no `detection` and no `condition`. The original
                    # Sigma UUID survives under pre_detector.id and is the only stable
                    # join key (filenames are 2021-era and have since been renamed).
                    if doc.get("id"):
                        aids.add(str(doc["id"]))
                    pd = doc.get("pre_detector")
                    if isinstance(pd, dict) and pd.get("id"):
                        aids.add(str(pd["id"]))
            except Exception:
                pass
        print(f"  AMIDES rule files: {len(list(adir.rglob('*.yml')))}, distinct Sigma UUIDs: {len(aids)}")
        # Join on UUID across the WHOLE corpus, not on today's process_creation:
        # 56 of the analysed rules have since been moved to other logsource categories.
        inset = [r for r in ok if str(r.rule_id) in aids]
        outset = [r for r in ok if r.logsource_category == "process_creation"
                  and str(r.rule_id) not in aids]
        matched = len({str(r.rule_id) for r in inset})
        print(f"  matched into current corpus by UUID: {matched} of {len(aids)} "
              f"({pct(matched, len(aids))}) — the remainder were renamed away, "
              f"deprecated or removed since 2023")
        for label, rs in (("Uetz-analysed subset", inset), ("other process_creation", outset)):
            if not rs:
                continue
            xs = [r.min_s for r in rs]
            print(f"\n  {label}  (n={len(rs)})")
            print(f"    min|S|=1 {pct(sum(1 for x in xs if x == 1), len(xs))}   "
                  f"mean={statistics.mean(xs):.2f}  median={statistics.median(xs):.1f}")
            c = Counter(xs)
            print("    " + "  ".join(f"{k}:{c[k]}" for k in sorted(c)[:8]))
        print("\n  CAVEAT: AMIDES withholds most evasions for ethical reasons and ships no")
        print("  per-rule fully/partially/potentially-evadable labelling, so this compares")
        print("  the ANALYSED SET against the rest. It is not a test of whether min|S|")
        print("  predicts evadability; that claim cannot be made from public artefacts.")

        # This script needs an external checkout and is excluded from the pipeline.
        prof = {
            "amides_files": len(list(adir.rglob("*.yml"))),
            "amides_uuids": len(aids),
            "matched": matched,
            "subset": {"n": len(inset),
                       "single_point": sum(1 for r in inset if r.min_s == 1),
                       "mean_min_s": round(statistics.mean([r.min_s for r in inset]), 4)},
            "rest_process_creation": {
                "n": len(outset),
                "single_point": sum(1 for r in outset if r.min_s == 1),
                "mean_min_s": round(statistics.mean([r.min_s for r in outset]), 4)},
        }
        Path("amides_profile.json").write_text(
            json.dumps(prof, indent=1) + chr(10), encoding="utf-8")
        print("\n  written: amides_profile.json")

    # ---------------- validation sample ----------------
    section("VALIDATION SAMPLE (stratified, for manual verification)")
    rng = random.Random(args.seed)
    strata: dict[tuple, list] = defaultdict(list)
    for r in ok:
        strata[(r.shape, min(r.min_s, 4))].append(r)
    sample = []
    for key in sorted(strata, key=lambda k: (str(k[0]), k[1])):
        pool = strata[key]
        take = min(len(pool), max(2, round(100 * len(pool) / len(ok))))
        sample.extend(rng.sample(pool, take))
    out = Path("validation_sample.csv")
    print(f"  {len(sample)} rules across {len(strata)} strata")
    print(f"  seed={args.seed} (deterministic)")
    if not args.write_sample:
        # The stratification here has drifted from the one that produced the released
        # worksheet, so writing it unasked does not refresh that file, it replaces it with
        # a different sample. Reported rather than done.
        print(f"  NOT written: {out} is a released artefact cited by §4.3. "
              f"Pass --write-sample to overwrite it deliberately.")
        return
    with out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["path", "shape", "min_s", "min_fields", "escape_set", "condition"])
        for r in sorted(sample, key=lambda r: (r.shape, r.min_s, r.path)):
            w.writerow([r.path, r.shape, r.min_s, "|".join(r.min_fields),
                        r.escape_set, r.condition])
    print(f"  written: {out}")


if __name__ == "__main__":
    main()
