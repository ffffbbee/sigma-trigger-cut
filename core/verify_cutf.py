"""Independent verification of cut|F| — semantic, never touches the antichain.

cut_fields() derives the cut from the antichain of minimal satisfying sets. This module
checks the same number straight from the definition: falsify every atom on a candidate
set of fields, leave every other positive atom TRUE (the formula is monotone in the
positive atoms, so this is the most favourable case for the rule firing), treat negated
subtrees as unsatisfied (most favourable for detection), and ask whether the condition
still evaluates true. If it does not, that field set defeats the rule.

Sharing nothing but the parse tree, agreement is evidence the transversal is right.
"""
import itertools, sys, yaml
from collections import Counter
from pathlib import Path
from sigma.conditions import (ConditionAND, ConditionFieldEqualsValueExpression,
                              ConditionNOT, ConditionOR, ConditionValueExpression)
from sigma.rule import SigmaRule
from minsupport import minsets, cut_fields, positive_atoms
from pins import CUT_EXACT_MAX_FIELDS, CUT_MAX_FIELDS

INCLUDED = ("rules", "rules-emerging-threats", "rules-threat-hunting")


def fires(node, dead_fields) -> bool:
    """Can the rule still fire when every atom on `dead_fields` is false?"""
    if isinstance(node, ConditionFieldEqualsValueExpression):
        return str(node.field) not in dead_fields
    if isinstance(node, ConditionValueExpression):
        return True                      # keyword atom: no field to falsify
    if isinstance(node, ConditionNOT):
        return True                      # filter unmatched: most favourable to detection
    args = list(getattr(node, "args", []))
    if isinstance(node, ConditionOR):
        return any(fires(a, dead_fields) for a in args)
    if isinstance(node, ConditionAND):
        return all(fires(a, dead_fields) for a in args)
    raise TypeError(type(node).__name__)


def cut_semantic(parsed, max_k=CUT_MAX_FIELDS, exact_up_to=CUT_EXACT_MAX_FIELDS):
    fields = sorted({f for f, _ in positive_atoms(parsed) if f})
    if not fields:
        return 0
    if not fires(parsed, set()):
        return 0
    # Exhaustive over the same universe bound as the implementation it checks, so a rule
    # needing more than four attributes is cross-checked here rather than skipped by both.
    limit = len(fields) if len(fields) <= exact_up_to else min(len(fields), max_k)
    for k in range(1, limit + 1):
        for combo in itertools.combinations(fields, k):
            if not fires(parsed, set(combo)):
                return k
    return None


def main():
    root = Path(sys.argv[1] if len(sys.argv) > 1 else "../sigma-corpus").resolve()
    checked = agree = skipped = 0
    mism = []
    dist = Counter()
    for sub in INCLUDED:
        for p in sorted((root / sub).rglob("*.yml")):
            try:
                docs = list(yaml.safe_load_all(p.read_text(encoding="utf-8")))
            except Exception:
                continue
            for d in docs:
                if not isinstance(d, dict) or "detection" not in d or "correlation" in d:
                    continue
                try:
                    r = SigmaRule.from_dict(d)
                    if r.errors:
                        continue
                    parsed = r.detection.parsed_condition[0].parse()
                    ms = minsets(parsed)
                    ours = cut_fields(ms)   # FULL antichain: evasion must kill every path
                except Exception:
                    continue
                sem = cut_semantic(parsed)
                if ours is None or sem is None:
                    skipped += 1
                    continue
                checked += 1
                dist[ours] += 1
                if ours == sem:
                    agree += 1
                else:
                    mism.append((str(p.relative_to(root)).replace("\\", "/"), ours, sem))
    print(f"rules checked                {checked}")
    print(f"  agree                      {agree} ({agree/checked:.4%})")
    print(f"  MISMATCHES                 {len(mism)}")
    print(f"  skipped (keyword path)     {skipped}")
    print("\ncut|F| distribution (transversal implementation):")
    tot = sum(dist.values())
    for k in sorted(dist):
        print(f"  {k}: {dist[k]:>5}  {dist[k]/tot:>6.2%}")
    print(f"  (shares of the {tot} rules checked; the paper divides by all {tot + skipped} evaluated "
          f"rules: {dist[1]}/{tot + skipped} = {dist[1]/(tot + skipped):.2%} with cut|F| = 1)")
    for path, a, b in mism[:20]:
        print(f"    {path}: transversal={a} semantic={b}")


if __name__ == "__main__":
    main()
