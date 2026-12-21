"""Independent cross-check of min|S| by brute force.

`minsupport.minsets` computes min|S| constructively, bottom-up, via antichains of
minimal satisfying sets. This module recomputes the same number a completely
different way: it EVALUATES the parse tree under an explicit truth assignment and
searches subsets of the positive atoms in increasing size until the formula holds.

The two share only the parse tree and the definitions, so agreement is evidence
about the implementation, not about the definitions. Definitional errors must be
caught by hand verification instead.

Semantics follow D2: filter atoms are held FALSE (the adversary avoids them), and a
candidate set S makes exactly the atoms in S true.
"""

from __future__ import annotations

import argparse
import itertools
import random
from pathlib import Path

import yaml
from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.rule import SigmaRule

from minsupport import _atom_of, minsets, positive_atoms
from pins import BRUTEFORCE_MAX_ATOMS, BRUTEFORCE_MAX_K

INCLUDED = ("rules", "rules-emerging-threats", "rules-threat-hunting")


def evaluate(node, true_atoms: frozenset) -> bool:
    """Evaluate the condition tree: atoms in `true_atoms` are true, all others false."""
    if isinstance(node, (ConditionFieldEqualsValueExpression, ConditionValueExpression)):
        return _atom_of(node) in true_atoms
    if isinstance(node, ConditionNOT):
        return not evaluate(node.args[0], true_atoms)
    args = list(getattr(node, "args", []))
    if isinstance(node, ConditionOR):
        return any(evaluate(a, true_atoms) for a in args)
    if isinstance(node, ConditionAND):
        return all(evaluate(a, true_atoms) for a in args)
    raise TypeError(type(node).__name__)


def brute_min(parsed, limit_atoms: int = BRUTEFORCE_MAX_ATOMS,
              limit_k: int = BRUTEFORCE_MAX_K) -> int | None:
    """Smallest |S| over positive atoms that satisfies the formula. None if out of budget."""
    atoms = sorted(positive_atoms(parsed), key=lambda a: (a[0] or "", a[1]))
    if len(atoms) > limit_atoms:
        return None
    for k in range(0, min(len(atoms), limit_k) + 1):
        for combo in itertools.combinations(atoms, k):
            if evaluate(parsed, frozenset(combo)):
                return k
    return None


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", default="../sigma-corpus")
    ap.add_argument("--sample", type=int, default=0, help="0 = all eligible rules")
    ap.add_argument("--seed", type=int, default=20260829)
    args = ap.parse_args()

    root = Path(args.corpus).resolve()
    paths = [p for sub in INCLUDED for p in sorted((root / sub).rglob("*.yml"))]
    if args.sample:
        paths = random.Random(args.seed).sample(paths, min(args.sample, len(paths)))

    checked = agree = skipped = failed = 0
    mismatches = []
    for p in paths:
        try:
            docs = list(yaml.safe_load_all(p.read_text(encoding="utf-8")))
        except Exception:
            failed += 1
            continue
        for doc in docs:
            if not isinstance(doc, dict) or "detection" not in doc or "correlation" in doc:
                continue
            try:
                rule = SigmaRule.from_dict(doc)
                if rule.errors:
                    failed += 1
                    continue
                parsed = rule.detection.parsed_condition[0].parse()
                ours = len(min(minsets(parsed), key=len))
            except Exception:
                failed += 1
                continue
            bf = brute_min(parsed)
            if bf is None:
                skipped += 1
                continue
            checked += 1
            if bf == ours:
                agree += 1
            else:
                mismatches.append((str(p.relative_to(root)).replace("\\", "/"), ours, bf))

    print(f"rules cross-checked by brute force   {checked}")
    print(f"  agree with antichain implementation {agree} "
          f"({agree/checked:.4%})" if checked else "")
    print(f"  MISMATCHES                          {len(mismatches)}")
    print(f"  skipped (over search budget)        {skipped}")
    print(f"  unparseable                         {failed}")
    for path, ours, bf in mismatches[:25]:
        print(f"    {path}: antichain={ours} bruteforce={bf}")


if __name__ == "__main__":
    main()
