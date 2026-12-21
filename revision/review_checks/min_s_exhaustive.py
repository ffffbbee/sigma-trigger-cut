"""Exhaustive check of min|S| for the 314 rules that core/verify_bruteforce.py skipped, and for the excluded rule.

    python revision/review_checks/min_s_exhaustive.py

Needs core/requirements.txt (pySigma 1.5.0) and the corpus checkout at corpus/sigma-corpus.

core/verify_bruteforce.py stops at 18 atoms and at subsets of 6. The number of subsets that decides min|S| = k is
that of the sizes below k, not 2^n, so here the limits are dropped:
  1. EVERY subset of fewer than k positive atoms is evaluated and none satisfies the condition;
  2. one subset of exactly k atoms satisfies it.
Together they prove min|S| = k for the condition tree. Monotonicity is not assumed, and nothing is sampled.

The semantics are those of core/verify_bruteforce.evaluate. The tree is compiled to bit masks for speed; the
compiled form is compared with evaluate() on 200 random subsets per rule, and the witness is checked with evaluate().
For the excluded rule, which has no value of k, sizes are tried upwards until a subset satisfies the condition.
Writes min_s_exhaustive.csv.
"""
import csv
import itertools
import random
import sys
import time
from math import comb
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "core"))
from pins import BRUTEFORCE_MAX_ATOMS, BRUTEFORCE_MAX_K  # noqa: E402
from minsupport import _atom_of, minsets, positive_atoms  # noqa: E402
from verify_bruteforce import evaluate  # noqa: E402
from sigma.conditions import ConditionAND, ConditionFieldEqualsValueExpression, ConditionNOT, ConditionOR, ConditionValueExpression  # noqa: E402
from sigma.rule import SigmaRule  # noqa: E402

EXCLUDED = "rules/windows/process_creation/proc_creation_win_susp_service_tamper.yml"
LEAF = (ConditionFieldEqualsValueExpression, ConditionValueExpression)


def compile_tree(node, bit):
    """Condition tree -> function(mask of true atoms) -> bool, same semantics as evaluate()."""
    if isinstance(node, LEAF):
        b = bit.get(_atom_of(node), 0)  # an atom that occurs only under a negation is never true
        return lambda s: bool(s & b)
    if isinstance(node, ConditionNOT):
        f = compile_tree(node.args[0], bit)
        return lambda s: not f(s)
    leaves = [bit.get(_atom_of(a), 0) for a in node.args if isinstance(a, LEAF)]
    rest = [compile_tree(a, bit) for a in node.args if not isinstance(a, LEAF)]
    m = 0
    for b in leaves:
        m |= b
    if isinstance(node, ConditionOR):
        return lambda s: bool(s & m) or any(f(s) for f in rest)
    if isinstance(node, ConditionAND):
        dead = any(b == 0 for b in leaves)
        return lambda s: not dead and s & m == m and all(f(s) for f in rest)
    raise TypeError(type(node).__name__)


def first_hit(f, bits, k):
    """Evaluate the subsets of size k; return (number evaluated, satisfying subset or None)."""
    n = 0
    for c in itertools.combinations(bits, k):
        n += 1
        s = 0
        for b in c:
            s |= b
        if f(s):
            return n, c
    return n, None


def skipped(res):
    """Rules outside the limits of core/verify_bruteforce.py, with the limit that stopped it."""
    return [(r["path"], "skip_atoms" if int(r["n_positive_atoms"]) > BRUTEFORCE_MAX_ATOMS else "skip_k") for r in res
            if int(r["n_positive_atoms"]) > BRUTEFORCE_MAX_ATOMS or int(r["min_s"]) > BRUTEFORCE_MAX_K]


def main():
    with open(ROOT / "core/results.csv", encoding="utf-8", newline="") as fh:
        res = [r for r in csv.DictReader(fh) if r["min_s"]]
    main_k = {r["path"]: r["min_s"] for r in res}
    todo = skipped(res)
    assert len(todo) == 314
    rows, t0 = [], time.time()
    for path, why in [*todo, (EXCLUDED, "excluded from the corpus (antichain cap)")]:
        doc = [d for d in yaml.safe_load_all((ROOT / "corpus/sigma-corpus" / path).read_text(encoding="utf-8"))
               if isinstance(d, dict) and "detection" in d][0]
        tree = SigmaRule.from_dict(doc).detection.parsed_condition[0].parse()
        atoms = sorted(positive_atoms(tree), key=lambda a: (a[0] or "", a[1]))
        bit = {a: 1 << i for i, a in enumerate(atoms)}
        back, bits = {v: a for a, v in bit.items()}, list(bit.values())
        f = compile_tree(tree, bit)
        rng = random.Random(path)
        for _ in range(200):
            sub = rng.sample(atoms, rng.randint(0, len(atoms)))
            assert f(sum(bit[a] for a in sub)) == evaluate(tree, frozenset(sub)), path
        expected = int(main_k[path]) if path != EXCLUDED else None
        done = 0
        for k in range(len(atoms) + 1):
            if k == expected:  # all smaller sizes are exhausted; show one set of this size
                wit = min(minsets(tree), key=len)
                hit = wit if len(wit) == k and evaluate(tree, wit) else None
                break
            n, c = first_hit(f, bits, k)
            done += n
            if c:
                hit = frozenset(back[b] for b in c)
                assert evaluate(tree, hit)
                break
            assert n == comb(len(atoms), k)
        found = k if hit is not None else None
        rows.append([path, why, len(atoms), expected if expected is not None else "", found, done,
                     "" if expected is None else int(found == expected)])
    with open(HERE / "min_s_exhaustive.csv", "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, quoting=csv.QUOTE_ALL)
        w.writerow(["rule", "why_not_checked_before", "positive_atoms", "min_S_main", "min_S_exhaustive", "subsets_evaluated", "equal"])
        w.writerows(rows)
    r = rows[:-1]
    print(f"equal {sum(x[6] for x in r)} of {len(r)}; subsets {sum(x[5] for x in r):,}, most for one rule {max(x[5] for x in r):,}; "
          f"atoms {min(x[2] for x in r)}-{max(x[2] for x in r)}; {time.time() - t0:.0f} s")
    print("different:", [x for x in r if not x[6]])
    print("excluded rule:", rows[-1])


if __name__ == "__main__":
    main()
