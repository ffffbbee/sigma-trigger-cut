"""R12 — p(AND) over the positive part of the trees, the part Null B is built over.

Null B rebuilds a random binary tree over `leaves(t)`: the positive atoms of a rule and
nothing else. Its mixing parameter, however, is `and_or_ratio`, which counts every internal
node of the reduced tree — including nodes that lie wholly inside a negated subtree, where
`to_tree` has turned every atom into TRUE and De Morgan has flipped the connective. Those
nodes bind no atom Null B ever sees, so the parameter and the arm describe two populations.

Four counts, from the widest to the one that matches the arm:

  all        every internal node                           — the released 0.545
  bearing    internal nodes with at least one positive atom beneath them
  pruned     TRUE children removed; a node counts only if two or more of its children
             still carry a positive atom, i.e. only if it connects positive material.
             A node left with one such child (the top AND of `selection and not filter`)
             connects nothing on the positive side and is passed through.
  pruned, binary-equivalent
             as `pruned`, each node weighted by (children - 1): a k-ary node is k - 1
             binary nodes of the same kind, and Null B draws one label per binary node.

Null B is then run at each, with the released generator and the released hit criterion,
through `t3_null_model_ext.run_arm`, so every arm has its own seeded stream.

    python revision/r12_p_and_positive.py --replicates 50

Writes r12_p_and.csv, r12_null_b.csv and r12_null_b_per_replicate.csv beside this file.
The released paper1/null_model*.csv are not touched.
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
sys.path.insert(0, str(ROOT / "paper1"))
sys.path.insert(0, str(HERE))

import yaml  # noqa: E402
from sigma.rule import SigmaRule  # noqa: E402

import null_model as nm  # noqa: E402
import t3_null_model_ext as t3  # noqa: E402
from pins import INCLUDED_DIRS  # noqa: E402


def is_leaf(t) -> bool:
    return t is nm.TRUE or t == nm.TRUE or t[0] == "atom"


def count(trees) -> dict[str, Counter]:
    c = {k: Counter() for k in ("all", "bearing", "pruned", "pruned_binary",
                                "no_atom", "one_bearing_child")}

    def walk(t) -> bool:
        """Count the nodes of `t`; return whether it carries a positive atom."""
        if is_leaf(t):
            return not (t is nm.TRUE or t == nm.TRUE)
        k = sum([walk(x) for x in t[1]])       # a list, so every child is walked
        c["all"][t[0]] += 1
        if k == 0:
            c["no_atom"][t[0]] += 1
            return False
        c["bearing"][t[0]] += 1
        if k == 1:
            c["one_bearing_child"][t[0]] += 1
        else:
            c["pruned"][t[0]] += 1
            c["pruned_binary"][t[0]] += k - 1
        return True

    for t in trees:
        walk(t)
    return c


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", default=str(ROOT / "corpus" / "sigma-corpus"))
    ap.add_argument("--replicates", type=int, default=50)
    args = ap.parse_args()
    root = Path(args.corpus)

    trees, skipped = [], 0
    for sub in INCLUDED_DIRS:
        for p in sorted((root / sub).rglob("*.yml")):
            for doc in yaml.safe_load_all(p.read_text(encoding="utf-8")):
                if not isinstance(doc, dict) or "detection" not in doc or "correlation" in doc:
                    continue
                try:
                    rule = SigmaRule.from_dict(doc)
                    if rule.errors:
                        skipped += 1
                        continue
                    t = nm.to_tree(rule.detection.parsed_condition[0].parse())
                    nm.cut_of(t)
                except Exception:
                    skipped += 1
                    continue
                trees.append(t)
    print(f"{len(trees)} rules usable as baselines, {skipped} skipped")

    c = count(trees)
    released = nm.and_or_ratio(trees)
    p = {}
    print(f"\n{'population of internal nodes':34}{'AND':>8}{'OR':>8}{'total':>8}   p(AND)")
    for key, label in (("all", "all (released)"),
                       ("bearing", "with a positive atom beneath"),
                       ("pruned", "connecting positive material"),
                       ("pruned_binary", "…binary-equivalent"),
                       ("no_atom", "  excluded: no atom beneath"),
                       ("one_bearing_child", "  excluded: one positive child")):
        a, o = c[key]["and"], c[key]["or"]
        p[key] = a / (a + o)
        print(f"{label:34}{a:>8}{o:>8}{a + o:>8}   {p[key]:.6f}")
    assert abs(p["all"] - released) < 1e-12, "the widest count must be the released one"
    assert c["all"] == c["bearing"] + c["no_atom"]
    assert c["bearing"] == c["pruned"] + c["one_bearing_child"]
    leaves = sum(len(nm.leaves(t)) for t in trees)
    n_base = sum(1 for t in trees if nm.leaves(t))
    # A tree over n atoms has n - 1 binary nodes; the binary-equivalent count must be that.
    assert sum(c["pruned_binary"].values()) == leaves - n_base, "binary-equivalent total"
    print(f"\n{leaves} positive atoms over {n_base} rules -> {leaves - n_base} binary nodes "
          f"in Null B; binary-equivalent count = {sum(c['pruned_binary'].values())}")

    with open(HERE / "r12_p_and.csv", "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["population", "and", "or", "total", "p_and"])
        for key in ("all", "bearing", "pruned", "pruned_binary", "no_atom",
                    "one_bearing_child"):
            w.writerow([key, c[key]["and"], c[key]["or"], sum(c[key].values()),
                        f"{p[key]:.6f}"])

    print()
    rows, reps = [], []
    arms = [("p50", 0.5)] + [(k, p[k]) for k in ("all", "bearing", "pruned", "pruned_binary")]
    for key, p_and in arms:
        res = t3.run_arm(f"R12_B_{key}", f"B  random tree, p(AND)={p_and:.4f} [{key}]",
                         "random_tree", p_and, trees, args.replicates)
        t3.show(res)
        rows.append([key, f"{p_and:.6f}", res["n"], res["replicates"], res["seed"],
                     f"{res['mean']:.2f}", f"{res['sd']:.2f}", f"{res['lo']:.2f}",
                     f"{res['hi']:.2f}", res["lost"]])
        reps += [[key, f"{p_and:.6f}", i + 1, f"{s:.4f}"] for i, s in enumerate(res["shares"])]

    with open(HERE / "r12_null_b.csv", "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["population", "p_and", "n", "replicates", "seed", "mean", "sd", "lo",
                    "hi", "lost"])
        w.writerows(rows)
    with open(HERE / "r12_null_b_per_replicate.csv", "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["population", "p_and", "replicate", "share"])
        w.writerows(reps)
    print("\nwrote r12_p_and.csv, r12_null_b.csv, r12_null_b_per_replicate.csv")
    return 0


if __name__ == "__main__":
    sys.exit(main())
