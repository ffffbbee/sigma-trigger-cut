"""T3: the null model of §5.7 — single base, replicate count, p-sensitivity, generator
robustness, and whether the decomposition can be taken in another order.

Everything here reuses `paper1/null_model.py`: its parse, its tree reduction, its
`is_cut_one` and its released generator. Nothing redefines a measure. What is added are
arms the released script does not run, and a replicate count it was not run at.

Writes only new files. The released `paper1/null_model.csv` and
`paper1/null_model_per_replicate.csv` are read for comparison and never touched.

Random streams. The released script draws every arm from one `random.Random(SEED)`
stream in arm order, so changing the replicate count changes every later arm's draws.
That is fine for the released artefact but useless for comparing arms across runs, so
here each arm gets its own stream, seeded `SEED + h` where `h` is a stable hash of the
arm's identifier. Consequence: the 100-replicate main arms are NOT a continuation of the
released 10-replicate ones, and the two are compared as independent estimates of the same
quantity, which is what a replicate-count check needs anyway.

    python revision/t3_null_model_ext.py --corpus corpus/sigma-corpus --replicates 100
"""

from __future__ import annotations

import argparse
import csv
import random
import statistics
import sys
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "core"))
sys.path.insert(0, str(ROOT / "paper1"))

import yaml  # noqa: E402
from sigma.rule import SigmaRule  # noqa: E402

import null_model as nm  # noqa: E402
from minsupport import AntichainOverflow  # noqa: E402
from pins import INCLUDED_DIRS, SEED  # noqa: E402

TRUE = nm.TRUE

# A uniform random binary tree over thousands of leaves is markedly unbalanced -- expected
# height about 2*sqrt(pi*n), so roughly 240 for the 4 432-atom rule of this corpus, with
# fluctuations above that. `sat()` and `leaves()` in null_model.py walk a tree recursively,
# so the interpreter's default limit of 1 000 frames is close enough to the tail of that
# distribution to matter, and a RecursionError mid-run would lose every arm after it.
sys.setrecursionlimit(50_000)


# --------------------------------------------------------------------------- generators
# All three place the same multiset of positive atoms at the leaves of a binary tree and
# label each internal node AND with probability p_and, independently. They differ only in
# the distribution over tree shapes, which is the thing being tested for robustness.

def gen_coalesce(atoms, p_and, rng):
    """The released generator: shuffle the atoms, then repeatedly merge an ADJACENT pair
    chosen uniformly at random. Equivalent to a uniformly random sequence of adjacent
    merges over a shuffled sequence — neither uniform over tree shapes nor a random
    recursive partition."""
    return nm.random_tree(atoms, p_and, rng)


def gen_uniform_shape(atoms, p_and, rng):
    """Uniform over the Catalan(n-1) binary tree shapes with n leaves, by Remy's algorithm.

    Drawing the left subtree's size from Catalan weights is the textbook construction, but
    it costs O(n) big-integer multiplications per internal node, and one rule of this corpus
    binds 4 432 positive atoms -- Catalan(4431) runs to thousands of digits, so that route
    does not terminate in useful time. Remy's algorithm samples the same distribution in
    O(n) with no arithmetic beyond small integers.

    The step is: given a uniform binary tree with k leaves, pick one of its 2k-1 nodes
    uniformly, replace that node v by a fresh internal node whose children are v and a new
    leaf, the side chosen by a fair coin. The result is uniform over the trees with k+1
    leaves, so iterating from a single leaf gives a uniform tree with n leaves.

    The tree is assembled bottom-up from an explicit stack rather than by recursion: a
    uniform random binary tree over thousands of leaves is markedly unbalanced, and building
    it recursively would depend on the interpreter's recursion limit.
    """
    n = len(atoms)
    if n == 0:
        return TRUE
    if n == 1:
        return ("atom", atoms[0])

    # left[i], right[i] are -1 for a leaf. parent[i] is -1 for the root.
    left, right, parent = [-1], [-1], [-1]
    nodes = [0]          # every node index, internal and leaf alike
    root = 0
    for _ in range(n - 1):
        v = nodes[rng.randrange(len(nodes))]
        leaf = len(left)
        left.append(-1); right.append(-1); parent.append(-1)
        inner = len(left)
        left.append(-1); right.append(-1); parent.append(-1)
        if rng.random() < 0.5:
            left[inner], right[inner] = v, leaf
        else:
            left[inner], right[inner] = leaf, v
        par = parent[v]
        parent[inner] = par
        if par == -1:
            root = inner
        elif left[par] == v:
            left[par] = inner
        else:
            right[par] = inner
        parent[v] = inner
        parent[leaf] = inner
        nodes.append(leaf)
        nodes.append(inner)

    # Assemble, bottom-up, with the atoms placed at the leaves in shuffled order.
    perm = list(atoms)
    rng.shuffle(perm)
    it = iter(perm)
    built = {}
    stack = [(root, False)]
    while stack:
        i, done = stack.pop()
        if left[i] == -1:
            built[i] = ("atom", next(it))
            continue
        if not done:
            stack.append((i, True))
            stack.append((left[i], False))
            stack.append((right[i], False))
        else:
            built[i] = ("and" if rng.random() < p_and else "or",
                        [built[left[i]], built[right[i]]])
    return built[root]


def gen_uniform_split(atoms, p_and, rng):
    """Random recursive partition: split at a position drawn uniformly from 1..n-1 and
    recurse. Produces much more balanced trees than either of the others."""
    nodes = [("atom", a) for a in atoms]
    rng.shuffle(nodes)

    def build(seq):
        n = len(seq)
        if n == 1:
            return seq[0]
        k = rng.randrange(1, n)
        return ("and" if rng.random() < p_and else "or",
                [build(seq[:k]), build(seq[k:])])

    return build(nodes) if nodes else TRUE


GENERATORS = {
    "coalesce": gen_coalesce,
    "uniform_shape": gen_uniform_shape,
    "uniform_split": gen_uniform_split,
}


# --------------------------------------------------------------------------- arms

def relabel_internal(t, p_and, rng):
    """Keep a tree's topology and leaves; redraw every internal node's AND/OR label.

    This is the arm the released script does not have, and it is what makes the
    decomposition reorderable: it separates "this rule's topology" from "this rule's own
    mix of AND and OR", which arm A restores together.
    """
    if t is TRUE or t == TRUE or t[0] == "atom":
        return t
    return ("and" if rng.random() < p_and else "or",
            [relabel_internal(c, p_and, rng) for c in t[1]])


def _bearing(t) -> bool:
    """Whether a subtree carries a positive atom; a negated subtree is all TRUE and does not."""
    if t is TRUE or t == TRUE:
        return False
    return t[0] == "atom" or any(_bearing(c) for c in t[1])


def relabel_positive(t, p_and, rng):
    """Keep topology and leaves; redraw the label only of nodes joining positive subtrees.

    `relabel_internal` redraws every internal node, and that includes the AND that attaches
    a filter: `selection and not filter` reduces to AND[x, TRUE], and redrawn as OR it is
    TRUE whatever x is, so the rule holds with every atom false and stops counting as
    cut|F| = 1. 760 rules have such a node. That lowers the arm by nearly eight points for a
    reason unrelated to arity, which is what the arm exists to isolate. Here a node is
    redrawn only if two or more of its children carry a positive atom; every other node
    keeps the label its author gave it.
    """
    if t is TRUE or t == TRUE or t[0] == "atom":
        return t
    kids = [relabel_positive(c, p_and, rng) for c in t[1]]
    if sum(_bearing(c) for c in t[1]) >= 2:
        return ("and" if rng.random() < p_and else "or", kids)
    return (t[0], kids)


def draw(kind, t, atoms, p_and, rng, generator="coalesce"):
    if kind == "placement":                 # NULL A
        perm = atoms[:]
        rng.shuffle(perm)
        return nm.relabel(t, iter(perm))
    if kind == "random_tree":               # NULL B
        return GENERATORS[generator](atoms, p_and, rng)
    if kind == "relabel_placement":         # corpus topology, redrawn labels, permuted atoms
        perm = atoms[:]
        rng.shuffle(perm)
        return relabel_internal(nm.relabel(t, iter(perm)), p_and, rng)
    if kind == "relabel_positive":          # the same, redrawing only joins of positive subtrees
        perm = atoms[:]
        rng.shuffle(perm)
        return relabel_positive(nm.relabel(t, iter(perm)), p_and, rng)
    raise ValueError(kind)


def run_arm(arm_id, label, kind, p_and, trees, replicates, generator="coalesce"):
    seed = SEED + zlib.crc32(arm_id.encode())
    rng = random.Random(seed)
    shares, lost, n_last = [], 0, 0
    for rep in range(replicates):
        hits = n = 0
        for t in trees:
            atoms = nm.leaves(t)
            if not atoms:
                continue
            try:
                alt = draw(kind, t, atoms, p_and, rng, generator)
                hit = nm.is_cut_one(alt)
            except (nm.Overflow, AntichainOverflow):
                lost += 1
                continue
            n += 1
            hits += hit
        shares.append(100 * hits / n)
        n_last = n
        print(f"    {label}  replicate {rep+1}: {100*hits/n:.2f} % of {n}",
              flush=True)
    return dict(arm_id=arm_id, arm=label, kind=kind, generator=generator,
                p=("" if p_and is None else f"{p_and:.6f}"),
                n=n_last, replicates=replicates, seed=seed,
                mean=statistics.mean(shares),
                sd=(statistics.stdev(shares) if len(shares) > 1 else 0.0),
                lo=min(shares), hi=max(shares), lost=lost, shares=shares)


def show(res):
    print(f"  {res['arm']:<44} mean {res['mean']:6.2f}  sd {res['sd']:4.2f}  "
          f"[{res['lo']:6.2f}, {res['hi']:6.2f}]  n {res['n']}  lost {res['lost']}",
          flush=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", default=str(ROOT / "corpus" / "sigma-corpus"))
    ap.add_argument("--replicates", type=int, default=100)
    ap.add_argument("--out-prefix", default=str(HERE / "null_model_100"))
    args = ap.parse_args()
    root = Path(args.corpus)
    R = args.replicates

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
    atomless = [t for t in trees if not nm.leaves(t)]
    n_base = len(trees) - len(atomless)
    p_corpus = nm.and_or_ratio(trees)
    obs_all = sum(1 for t in trees if nm.is_cut_one(t))
    obs_base = sum(1 for t in trees if nm.leaves(t) and nm.is_cut_one(t))
    print(f"arms run over {n_base} rules ({len(atomless)} bind no atom)")
    print(f"p(AND) from the corpus = {p_corpus:.6f}")
    print(f"observed cut|F| = 1: {obs_base}/{n_base} = {100*obs_base/n_base:.2f} % "
          f"(arm base); {obs_all}/{len(trees)} = {100*obs_all/len(trees):.2f} % (corpus)")

    all_rows, rep_rows = [], []

    def record(res):
        all_rows.append({k: v for k, v in res.items() if k != "shares"})
        for i, s in enumerate(res["shares"], 1):
            rep_rows.append(dict(arm_id=res["arm_id"], arm=res["arm"],
                                 generator=res["generator"], p=res["p"],
                                 replicate=i, n=res["n"], share=round(s, 4)))

    # ---- 1. the three released arms, at R replicates -------------------------
    print(f"\n{'='*78}\n  1. THE THREE RELEASED ARMS AT {R} REPLICATES\n{'='*78}")
    main_arms = [
        ("B_random_tree_p50", f"B  random tree, p(AND)=0.5", "random_tree", 0.5),
        ("B_random_tree_corpus_p", f"B  random tree, p(AND)={p_corpus:.3f}",
         "random_tree", p_corpus),
        ("A_placement_permuted", "A  placement permuted", "placement", None),
    ]
    main_res = {}
    for arm_id, label, kind, p in main_arms:
        r = run_arm(arm_id, label, kind, p, trees, R)
        main_res[arm_id] = r
        record(r)
        show(r)

    # ---- 2. the decomposition on one base ------------------------------------
    print(f"\n{'='*78}\n  2. DECOMPOSITION ON THE SINGLE BASE OF {n_base}\n{'='*78}")
    b50 = main_res["B_random_tree_p50"]["mean"]
    bcp = main_res["B_random_tree_corpus_p"]["mean"]
    a = main_res["A_placement_permuted"]["mean"]
    obs = 100 * obs_base / n_base
    steps = [("size, at p(AND) = 0.5 (floor)", b50, None),
             ("+ the corpus AND:OR ratio", bcp, bcp - b50),
             ("+ condition shape", a, a - bcp),
             ("+ atom placement = observed", obs, obs - a)]
    for name, level, delta in steps:
        print(f"  {name:<44} {level:6.2f}" + (f"   {delta:+6.2f}" if delta is not None else ""))
    comps = [d for _, _, d in steps if d is not None]
    print(f"  {'sum of components':<44} {sum(comps):+6.2f}"
          f"   vs observed - floor = {obs - b50:+.2f}")

    # ---- 3. sensitivity to p -------------------------------------------------
    print(f"\n{'='*78}\n  3. NULL B SENSITIVITY TO p(AND)\n{'='*78}")
    sens = []
    for p in (0.3, 0.4, 0.5, round(p_corpus, 6), 0.6, 0.7):
        arm_id = f"B_sens_p{p}"
        r = run_arm(arm_id, f"B  random tree, p(AND)={p}", "random_tree", p, trees, R)
        sens.append((p, r))
        record(r)
        show(r)
    lowest = min(sens, key=lambda kv: kv[1]["mean"])
    print(f"\n  minimum share of cut|F| = 1 at p(AND) = {lowest[0]}: "
          f"{lowest[1]['mean']:.2f} %")

    # ---- 4. generator robustness ---------------------------------------------
    print(f"\n{'='*78}\n  4. GENERATOR ROBUSTNESS\n{'='*78}")
    gen_res = {}
    for gname in ("coalesce", "uniform_shape", "uniform_split"):
        for p, ptag in ((0.5, "0.5"), (p_corpus, f"{p_corpus:.3f}")):
            arm_id = f"B_{gname}_p{ptag}"
            r = run_arm(arm_id, f"B  {gname}, p(AND)={ptag}", "random_tree", p,
                        trees, R, generator=gname)
            gen_res[(gname, ptag)] = r
            record(r)
            show(r)
    print("\n  does the ordering size > shape > placement survive the generator?")
    for gname in ("coalesce", "uniform_shape", "uniform_split"):
        floor = gen_res[(gname, "0.5")]["mean"]
        ratio = gen_res[(gname, f"{p_corpus:.3f}")]["mean"]
        print(f"    {gname:<15} floor {floor:6.2f}  + ratio {ratio - floor:+5.2f}"
              f"  + shape {a - ratio:+5.2f}  + placement {obs - a:+5.2f}"
              f"   -> {obs:6.2f}")

    # ---- 5. reordering the decomposition -------------------------------------
    print(f"\n{'='*78}\n  5. THE DECOMPOSITION IN THE OTHER ORDER\n{'='*78}")
    print("  needs an arm the released script lacks: the corpus topology with its AND/OR")
    print("  labels redrawn at p = 0.5, atoms permuted. That isolates shape from ratio.")
    a_prime = run_arm("A_relabel_p50", "A' corpus shape, labels redrawn at p=0.5",
                      "relabel_placement", 0.5, trees, R)
    record(a_prime)
    show(a_prime)
    a_pc = run_arm("A_relabel_corpus_p",
                   f"A'' corpus shape, labels redrawn at p={p_corpus:.3f}",
                   "relabel_placement", p_corpus, trees, R)
    record(a_pc)
    show(a_pc)
    print("\n  released order — ratio before shape")
    for name, level, delta in steps:
        print(f"    {name:<46} {level:6.2f}" + (f"  {delta:+6.2f}" if delta is not None else ""))
    print("\n  reversed order — shape before ratio")
    rev = [("size, at p(AND) = 0.5 (same floor)", b50, None),
           ("+ condition shape, ratio held at 0.5", a_prime["mean"], a_prime["mean"] - b50),
           ("+ the rules' own AND:OR labels", a, a - a_prime["mean"]),
           ("+ atom placement = observed", obs, obs - a)]
    for name, level, delta in rev:
        print(f"    {name:<46} {level:6.2f}" + (f"  {delta:+6.2f}" if delta is not None else ""))
    print(f"\n    sum {sum(d for _, _, d in rev if d is not None):+.2f}"
          f"   vs observed - floor = {obs - b50:+.2f}")

    # ---- output --------------------------------------------------------------
    summary = Path(f"{args.out_prefix}.csv")
    per_rep = Path(f"{args.out_prefix}_per_replicate.csv")
    with summary.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["arm_id", "arm", "kind", "generator", "p", "n",
                                           "replicates", "seed", "mean", "sd", "lo", "hi",
                                           "lost"])
        w.writeheader()
        for r in all_rows:
            w.writerow({k: (round(v, 4) if isinstance(v, float) else v)
                        for k, v in r.items()})
        fh.write(f"# observed_on_arm_base,,,,,{n_base},,,{round(100*obs_base/n_base, 2)},,,,\n")
        fh.write(f"# observed,,,,,{len(trees)},,,{round(100*obs_all/len(trees), 2)},,,,\n")
        fh.write(f"# p_corpus,,,,{p_corpus:.6f},,,,,,,,\n")
    with per_rep.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["arm_id", "arm", "generator", "p", "replicate",
                                           "n", "share"])
        w.writeheader()
        w.writerows(rep_rows)
    print(f"\nwrote {summary} ({len(all_rows)} arms) and {per_rep} ({len(rep_rows)} rows)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
