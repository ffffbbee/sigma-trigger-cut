"""Null models for cut|F| = 1.

The paper reports that 91.88 % of rules fall to a single attribute edit and reads that as a
consequence of a repeated authoring choice. That reading needs a baseline. Without one the
figure cannot be told apart from a generic property of boolean formulas of this size: if
almost any formula over this many atoms and fields has a transversal of size 1, the corpus
is not choosing anything and the finding restates combinatorics.

The contrast the paper does offer - 26.0 % for `1 of S*` against 0 of 612 for `all of S*` -
is between strata that differ in other ways too, so it bounds the question rather than
answering it.

Two nulls, because one is not enough and the difference between them is the point.

  NULL A - placement.  Keep each rule's own parse tree exactly: same atoms, same fields,
  same multiplicities, same shape, same depth. Permute only WHICH atom sits at WHICH leaf.
  This holds the tree constant and changes where each constraint goes, so it is
  generator-free: there is nothing to tune and no distribution to choose. Where a
  constraint goes is not only the author's decision, though: see A_block_permuted below.

  NULL B - size.  Discard the tree. Rebuild a random one over the same multiset of atoms,
  labelling internal nodes AND or OR. This answers the question as posed - do formulas of
  this size generically have a transversal of size 1 - but it needs a mixing parameter, and
  that parameter is exactly what the corpus is being accused of choosing. Run at p(AND) =
  0.5 and again at the corpus's own observed AND:OR ratio, so the reader can see how much
  of the answer the parameter carries. Matching it fully would be circular, and saying so
  is better than matching it quietly.

  The corpus ratio is taken over the positive part of each tree -- the internal nodes that
  connect two or more subtrees carrying a positive atom -- because that is the population
  this arm rebuilds a tree over. The ratio over every internal node is printed beside it.

Negation contributes no positive atom (D2), so a negated subtree is a neutral element in
both nulls, exactly as in the measurement.

Each arm draws from a stream of its own, seeded from the pinned seed and the arm's
identifier. An arm is therefore the same sequence of draws whichever other arms run beside
it and however many replicates they take, and it is the same sequence the revision's
unified run (revision/r18_null_b_unified.py) draws under the same identifier: NULL A and
every arm of NULL B written here are among its sixteen, replicate for replicate. With one
shared stream, as this script had, changing an earlier arm moved every later one, and the
main text and the appendix could not quote the same draws.

Besides the three arms the paper tabulates, NULL B is drawn on a grid of p(AND) from 0.1
to 0.7, which is what Figure S1 plots. The grid includes the corpus ratio counted over
binary nodes: NULL B builds a binary tree and draws one label per binary node, and a node
joining k positive subtrees is k - 1 of those, so in the generator's own unit the corpus is
far more disjunctive than its count of authored nodes says. The level NULL B returns moves
with that choice, and the sweep is there so the reader can see by how much.

NULL B changes two things at once: it redraws the connectives, and it makes the tree
binary where an author's node may join any number of children. One further arm separates
the two. It keeps each rule's own tree, arities included, permutes the atoms over its
leaves as NULL A does, and redraws the label only of the nodes that join two or more
positive subtrees, at p(AND) = 0.5 and at the corpus ratio. A filter stays attached as its
author attached it, whether it hangs from a node of its own or from the node being
redrawn: swept into a disjunction it would make `selection and not filter` hold with every
atom false, which is not a rearrangement of the rule's positive part. What this arm reads
below NULL B at the same p is what the binary rebuild adds by discarding the arity. The
arm draws from the same streams as the revision's arm of the same identifiers but is not
that arm: the revision's redrew a node whole when it carried a filter beside two positive
children, and read 0.3 points lower.

NULL A permutes single atoms, and so it also undoes a dependency the authors never chose:
in Sigma a value list `field: [v1, v2, ...]` is a disjunction on one field by syntax. A free
permutation scatters such a list over several fields, producing OR nodes no Sigma rule can
be written with, and that alone lowers the share of cut|F| = 1. So the placement gap NULL A
measures is not the authoring decision alone. One further arm, A_block_permuted, keeps each
value list as one unit (see `blockify`) and permutes those units and the remaining single
atoms over the rule's own tree. What it reads above NULL A is the part of NULL A's gap that
the value-list syntax accounts for. What is left between it and the corpus is an estimate
of what the placement of constraints owes to the authors, and it is not a bound in either
direction. Two biases push it up: other syntactic ties (a map joins distinct fields by AND,
`|all` joins one field by AND) are not kept, so their effect stays in the gap. Two push it
down: an OR the author wrote between selections on one field is kept as a block like a
value list, so that authored structure is carried into the null; and the arm keeps OR
groups on one field somewhat more often than the corpus has them (revision/
null_a_block_diag.py). Neither size is measured. Most rules cannot move under this arm --
every arrangement of their units gives the same verdict -- so the gap sits on the few whose
verdict depends on the arrangement; the same script counts them.

Every draw is tallied over all rules and again over each population of rules, by how many
distinct fields a rule's positive atoms sit on. A rule whose atoms are all on one field has
cut|F| = 1 by definition -- falsify that field and every atom is false -- so it reads 100 %
in the observation and in every draw of either null, and what the three figures say about
authoring they say about the rules that bind two fields or more. The populations change
the denominators and nothing else: the draws are the same ones.

Usage:  python null_model.py [--corpus ../sigma-corpus] [--replicates 100]
"""

from __future__ import annotations

import argparse
import csv
import itertools
import random
import statistics
import zlib
from collections import Counter
import sys
from pathlib import Path

import yaml
from sigma.rule import SigmaRule
from sigma.conditions import (
    ConditionAND, ConditionOR, ConditionNOT, ConditionIdentifier,
    ConditionFieldEqualsValueExpression, ConditionValueExpression,
)

# The measure lives in core/: this analysis belongs to the paper, the parser and the
# two measures belong to both. Importing it by path rather than through PYTHONPATH
# keeps the script runnable on its own, which is what REPRODUCE.md tells a reader to do.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "core"))
from minsupport import AntichainOverflow, _atom_of, _minimalise, cut_fields
from pins import ANTICHAIN_CAP, INCLUDED_DIRS, SEED

TRUE = ("true",)


class Overflow(Exception):
    pass


def to_tree(node, negated: bool = False):
    """pySigma tree -> ('and'|'or', [children]) | ('atom', a) | TRUE, negation collapsed."""
    if isinstance(node, (ConditionFieldEqualsValueExpression, ConditionValueExpression)):
        return TRUE if negated else ("atom", _atom_of(node))
    if isinstance(node, ConditionIdentifier):
        return TRUE
    if isinstance(node, ConditionNOT):
        args = list(getattr(node, "args", []))
        inner = args[0] if len(args) == 1 else ConditionAND(args)
        return to_tree(inner, not negated)
    args = list(getattr(node, "args", []))
    if not args:
        return TRUE
    kind = "and" if isinstance(node, ConditionAND) else "or"
    if negated:                      # De Morgan; children flip with it
        kind = "or" if kind == "and" else "and"
    return (kind, [to_tree(a, negated) for a in args])


def minsets(t):
    if t is TRUE or t == TRUE:
        return [frozenset()]
    if t[0] == "atom":
        return [frozenset({t[1]})]
    if t[0] == "or":
        acc = []
        for c in t[1]:
            acc.extend(minsets(c))
        out = _minimalise(acc)
    else:
        acc = [frozenset()]
        for c in t[1]:
            child = minsets(c)
            # Check before materialising: a random tree can make this product enormous, and
            # building it to discover that is the difference between an overflow and a hang.
            if len(acc) * len(child) > ANTICHAIN_CAP * 16:
                raise Overflow(f"{len(acc)}x{len(child)}")
            acc = _minimalise(x | y for x in acc for y in child)
            if len(acc) > ANTICHAIN_CAP:
                raise Overflow(str(len(acc)))
        out = acc
    if len(out) > ANTICHAIN_CAP:
        raise Overflow(str(len(out)))
    return out


def leaves(t):
    if t is TRUE or t == TRUE:
        return []
    if t[0] == "atom":
        return [t[1]]
    return [a for c in t[1] for a in leaves(c)]


def relabel(t, it):
    """Rebuild the same tree with atoms taken in order from `it` (NULL A)."""
    if t is TRUE or t == TRUE:
        return t
    if t[0] == "atom":
        return ("atom", next(it))
    return (t[0], [relabel(c, it) for c in t[1]])


def blockify(t):
    """Mark each value list as one unit (NULL A over blocks).

    In Sigma `field: [v1, v2, ...]` is a disjunction of atoms on one field by syntax: the
    author cannot write those values onto different fields without writing different
    selections. pySigma parses it as an OR node whose children are all atoms on that field,
    and that is what is marked here -- an OR of two or more children, every child an atom,
    all on one field (a keyword list, field None, counts the same way). Such a node becomes
    ('block', node) and is moved whole; every other atom is a unit of its own.
    """
    if t is TRUE or t == TRUE or t[0] == "atom":
        return t
    kids = t[1]
    if (t[0] == "or" and len(kids) > 1
            and all(c is not TRUE and c != TRUE and c[0] == "atom" for c in kids)
            and len({c[1][0] for c in kids}) == 1):
        return ("block", t)
    return (t[0], [blockify(c) for c in kids])


def units(t):
    """The movable units of a blockified tree, in leaf order."""
    if t is TRUE or t == TRUE:
        return []
    if t[0] in ("atom", "block"):
        return [t]
    return [u for c in t[1] for u in units(c)]


def place(t, it):
    """Rebuild a blockified tree with units taken in order from `it`, unwrapping blocks."""
    if t is TRUE or t == TRUE:
        return t
    if t[0] in ("atom", "block"):
        u = next(it)
        return u[1] if u[0] == "block" else u
    return (t[0], [place(c, it) for c in t[1]])


def bearing(t) -> bool:
    """Whether a subtree carries a positive atom; a negated subtree is all TRUE and does not."""
    if t is TRUE or t == TRUE:
        return False
    return t[0] == "atom" or any(bearing(c) for c in t[1])


def relabel_positive(t, p_and, rng):
    """The same tree with the join of positive subtrees redrawn at every node that has one.

    A node is redrawn only if two or more of its children carry a positive atom, which is
    the population `and_or_ratio_positive` counts and the one NULL B labels, and what is
    redrawn is the connective between those children. A child that carries none, a negated
    subtree, stays attached to the node by the connective its author wrote. It has to: the
    AND of `selection and not filter` reduces to AND[x, TRUE], and as an OR it is TRUE
    whatever x is, so a filter swept into a redrawn disjunction makes the rule hold with
    every atom false. That is true of `a and b and not filter` as well, which is one node
    with three children and not a join above a filter: 43 rules have such a node, and
    redrawing it whole lowered this arm by 0.3 points for a reason that is not arity.
    """
    if t is TRUE or t == TRUE or t[0] == "atom":
        return t
    kids = [relabel_positive(c, p_and, rng) for c in t[1]]
    joined = [k for k, c in zip(kids, t[1]) if bearing(c)]
    attached = [k for k, c in zip(kids, t[1]) if not bearing(c)]
    if len(joined) >= 2:
        new = ("and" if rng.random() < p_and else "or", joined)
        return (t[0], [new] + attached) if attached else new
    return (t[0], kids)


def random_tree(atoms, p_and, rng):
    """Random binary tree over `atoms` (NULL B), internal nodes AND with probability p_and."""
    nodes = [("atom", a) for a in atoms]
    rng.shuffle(nodes)
    while len(nodes) > 1:
        i = rng.randrange(len(nodes) - 1)
        a, b = nodes.pop(i), nodes.pop(i)
        nodes.insert(i, ("and" if rng.random() < p_and else "or", [a, b]))
    return nodes[0] if nodes else TRUE


def and_or_ratio(trees) -> float:
    c = Counter()

    def walk(t):
        if t is TRUE or t == TRUE or t[0] == "atom":
            return
        c[t[0]] += 1
        for x in t[1]:
            walk(x)

    for t in trees:
        walk(t)
    return c["and"] / (c["and"] + c["or"]) if (c["and"] + c["or"]) else 0.5


def and_or_ratio_positive(trees) -> float:
    """AND share among the internal nodes that connect positive material.

    NULL B rebuilds a tree over `leaves(t)`, the positive atoms and nothing else, so its
    mixing parameter has to be measured on the same population. `and_or_ratio` is not: it
    also counts nodes lying wholly inside a negated subtree, where every atom has become
    TRUE and De Morgan has flipped the connective, and the AND of `selection and not
    filter`, which has one positive child and so connects nothing on the positive side.
    A node counts here only if two or more of its children carry a positive atom.
    """
    c = Counter()

    def walk(t) -> bool:
        if t is TRUE or t == TRUE:
            return False
        if t[0] == "atom":
            return True
        k = sum([walk(x) for x in t[1]])       # a list, so every child is walked
        if k >= 2:
            c[t[0]] += 1
        return k >= 1

    for t in trees:
        walk(t)
    return c["and"] / (c["and"] + c["or"]) if (c["and"] + c["or"]) else 0.5


def and_or_ratio_binary(trees) -> float:
    """AND share among binary nodes: a node joining k positive subtrees counts k - 1 times.

    The same nodes as `and_or_ratio_positive`, weighted by what they become in a binary
    tree. A value list `Image: [a, b, c]` is one authored OR and two binary ones, which is
    where almost all of the difference between the two ratios comes from.
    """
    c = Counter()

    def walk(t) -> bool:
        if t is TRUE or t == TRUE:
            return False
        if t[0] == "atom":
            return True
        k = sum([walk(x) for x in t[1]])       # a list, so every child is walked
        if k >= 2:
            c[t[0]] += k - 1
        return k >= 1

    for t in trees:
        walk(t)
    return c["and"] / (c["and"] + c["or"]) if (c["and"] + c["or"]) else 0.5


def sat(t, false_fields) -> bool:
    """Evaluate the tree with every atom on a field in `false_fields` set false and every
    other atom true. Monotone in the positive atoms, so this is the most favourable case for
    the formula holding."""
    if t is TRUE or t == TRUE:
        return True
    if t[0] == "atom":
        return t[1][0] not in false_fields
    if t[0] == "and":
        return all(sat(c, false_fields) for c in t[1])
    return any(sat(c, false_fields) for c in t[1])


def is_cut_one(t) -> bool:
    """Whether cut|F| = 1, without building an antichain.

    By the equivalence of Proposition 1 (§2.5), cut|F| = 1 exactly when some field is necessary, and a field
    is necessary exactly when falsifying every atom on it defeats the formula. That is one
    evaluation of the tree per candidate field - linear where the antichain is exponential,
    and it is the same test `verify_cutf.py` applies to the corpus. Building the antichain to
    answer a yes/no question was the wrong instrument, and it is what made the random-tree
    arm intractable: real Sigma conditions stay small, random ones do not.

    A formula still satisfied with every field-bearing atom false is carried by keyword atoms
    alone. The measure reports those as cut = 0, outside the ranked scale (§3.2, Table 4), so they are
    not counted here either.
    """
    fields = {a[0] for a in leaves(t) if a[0] is not None}
    if not fields or sat(t, fields):
        return False
    return any(not sat(t, {f}) for f in fields)


def cut_of(t):
    return cut_fields(minsets(t))


# The populations the arms are reported over, by the positive atoms of the rule's own tree.
# `all` is every rule that binds an atom, which is the population the arms always had.
POPULATIONS = ("all", "one field", "one field and keywords", "two or more fields",
               "keywords only")


def population_of(t) -> str | None:
    """Which population a rule belongs to; None when it binds no positive atom."""
    atoms = leaves(t)
    if not atoms:
        return None
    fields = {a[0] for a in atoms}
    n = len(fields - {None})
    if n == 0:
        return "keywords only"
    if n == 1:
        return "one field and keywords" if None in fields else "one field"
    return "two or more fields"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--corpus", default="../sigma-corpus")
    ap.add_argument("--replicates", type=int, default=100)
    ap.add_argument("--out", default="null_model.csv")
    ap.add_argument("--out-replicates", default="null_model_per_replicate.csv")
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
                    t = to_tree(rule.detection.parsed_condition[0].parse())
                    cut_of(t)                       # must be measurable to be a baseline
                except Exception:
                    skipped += 1
                    continue
                trees.append((p.relative_to(root).as_posix(), t))
    print(f"{len(trees)} rules usable as baselines, {skipped} skipped", flush=True)

    # A baseline that binds no atom is outside both arms by construction: there is nothing
    # to permute and nothing to rebuild a tree over. That is a principled exclusion rather
    # than a skipped case, but it has to be counted, because `observed` below is computed
    # over every baseline while the arms are computed over the rest -- two populations that
    # a reader would otherwise take for one.
    atomless = [q for q, t in trees if not leaves(t)]
    n_base = len(trees) - len(atomless)
    print(f"{len(atomless)} of {len(trees)} baselines bind no atom, so neither arm is defined "
          f"on them; the arms run over {n_base}", flush=True)
    for q in atomless:
        print(f"    excluded: {q}", flush=True)

    p_corpus = and_or_ratio_positive([t for _, t in trees])
    print(f"corpus AND:OR over internal nodes connecting positive material -> "
          f"p(AND) = {p_corpus:.3f}")
    print(f"    over every internal node, negated subtrees included: "
          f"{and_or_ratio([t for _, t in trees]):.3f} (not used by any arm)")
    p_binary = and_or_ratio_binary([t for _, t in trees])
    print(f"    over binary nodes, a k-ary node counted k - 1 times: {p_binary:.3f} "
          f"(a point of the sweep)")

    obs = sum(1 for _, t in trees if is_cut_one(t))
    # The same count over the population the arms are computed on. The numerator is the same
    # -- every atom-less rule is a non-hit -- so the two shares differ only by denominator,
    # which is exactly the comparison §5.9 has to state rather than leave to the reader.
    obs_base = sum(1 for _, t in trees if leaves(t) and is_cut_one(t))
    print(f"observed cut|F| = 1: {obs}/{len(trees)} = {100*obs/len(trees):.2f} % "
          f"(over every baseline, which is the corpus-wide figure; the arms use {n_base})\n")

    # Each rule's population, and the observed share on each: the denominators every arm
    # is reported over. `all` is the arms' base, so its observed share is the one the
    # comment row at the foot of the summary already states.
    pops = [population_of(t) for _, t in trees]
    size = Counter(q for q in pops if q is not None)
    size["all"] = n_base
    obs_pop = Counter(q for (_, t), q in zip(trees, pops) if q is not None and is_cut_one(t))
    obs_pop["all"] = obs_base
    for q in POPULATIONS:
        print(f"    {q:<24} {size[q]:>5} rules, observed cut|F| = 1: "
              f"{100*obs_pop[q]/size[q]:6.2f} %", flush=True)
    print(flush=True)

    rows = []
    # Per-replicate detail, kept separately from `rows`. It is collected as the
    # replicates run and written in that order: `shares` below is read afterwards for
    # the mean and the range, so it is never reordered to suit an output file.
    rep_rows = []
    # Each arm carries a stable identifier beside its human-readable label. Consumers
    # address an arm by that identifier and read the mixing parameter from its own column,
    # so nothing downstream depends on how p(AND) happens to round in a label.
    # The kind of an arm is its own field, not something read off whether it has a p: the
    # own-tree arm has one and is not a random tree.
    arms = [("A_placement_permuted", "A  placement permuted", None, "placement"),
            ("B_random_tree_p50", "B  random tree, p(AND)=0.5", 0.5, "random_tree"),
            ("B_random_tree_corpus_p", f"B  random tree, p(AND)={p_corpus:.3f}", p_corpus,
             "random_tree")]
    # The sweep: NULL B on a grid of p(AND), for Figure A1. The two reference values are
    # the arms above, so they are not drawn again here; with them the grid has nine points.
    # Identifiers carry the value as it is labelled, so they are the identifiers the
    # revision's unified run drew the same points under.
    for p_grid in (0.1, p_binary, 0.2, 0.3, 0.4, 0.6, 0.7):
        tag = f"{p_grid:.3f}" if p_grid is p_binary else f"{p_grid}"
        arms.append((f"B_sens_p{tag}", f"B  random tree, p(AND)={tag}", p_grid,
                     "random_tree"))
    # Each rule's own tree and arity, at the two values NULL B is reported at. Written
    # after every other arm, so the rows that were in the summary stay where they were.
    arms.append(("A_relabel_positive_p50", "A' own tree, positive joins redrawn at p=0.5",
                 0.5, "own_tree"))
    arms.append(("A_relabel_positive_corpus_p",
                 f"A'' own tree, positive joins redrawn at p={p_corpus:.3f}", p_corpus,
                 "own_tree"))
    # NULL A with value lists kept whole (see the module docstring). Last again, and on a
    # stream of its own, so every arm above draws exactly what it drew before.
    arms.append(("A_block_permuted", "A° placement permuted, value lists kept as blocks",
                 None, "block"))
    for arm_id, name, p_and, kind in arms:
        # One stream per arm, keyed by its identifier: see the module docstring.
        rng = random.Random(SEED + zlib.crc32(arm_id.encode()))
        shares, lost = {q: [] for q in POPULATIONS}, 0
        for rep in range(args.replicates):
            hits, n = Counter(), Counter()
            for (_, t), q in zip(trees, pops):
                atoms = leaves(t)
                if not atoms:
                    continue
                try:
                    if kind == "random_tree":
                        alt = random_tree(atoms, p_and, rng)
                    elif kind == "block":
                        bt = blockify(t)
                        perm = units(bt)
                        rng.shuffle(perm)
                        alt = place(bt, iter(perm))
                    else:
                        perm = atoms[:]
                        rng.shuffle(perm)
                        alt = relabel(t, iter(perm))
                        if kind == "own_tree":
                            alt = relabel_positive(alt, p_and, rng)
                    hit = is_cut_one(alt)
                except (Overflow, AntichainOverflow):
                    lost += 1
                    continue
                n[q] += 1
                hits[q] += hit
                n["all"] += 1
                hits["all"] += hit
            # The populations partition the rules the arm ran over. Asserted on every
            # replicate, because a population row that did not add up to the arm would be
            # a second set of numbers that nothing ties to the first.
            assert sum(n[q] for q in POPULATIONS[1:]) == n["all"]
            assert sum(hits[q] for q in POPULATIONS[1:]) == hits["all"]
            for q in POPULATIONS:
                shares[q].append(100 * hits[q] / n[q])
                rep_rows.append(dict(arm_id=arm_id, arm=name,
                                     p=("" if p_and is None else repr(p_and)),
                                     replicate=rep + 1, n=n[q],
                                     share=round(100 * hits[q] / n[q], 2), population=q))
            print(f"    {name}  replicate {rep+1}/{args.replicates}: "
                  f"{100*hits['all']/n['all']:.2f} % of {n['all']}", flush=True)
        for q in POPULATIONS:
            lo, hi = min(shares[q]), max(shares[q])
            mean = sum(shares[q]) / len(shares[q])
            sd = statistics.stdev(shares[q]) if len(shares[q]) > 1 else 0.0
            print(f"{name:<32} {q:<24} {mean:6.2f} %   sd {sd:.2f}   [{lo:.2f}, {hi:.2f}] "
                  f"over {args.replicates} replicates on {size[q]} rules"
                  + (f", {lost} draws unmeasurable" if q == "all" else ""), flush=True)
            rows.append(dict(arm_id=arm_id, arm=name,
                             p=("" if p_and is None else repr(p_and)), n=size[q],
                             mean=round(mean, 2), lo=round(lo, 2), hi=round(hi, 2),
                             replicates=args.replicates, sd=round(sd, 2), population=q,
                             observed=round(100 * obs_pop[q] / size[q], 2)))

    with open(args.out, "w", newline="", encoding="utf-8") as fh:
        # New columns go last, so that every consumer reading the earlier ones by position
        # still finds them where they were. A consumer that wants the arm as it always was
        # reads the rows whose population is `all`.
        w = csv.DictWriter(fh, fieldnames=["arm_id", "arm", "p", "n", "mean", "lo", "hi",
                                           "replicates", "sd", "population", "observed"])
        w.writeheader()
        w.writerows(rows)
        # Same field layout as the rows: `n` is the population, `mean` the share. Written as
        # comments because neither is an arm. The longer name is written first so a consumer
        # that tests prefixes cannot match `# observed` against `# observed_on_arm_base`.
        # They end in CRLF like the rows csv.DictWriter writes, so the file has one line ending.
        fh.write(f"# observed_on_arm_base,,,{n_base},{round(100*obs_base/n_base, 2)},,,,,,\r\n")
        fh.write(f"# observed,,,{len(trees)},{round(100*obs/len(trees), 2)},,,,,,\r\n")
        # The two readings of the corpus ratio, in the `p` column, so that a consumer can
        # tell which point of the sweep is which without matching a label.
        fh.write(f"# p_corpus,,{p_corpus!r},,,,,,,,\r\n")
        fh.write(f"# p_binary_nodes,,{p_binary!r},,,,,,,,\r\n")
    with open(args.out_replicates, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["arm_id", "arm", "p", "replicate", "n",
                                           "share", "population"])
        w.writeheader()
        w.writerows(rep_rows)
    print(f"\nwrote {args.out} and {args.out_replicates}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
