"""R1 — the observed share and both nulls, split by how many distinct fields a rule binds.

A rule whose positive atoms all sit on one field has nothing to spread: falsify that field
and every atom is false. Under Null B, which rebuilds a tree over the positive atoms alone,
such a rule has cut|F| = 1 in every draw; under Null A, permuting atoms that are all on one
field changes nothing that the test can see. These rules therefore sit in the numerator
and the denominator of the observed share and of both nulls alike, and whatever the three
figures say about authoring they say about the remaining rules.

This script draws nothing new. It repeats the arms of the unified run under the same
identifiers, so the same streams, and tallies each draw twice: over all rules, which must
reproduce `r18_null_model_per_replicate.csv` replicate by replicate, and over each
population below. The denominators change; the draws do not.

Populations, by the positive atoms of the rule's own tree:

  no positive atom        neither null is defined (the four `not F only` rules)
  keywords only           no field at all; cut|F| is n/a
  one field               every atom on one field, no keyword
  one field and keywords  one field, plus at least one keyword atom
  two or more fields      at least two distinct fields

    python revision/r1_single_field_population.py [--corpus <checkout>]

Writes r1_by_population.csv and r1_by_population_per_replicate.csv beside this file.
"""

from __future__ import annotations

import argparse
import csv
import random
import statistics
import sys
import zlib
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "core"))
sys.path.insert(0, str(ROOT / "paper1"))
sys.path.insert(0, str(HERE))

import null_model as nm  # noqa: E402
import r12_p_and_positive as r12  # noqa: E402
import t3_null_model_ext as t3  # noqa: E402
from minsupport import AntichainOverflow  # noqa: E402
from pins import SEED  # noqa: E402
from r18_null_b_unified import load_trees  # noqa: E402

REPLICATES = 100
GROUPS = ("no positive atom", "keywords only", "one field", "one field and keywords",
          "two or more fields")
ARMED = GROUPS[1:]


def group_of(t) -> str:
    atoms = nm.leaves(t)
    if not atoms:
        return GROUPS[0]
    fields = {a[0] for a in atoms}
    n = len(fields - {None})
    if n == 0:
        return GROUPS[1]
    if n == 1:
        return GROUPS[3] if None in fields else GROUPS[2]
    return GROUPS[4]


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", type=Path, default=ROOT / "corpus" / "sigma-corpus",
                    help="SigmaHQ checkout at da9bb07d642a2826e89702445d32c795209ec108")
    corpus = ap.parse_args().corpus
    trees, _ = load_trees(corpus)
    groups = [group_of(t) for t in trees]
    size = Counter(groups)
    observed = Counter(g for t, g in zip(trees, groups) if nm.is_cut_one(t))
    n_base = sum(size[g] for g in ARMED)
    print(f"{len(trees)} rules; arms over {n_base}")
    for g in GROUPS:
        share = f"{100 * observed[g] / size[g]:6.2f} %" if size[g] else "   —"
        print(f"  {g:24}{size[g]:>6}   observed cut|F| = 1: {observed[g]:>5}  {share}")

    counts = r12.count(trees)
    p_pos = nm.and_or_ratio_positive(trees)
    p_bin = counts["pruned_binary"]["and"] / sum(counts["pruned_binary"].values())
    arms = [("A_placement_permuted", "Null A — placement permuted", "placement", None),
            ("B_random_tree_corpus_p", f"Null B — p(AND) = {p_pos:.3f}", "random_tree", p_pos),
            ("B_random_tree_p50", "Null B — p(AND) = 0.5", "random_tree", 0.5),
            (f"B_sens_p{p_bin:.3f}", f"Null B — p(AND) = {p_bin:.3f}", "random_tree", p_bin)]

    unified: dict[str, list[float]] = {}
    for row in csv.DictReader((HERE / "r18_null_model_per_replicate.csv")
                              .open(encoding="utf-8", newline="")):
        unified.setdefault(row["arm_id"], []).append(float(row["share"]))

    summary, per_rep = [], []
    for arm_id, label, kind, p in arms:
        rng = random.Random(SEED + zlib.crc32(arm_id.encode()))
        shares = {g: [] for g in (*ARMED, "all")}
        for rep in range(REPLICATES):
            hits = Counter()
            for t, g in zip(trees, groups):
                atoms = nm.leaves(t)
                if not atoms:
                    continue
                try:
                    hit = nm.is_cut_one(t3.draw(kind, t, atoms, p, rng))
                except (nm.Overflow, AntichainOverflow):
                    sys.exit(f"{arm_id}: a draw was unmeasurable; the unified run had none")
                hits[g] += hit
            total = 100 * sum(hits.values()) / n_base
            if round(total, 4) != unified[arm_id][rep]:
                sys.exit(f"{arm_id} replicate {rep + 1}: {total:.4f} here, "
                         f"{unified[arm_id][rep]} in the unified run — not the same draws")
            shares["all"].append(total)
            for g in ARMED:
                shares[g].append(100 * hits[g] / size[g])
            per_rep.append([arm_id, rep + 1, *(f"{shares[g][-1]:.4f}" for g in (*ARMED, "all"))])
        print(f"\n{label}  (every replicate equals the unified run)")
        for g in (*ARMED, "all"):
            s = shares[g]
            n = n_base if g == "all" else size[g]
            o = sum(observed[x] for x in ARMED) if g == "all" else observed[g]
            print(f"  {g:24}{n:>6}  null {statistics.mean(s):6.2f} %  sd {statistics.stdev(s):4.2f}"
                  f"  [{min(s):6.2f}, {max(s):6.2f}]   observed {100 * o / n:6.2f} %")
            summary.append([arm_id, label, ("" if p is None else f"{p:.6f}"), g, n, o,
                            f"{100 * o / n:.2f}", f"{statistics.mean(s):.2f}",
                            f"{statistics.stdev(s):.2f}", f"{min(s):.2f}", f"{max(s):.2f}",
                            REPLICATES])

    with open(HERE / "r1_by_population.csv", "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["arm_id", "arm", "p", "population", "n", "observed_cut1",
                    "observed_share", "null_mean", "null_sd", "null_lo", "null_hi",
                    "replicates"])
        w.writerows(summary)
        fh.write(f"# no positive atom,,,,{size[GROUPS[0]]},{observed[GROUPS[0]]},,,,,,\n")
    with open(HERE / "r1_by_population_per_replicate.csv", "w", encoding="utf-8",
              newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["arm_id", "replicate", *ARMED, "all"])
        w.writerows(per_rep)
    print("\nwrote r1_by_population.csv and r1_by_population_per_replicate.csv")
    return 0


if __name__ == "__main__":
    sys.exit(main())
