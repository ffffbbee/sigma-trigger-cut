"""Null B at p(AND) = 0.746, 0.8 and 0.9, over all armed rules and over multi-field rules.

How high must p(AND) go before Null B reaches the observed share of cut|F| = 1? The arms
already run stop at 0.545 (r12, r18, r1). This script adds three higher values and reports
each over the same two populations as r1: all 3 752 rules with a positive atom
(observed 91.98 %) and the 2 234 rules whose positive atoms bind two or more fields
(observed 90.06 %).

Nothing is redefined. The machinery is that of `r1_single_field_population.py`: the
released coalesce generator through `t3_null_model_ext.draw`, the released hit criterion
`null_model.is_cut_one`, one stream per arm seeded SEED + crc32(arm_id), and every draw
tallied over both populations at once. Arm ids follow the existing `B_sens_p{p:.3f}`.

Before the new arms, replicate 1 of the existing arm `B_random_tree_p50` is redrawn and
must equal `r1_by_population_per_replicate.csv` in both populations, or the run stops.

    python revision/null_b_high_p_and.py [--corpus <checkout>]

Writes null_b_high_p_and.csv and null_b_high_p_and_per_replicate.csv beside this file.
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
import t3_null_model_ext as t3  # noqa: E402
from minsupport import AntichainOverflow  # noqa: E402
from pins import SEED  # noqa: E402
from r18_null_b_unified import load_trees  # noqa: E402
from r1_single_field_population import ARMED, group_of  # noqa: E402

REPLICATES = 100
P_AND = (0.746, 0.8, 0.9)
MF = "two or more fields"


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
    n_all = sum(size[g] for g in ARMED)
    o_all = sum(observed[g] for g in ARMED)
    print(f"all {n_all}, observed {100 * o_all / n_all:.2f} %; {MF} {size[MF]}, "
          f"observed {100 * observed[MF] / size[MF]:.2f} %", flush=True)

    def run(arm_id: str, p: float, reps: int):
        rng = random.Random(SEED + zlib.crc32(arm_id.encode()))
        s_all, s_mf = [], []
        for rep in range(reps):
            hits, n = Counter(), Counter()
            for t, g in zip(trees, groups):
                atoms = nm.leaves(t)
                if not atoms:
                    continue
                try:
                    hit = nm.is_cut_one(t3.draw("random_tree", t, atoms, p, rng))
                except (nm.Overflow, AntichainOverflow):
                    sys.exit(f"{arm_id}: a draw was unmeasurable")
                hits[g] += hit
                n[g] += 1
            s_all.append(100 * sum(hits.values()) / sum(n.values()))
            s_mf.append(100 * hits[MF] / n[MF])
            print(f"  {arm_id} replicate {rep + 1}: all {s_all[-1]:.4f}  {MF} {s_mf[-1]:.4f}",
                  flush=True)
        return s_all, s_mf

    ref = next(r for r in csv.DictReader((HERE / "r1_by_population_per_replicate.csv")
                                         .open(encoding="utf-8", newline=""))
               if r["arm_id"] == "B_random_tree_p50" and r["replicate"] == "1")
    a, m = run("B_random_tree_p50", 0.5, 1)
    if f"{a[0]:.4f}" != ref["all"] or f"{m[0]:.4f}" != ref[MF]:
        sys.exit(f"control: p = 0.5 replicate 1 gives {a[0]:.4f} / {m[0]:.4f}, "
                 f"r1 has {ref['all']} / {ref[MF]} — not the same draws")
    print("control: p = 0.5 replicate 1 equals r1 in both populations", flush=True)

    summary, per_rep = [], []
    for p in P_AND:
        arm_id = f"B_sens_p{p:.3f}"
        s_all, s_mf = run(arm_id, p, REPLICATES)
        per_rep += [[arm_id, f"{p:.6f}", i + 1, f"{x:.4f}", f"{y:.4f}"]
                    for i, (x, y) in enumerate(zip(s_all, s_mf))]
        for pop, s, n, o in (("all", s_all, n_all, o_all), (MF, s_mf, size[MF], observed[MF])):
            summary.append([arm_id, f"{p:.6f}", pop, n, o, f"{100 * o / n:.2f}",
                            f"{statistics.mean(s):.2f}", f"{statistics.stdev(s):.2f}",
                            f"{min(s):.2f}", f"{max(s):.2f}", REPLICATES])
            print(f"p(AND) = {p}  {pop:20}{n:>6}  null {statistics.mean(s):6.2f} %  "
                  f"sd {statistics.stdev(s):4.2f}  [{min(s):6.2f}, {max(s):6.2f}]   "
                  f"observed {100 * o / n:6.2f} %", flush=True)

    with open(HERE / "null_b_high_p_and.csv", "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["arm_id", "p", "population", "n", "observed_cut1", "observed_share",
                    "null_mean", "null_sd", "null_lo", "null_hi", "replicates"])
        w.writerows(summary)
    with open(HERE / "null_b_high_p_and_per_replicate.csv", "w", encoding="utf-8",
              newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["arm_id", "p", "replicate", "all", MF])
        w.writerows(per_rep)
    print("\nwrote null_b_high_p_and.csv and null_b_high_p_and_per_replicate.csv")
    return 0


if __name__ == "__main__":
    sys.exit(main())
