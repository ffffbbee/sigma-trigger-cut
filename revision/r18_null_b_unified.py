"""R18/R19 — every null arm from one run, with the corpus ratio read on the positive part.

Three tables of the revision quoted the same configuration from three different sets of
draws: `t3_null_model_ext.py` ran Null B at p(AND) = 0.5 under three arm identifiers, and
at the corpus ratio under three more, each with its own stream, and the released
`paper1/null_model.csv` added a fourth at ten replicates. The numbers agreed to a few
tenths of a point and not to the digit, which is what "the tables do not converge" meant.

Here a configuration is one arm. An arm is (kind, generator, p), it is drawn once, and
every table and the figure are views of the same file. The corpus ratio is the one the
released arm now uses: p(AND) over the internal nodes that connect two or more positive
subtrees (`null_model.and_or_ratio_positive`), 0.477.

The sweep over p gains three points to the left of the old grid — 0.1, 0.2, and the
binary-node reading of the corpus ratio, 0.154 — because that reading is the one the
generator actually works in and it lay outside the range that was plotted.

Arms that are the same configuration as in `revision/null_model_100.csv` keep the
identifier they had there, so their stream is the same and their draws must come out
identical; the run checks that replicate by replicate and fails if one differs. It is a
check of determinism, and it is also why the p = 0.5 baseline does not move.

The arm on each rule's own topology is not one of those. As first run it redrew the label
of every internal node, the AND that attaches a filter among them, and read 65.07 % and
63.42 %; nearly eight points of that came from turning `selection and not filter` into a
disjunction. It is replaced by the arm that redraws only the joins of positive subtrees.

    python revision/r18_null_b_unified.py --replicates 100

An arm takes minutes, so finished arms are kept in --cache and a rerun resumes after the
last one. Writes r18_null_model.csv, r18_null_model_per_replicate.csv and r18_tables.md.
"""

from __future__ import annotations

import argparse
import csv
import json
import statistics
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "core"))
sys.path.insert(0, str(ROOT / "paper1"))
sys.path.insert(0, str(HERE))

import yaml  # noqa: E402
from sigma.rule import SigmaRule  # noqa: E402

import null_model as nm  # noqa: E402
import r12_p_and_positive as r12  # noqa: E402
import t3_null_model_ext as t3  # noqa: E402
from pins import INCLUDED_DIRS  # noqa: E402

PREVIOUS = HERE / "null_model_100_per_replicate.csv"


def load_trees(root: Path):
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
    return trees, skipped


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", default=str(ROOT / "corpus" / "sigma-corpus"))
    ap.add_argument("--replicates", type=int, default=100)
    ap.add_argument("--cache", default=str(HERE / ".r18_cache"))
    args = ap.parse_args()
    R = args.replicates
    cache = Path(args.cache)
    cache.mkdir(parents=True, exist_ok=True)

    trees, skipped = load_trees(Path(args.corpus))
    n_base = sum(1 for t in trees if nm.leaves(t))
    obs_all = sum(1 for t in trees if nm.is_cut_one(t))
    obs_base = sum(1 for t in trees if nm.leaves(t) and nm.is_cut_one(t))
    counts = r12.count(trees)
    ratio = lambda c: c["and"] / (c["and"] + c["or"])
    p_pos = nm.and_or_ratio_positive(trees)
    p_bin = ratio(counts["pruned_binary"])
    p_all = nm.and_or_ratio(trees)
    assert abs(p_pos - ratio(counts["pruned"])) < 1e-12, "two counts of the positive ratio"
    print(f"{len(trees)} baselines, {skipped} skipped; arms run over {n_base}")
    print(f"p(AND): positive part {p_pos:.6f}; binary nodes {p_bin:.6f}; "
          f"every node {p_all:.6f}", flush=True)

    c3, b3 = f"{p_pos:.3f}", f"{p_bin:.3f}"
    # (arm_id, label, kind, p, generator, same configuration as in null_model_100.csv)
    arms = [
        ("B_random_tree_corpus_p", f"B  random tree, p(AND)={c3}", "random_tree", p_pos,
         "coalesce", False),
        (f"B_sens_p{b3}", f"B  random tree, p(AND)={b3}", "random_tree", p_bin,
         "coalesce", False),
        ("B_sens_p0.1", "B  random tree, p(AND)=0.1", "random_tree", 0.1, "coalesce", False),
        ("B_sens_p0.2", "B  random tree, p(AND)=0.2", "random_tree", 0.2, "coalesce", False),
        (f"B_uniform_shape_p{c3}", f"B  uniform_shape, p(AND)={c3}", "random_tree", p_pos,
         "uniform_shape", False),
        (f"B_uniform_split_p{c3}", f"B  uniform_split, p(AND)={c3}", "random_tree", p_pos,
         "uniform_split", False),
        # Each rule's own tree and arity: atoms permuted, and the label of every node that
        # joins two or more positive subtrees redrawn. Not `relabel_placement`, which also
        # redraws the AND attaching a filter and so measures something else as well; see
        # t3_null_model_ext.relabel_positive and own_topology_relabel_check.py.
        ("A_relabel_positive_corpus_p", f"A'' own tree, positive joins redrawn at p={c3}",
         "relabel_positive", p_pos, "coalesce", False),
        ("B_random_tree_p50", "B  random tree, p(AND)=0.5", "random_tree", 0.5,
         "coalesce", True),
        ("A_placement_permuted", "A  placement permuted", "placement", None,
         "coalesce", True),
        ("B_sens_p0.3", "B  random tree, p(AND)=0.3", "random_tree", 0.3, "coalesce", True),
        ("B_sens_p0.4", "B  random tree, p(AND)=0.4", "random_tree", 0.4, "coalesce", True),
        ("B_sens_p0.6", "B  random tree, p(AND)=0.6", "random_tree", 0.6, "coalesce", True),
        ("B_sens_p0.7", "B  random tree, p(AND)=0.7", "random_tree", 0.7, "coalesce", True),
        ("B_uniform_shape_p0.5", "B  uniform_shape, p(AND)=0.5", "random_tree", 0.5,
         "uniform_shape", True),
        ("B_uniform_split_p0.5", "B  uniform_split, p(AND)=0.5", "random_tree", 0.5,
         "uniform_split", True),
        ("A_relabel_positive_p50", "A' own tree, positive joins redrawn at p=0.5",
         "relabel_positive", 0.5, "coalesce", False),
    ]
    assert len({a[0] for a in arms}) == len(arms)
    assert len({(a[2], a[4], a[3]) for a in arms}) == len(arms), "one arm per configuration"

    res = {}
    for arm_id, label, kind, p, gen, _ in arms:
        f = cache / f"{arm_id}_{R}.json"
        if f.exists():
            r = json.loads(f.read_text(encoding="utf-8"))
            if r["p"] != ("" if p is None else f"{p:.6f}") or r["n"] != n_base:
                sys.exit(f"cached {arm_id} was drawn for another configuration; clear --cache")
            print(f"  cached   {label}", flush=True)
        else:
            r = t3.run_arm(arm_id, label, kind, p, trees, R, generator=gen)
            f.write_text(json.dumps(r), encoding="utf-8")
        t3.show(r)
        res[arm_id] = r

    # ---- the unchanged configurations must reproduce the previous run exactly --------
    prev: dict[str, list[float]] = {}
    for row in csv.DictReader(PREVIOUS.open(encoding="utf-8", newline="")):
        prev.setdefault(row["arm_id"], []).append(float(row["share"]))
    same = 0
    for arm_id, _, _, _, _, unchanged in arms:
        if not unchanged or R != 100:
            continue
        mine = [round(s, 4) for s in res[arm_id]["shares"]]
        if mine != prev[arm_id]:
            sys.exit(f"{arm_id}: draws differ from {PREVIOUS.name}, which has the same "
                     f"configuration and the same seed")
        same += 1
    print(f"\n{same} arms reproduce {PREVIOUS.name} replicate by replicate", flush=True)

    # ---- artefacts ---------------------------------------------------------------------
    order = [a[0] for a in sorted(arms, key=lambda a: (a[2] != "placement",
                                                       a[2] != "random_tree",
                                                       a[4] != "coalesce",
                                                       a[4], a[3] or 0))]
    with (HERE / "r18_null_model.csv").open("w", newline="", encoding="utf-8") as fh:
        cols = ["arm_id", "arm", "kind", "generator", "p", "n", "replicates", "seed",
                "mean", "sd", "lo", "hi", "lost"]
        w = csv.DictWriter(fh, fieldnames=cols, lineterminator="\n")
        w.writeheader()
        for a in order:
            w.writerow({k: (round(v, 4) if isinstance(v, float) else v)
                        for k, v in res[a].items() if k in cols})
        fh.write(f"# observed_on_arm_base,,,,,{n_base},,,{round(100*obs_base/n_base, 2)},,,,\n")
        fh.write(f"# observed,,,,,{len(trees)},,,{round(100*obs_all/len(trees), 2)},,,,\n")
        fh.write(f"# p_corpus,,,,{p_pos:.6f},,,,,,,,\n")
        fh.write(f"# p_binary_nodes,,,,{p_bin:.6f},,,,,,,,\n")
        fh.write(f"# p_every_node,,,,{p_all:.6f},,,,,,,,\n")
    with (HERE / "r18_null_model_per_replicate.csv").open("w", newline="",
                                                         encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["arm_id", "arm", "generator", "p", "replicate", "n", "share"])
        for a in order:
            r = res[a]
            for i, s in enumerate(r["shares"], 1):
                w.writerow([a, r["arm"], r["generator"], r["p"], i, r["n"], round(s, 4)])

    obs = 100 * obs_base / n_base
    row = lambda name, r: (f"| {name} | {r['mean']:.2f} % | {r['sd']:.2f} | "
                           f"{r['lo']:.2f} – {r['hi']:.2f} |")
    L = [f"All arms: {R} replicates over {n_base} rules, one stream per arm, one arm per "
         f"configuration. Source: `r18_null_model.csv`.", "",
         "## Arms", "",
         "| | share with cut\\|F\\| = 1 | sd | range over replicates |",
         "|---|---:|---:|---|",
         f"| **Observed** | **{100*obs_all/len(trees):.2f} %** ({obs:.2f} % on the arms' "
         f"base) | — | — |",
         row("Null A — placement permuted", res["A_placement_permuted"]),
         row(f"Null B — random tree, p(AND) = {c3}", res["B_random_tree_corpus_p"]),
         row("Null B — random tree, p(AND) = 0.5", res["B_random_tree_p50"]), "",
         "## Null B against p(AND)", "",
         "| p(AND) | what the value is | share with cut\\|F\\| = 1 | sd | range |",
         "|---:|---|---:|---:|---|"]
    sweep = sorted((r for r in res.values()
                    if r["kind"] == "random_tree" and r["generator"] == "coalesce"),
                   key=lambda r: float(r["p"]))
    note = {f"{p_pos:.6f}": "corpus ratio over nodes connecting positive material",
            f"{p_bin:.6f}": "corpus ratio over binary nodes",
            "0.500000": "no corpus information"}
    for r in sweep:
        L.append(f"| {float(r['p']):.3f} | {note.get(r['p'], '')} | {r['mean']:.2f} % | "
                 f"{r['sd']:.2f} | {r['lo']:.2f} – {r['hi']:.2f} |")
    L += ["", "## Other generators, and each rule's own topology", "",
          f"| | p(AND) = 0.5 | sd | p(AND) = {c3} | sd |", "|---|---:|---:|---:|---:|"]
    pair = lambda name, a, b: (f"| {name} | {res[a]['mean']:.2f} % | {res[a]['sd']:.2f} | "
                               f"{res[b]['mean']:.2f} % | {res[b]['sd']:.2f} |")
    L += [pair("Null B — merges of adjacent pairs (the released generator)",
               "B_random_tree_p50", "B_random_tree_corpus_p"),
          pair("Null B — uniform over binary tree shapes", "B_uniform_shape_p0.5",
               f"B_uniform_shape_p{c3}"),
          pair("Null B — uniform recursive split", "B_uniform_split_p0.5",
               f"B_uniform_split_p{c3}"),
          pair("Own tree and arity; atoms permuted, labels of positive joins redrawn",
               "A_relabel_positive_p50", "A_relabel_positive_corpus_p"), ""]
    (HERE / "r18_tables.md").write_text("\n".join(L), encoding="utf-8", newline="\n")
    print("\n".join(L))
    print("wrote r18_null_model.csv, r18_null_model_per_replicate.csv, r18_tables.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
