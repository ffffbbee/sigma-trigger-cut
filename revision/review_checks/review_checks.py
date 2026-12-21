"""Recounts made during the revision of computers-4790162, from the released tables and the corpus.

    python revision/review_checks/review_checks.py [--results DIR]

Read-only except for this folder: writes results.json, min_s_314.csv, atom_vs_field_cut.csv, README.md.
Run min_s_exhaustive.py first. No rule is run on telemetry. Needs core/requirements.txt
(pySigma 1.5.0, and numpy, which matplotlib brings) and the corpus checkout at corpus/sigma-corpus.

The parts on filters and the active branch and on rule-level uncertainty (keys R1.2 and R1.6 of results.json) aggregate stage4_predictions.csv and stage4_outcomes.csv, which hold one row per event
and deletion and are not released. With --results DIR, the folder of paper1/telemetry/stage4_field_deletion.py, they are
recomputed; without it they are taken from the released results.json, and everything else is recomputed.
"""
import csv
import json
import sys
from collections import Counter, defaultdict
from importlib.metadata import version
from math import comb
from pathlib import Path

import numpy as np
import yaml

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
for p in ("revision/semantics", "revision", "core"):
    sys.path.insert(0, str(ROOT / p))
from ci_s2_s6 import clopper_pearson, cluster_boot  # noqa: E402
import oracle  # noqa: E402
from min_s_exhaustive import skipped  # noqa: E402
from minsupport import minsets  # noqa: E402
from sigma.rule import SigmaRule  # noqa: E402

csv.field_size_limit(10 ** 9)
CORPUS = ROOT / "corpus" / "sigma-corpus"
SEED, BOOT = 20261218, 10000
STAGE4 = Path(sys.argv[sys.argv.index("--results") + 1]) if "--results" in sys.argv else None


def read(p):
    with open(ROOT / p, encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def write(name, head, rows):
    with open(HERE / name, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, quoting=csv.QUOTE_ALL)
        w.writerow(head)
        w.writerows(rows)


def fr(k, n):
    return f"{k:,}/{n:,} = {k / n:.4f}"


assert version("pySigma") == "1.5.0"
res = {r["path"]: r for r in read("core/results.csv")}
out = {}

# R3.2 -- min|S| of the rules the exhaustive check could not cover
rows = []
for path, why in skipped([r for r in res.values() if r["min_s"]]):
    r = res[path]
    o = oracle.analyse_rule(oracle.load_rule(CORPUS / path))["min_s"]
    rows.append([path, why, r["n_positive_atoms"], r["min_s"], o, int(str(o) == r["min_s"])])
write("min_s_314.csv", ["rule", "reason_not_enumerated", "positive_atoms", "min_S_main", "min_S_oracle", "equal"], rows)
out["R3.2"] = {"rules": len(rows), "equal": sum(x[-1] for x in rows), "by_reason": dict(Counter(x[1] for x in rows))}

ex = read("revision/review_checks/min_s_exhaustive.csv")  # written by min_s_exhaustive.py
exc, ex = ex[-1], ex[:-1]
assert {x["rule"] for x in ex} == {x[0] for x in rows} and exc["rule"].endswith("susp_service_tamper.yml")
oc = [r for r in read("revision/semantics/oracle_corpus.csv") if r["path"] == exc["rule"]][0]["oracle_cut"]
out["R3.2"]["exhaustive"] = {"equal": sum(x["equal"] == "1" for x in ex), "subsets": sum(int(x["subsets_evaluated"]) for x in ex),
                             "most_for_one_rule": max(int(x["subsets_evaluated"]) for x in ex), "atoms_max": max(int(x["positive_atoms"]) for x in ex)}
big = []
for x in ex:
    at, k = int(x["positive_atoms"]), int(x["min_S_main"])
    below = sum(comb(at, i) for i in range(k))
    assert int(x["subsets_evaluated"]) == below, x["rule"]  # nothing was cut short
    if below + comb(at, k) > 10 ** 7:
        big.append([x["rule"].rsplit("/", 1)[1], at, k, below, below + comb(at, k)])
assert len(big) == 4
out["R3.2"]["largest"] = big
out["R3.1"] = {"rule": exc["rule"], "atoms": int(exc["positive_atoms"]), "min_S": int(exc["min_S_exhaustive"]), "cut_F_oracle": int(oc)}

# R3.3 -- upper bound from the rules with undecided predicate compatibility
und = [r["path"] for r in read("core/cosat.csv") if r["verdict"].startswith("undecided")]
cuts = Counter(res[p]["cut_f"] for p in und)
n1 = sum(r["cut_f"] == "1" for r in res.values())
n = sum(r["cut_f"] != "" for r in res.values())
up = n1 + sum(v for k, v in cuts.items() if k != "1")
out["R3.3"] = {"undecided": len(und), "cut": dict(cuts), "rules_with_cut_ge2": [p for p in und if res[p]["cut_f"] != "1"],
               "lower": [n1, n], "upper": [up, n]}

# R1.3 -- P2b by mechanism, published 498 rules, backend 1.2.4
names = {"event_missing": "event only", "field_missing": "field only", "mixed:event_missing+field_missing": "field and event"}
mech = defaultdict(lambda: [0, 0, 0, 0])
for r in read("paper1/telemetry/results/stage3b_outcomes.csv"):
    if (r["profile"], r["scope"], r["observed"]) == ("P2b", "paired", "lost"):
        m = mech[names.get(r["loss_mechanism"], "NULL semantics")]
        m[0] += 1
        for i, c in enumerate(("cause_E0", "cause_E1", "cause_E1F"), 1):
            m[i] += not r[c]
mech["field lost, with or without event"] = [a + b for a, b in zip(mech["field only"], mech["field and event"])]
mech["all lost rules"] = [sum(mech[k][i] for k in ("event only", "field only", "field and event", "NULL semantics")) for i in range(4)]
out["R1.3"] = {k: {"rules": v[0], **{lv: [v[i], *clopper_pearson(v[i], v[0])] for i, lv in enumerate(("E0", "E1", "E1+F"), 1)}} for k, v in mech.items()}

# R1.2, R2.3 -- filter-aware and branch-aware predictions; R1.6, R2.5 -- rule-level intervals
if STAGE4:
    pr = {r["pid"]: r for r in read(STAGE4 / "stage4_predictions.csv")}
    obs = [(pr[o["pid"]], o["silenced"] == "1") for o in read(STAGE4 / "stage4_outcomes.csv")
           if pr[o["pid"]]["in_sample"] == "1" and o["fires_before"] == "1"]
    on = lambda *c: lambda p: any(p[x] == "1" for x in c)  # noqa: E731
    PRED = {"cuts": on("pred_cut"), "cuts + null filters": on("pred_cut", "null_filter_hit"), "active branch": on("pred_event_aware"),
            "active branch + null filters": on("pred_event_aware", "null_filter_hit"), "naive (any positive field)": on("pred_naive_positive")}
    conf = {}
    for d in ("D-single", "D-pair", "D-cut", "D-filter", "all"):
        q = [x for x in obs if d in ("all", x[0]["dtype"])]
        conf[d] = {}
        for k, f in PRED.items():
            c = Counter((f(p), s) for p, s in q)
            conf[d][k] = {"tp": c[True, True], "fp": c[True, False], "fn": c[False, True], "tn": c[False, False]}
    miss = Counter(p["path"].rsplit("/", 1)[1] for p, s in obs if s and not PRED["active branch + null filters"](p))
    none = [s for p, s in obs if p["pred_event_aware"] == ""]
    out["R1.2"] = {"no_active_branch_prediction": [len(none), sum(none)], "deletions": len(obs), "confusion": conf, "misses_of_the_last_comparison_by_rule": dict(miss)}
    ci = {}
    for d in ("D-single", "D-pair"):
        g = defaultdict(lambda: [0, 0])
        for p, s in obs:
            if p["dtype"] == d and s:
                g[p["rule_id"]][0] += p["pred_cut"] == "1"
                g[p["rule_id"]][1] += 1
        k, m = zip(*(g[x] for x in sorted(g)))
        full = sum(a == b for a, b in zip(k, m))
        ci[d] = {"k": sum(k), "n": sum(m), "rules": len(k), "bootstrap": cluster_boot(k, m, BOOT, np.random.default_rng(SEED)),
                 "rules_fully_predicted": [full, *clopper_pearson(full, len(k))]}
    out["R1.6"] = ci
else:
    old = json.loads((HERE / "results.json").read_text(encoding="utf-8"))
    out["R1.2"], out["R1.6"] = old["R1.2"], old["R1.6"]
conf, ci = out["R1.2"]["confusion"], out["R1.6"]
miss, none = Counter(out["R1.2"]["misses_of_the_last_comparison_by_rule"]), out["R1.2"]["no_active_branch_prediction"]

# R2.2 -- classical minimum cut over atoms against the cut over fields
rows = []
for p, r in res.items():
    if r["cut_f"] in ("", "0"):
        continue
    doc = [x for x in yaml.safe_load_all((CORPUS / p).read_text(encoding="utf-8")) if isinstance(x, dict) and "detection" in x][0]
    ms = minsets(SigmaRule.from_dict(doc).detection.parsed_condition[0].parse())
    rows.append([p, r["cut_f"], int(bool(frozenset.intersection(*ms)))])  # an atom common to all paths <=> atom cut 1
write("atom_vs_field_cut.csv", ["rule", "cut_F", "atom_cut_is_1"], rows)
t = Counter((x[1] == "1", x[2]) for x in rows)
out["R2.2"] = {"rules": len(rows), "cutF1_atom1": t[True, 1], "cutF1_atom_ge2": t[True, 0], "cutF_ge2_atom1": t[False, 1], "cutF_ge2_atom_ge2": t[False, 0]}

# Section 3.2 -- share of the five leading fields after the null correction
nec = Counter(f for r in res.values() for f in r["necessary_fields"].split("|") if f)
top, total = nec.most_common(5), sum(nec.values())
fixed = total - 13  # the 13 instances removed by the oracle, revision/semantics/README.md, section 5
out["3.2"] = {"top5": top, "before": [sum(v for _, v in top), total], "after": [sum(v for _, v in top), fixed]}
assert (total, fixed) == (5331, 5318)
gone = Counter()
for r in read("revision/semantics/oracle_corpus.csv"):
    if r["positive_absence_fields"]:
        gone.update(set(r["main_necessary"].split("|")) - set(r["oracle_necessary"].split("|")))
assert sum(gone.values()) == 13 and not set(gone) & {f for f, _ in top}, gone
(HERE / "results.json").write_text(json.dumps(out, indent=1, ensure_ascii=False), encoding="utf-8", newline="\n")

# ---- report
x1, xs = out["R3.1"], out["R3.2"]["exhaustive"]
a, b, e = out["R3.2"], out["R3.3"], out["R2.2"]
iv = lambda x: f"{x[0]:.3f}-{x[1]:.3f}"  # noqa: E731
mt = "\n".join(f"| {k} | {v['rules']} | " + " | ".join(f"{v[l][0]}/{v['rules']} = {v[l][0] / v['rules']:.3f} ({iv(v[l][1:])})" for l in ("E0", "E1", "E1+F")) + " |"
               for k, v in out["R1.3"].items())
ct = "\n".join(f"| {d} | {k} | {fr(c['tp'], c['tp'] + c['fn'])} | {c['fp']:,} |" for d in conf for k, c in conf[d].items())
it = "\n".join(f"| {d} | {fr(v['k'], v['n'])} | {v['rules']} | {iv(v['bootstrap'])} | {fr(v['rules_fully_predicted'][0], v['rules'])} ({iv(v['rules_fully_predicted'][1:])}) |"
               for d, v in ci.items())
bg = "\n".join(f"| `{r}` | {x:,} | {k} | {lo:,} | {hi:,} |" for r, x, k, lo, hi in big)
al = conf["all"]
k5, n5 = out["3.2"]["before"]
(HERE / "README.md").write_text(f"""# Recounts made during the revision of computers-4790162

Run `min_s_exhaustive.py`, then `review_checks.py`, which writes this file. They read released tables and the corpus at da9bb07, and run nothing on
telemetry. Two sections aggregate per-event results that are not released (see the docstring). All intervals are 95%.

| Subject | Result |
|---|---|
| excluded rule | it has min\\|S\\| = {x1['min_S']} and cut\\|F\\| = {x1['cut_F_oracle']}; with it the share is {n1 + 1:,}/{n + 1:,} = {100 * (n1 + 1) / (n + 1):.2f}%, unchanged |
| min\\|S\\| | the {a['rules']} rules are now enumerated exhaustively: min\\|S\\| agrees in {xs['equal']} of {a['rules']} |
| undecided compatibility | share with cut\\|F\\| = 1 lies between {100 * n1 / n:.2f}% and {100 * up / n:.2f}% |
| P2b by mechanism | where P2b removed a field, E1 finds {mech['field lost, with or without event'][2]} of {mech['field lost, with or without event'][0]} lost rules and E1+F {mech['field lost, with or without event'][3]} |
| filters and the active branch | recall {al['cuts']['tp'] / (al['cuts']['tp'] + al['cuts']['fn']):.3f} (cuts), {al['cuts + null filters']['tp'] / (al['cuts']['tp'] + al['cuts']['fn']):.3f} (with `null` filters), {al['active branch + null filters']['tp'] / (al['cuts']['tp'] + al['cuts']['fn']):.3f} (with the active branch too) |
| rule-level uncertainty | rule-level intervals for the 90% and 63% recall |
| atoms and fields | {e['cutF1_atom_ge2']} of {n1} rules with cut\\|F\\| = 1 have an atom-level minimum cut of 2 or more |

## The 314 rules

**Why they were not enumerated.** The check had two fixed limits, at most 18 positive atoms and subsets of at most six. They concern **min|S|** only; the
exhaustive check of cut|F| covers all 3670 rules with a defined cut. {a['by_reason']['skip_atoms']} rules have more than 18 atoms (up to {xs['atoms_max']:,}), mostly long value lists, and {a['by_reason']['skip_k']}
need more than six atoms at once. The atom limit guards against 2^n subsets, but that is not the cost of this check: to establish min|S| = k only the subsets
smaller than k have to be examined. The limits were a setting, not a property of the method.

**Now enumerated** (`min_s_exhaustive.py`). For every one of the {a['rules']} rules, all subsets of fewer than k atoms were evaluated and none satisfies the condition, and one subset
of k atoms does. **min|S| agrees in {xs['equal']} of {a['rules']}**; {xs['subsets']:,} subsets in all, at most {xs['most_for_one_rule']:,} for one rule. With the 3442 rules checked before, the
enumeration covers all {n:,} evaluated rules. Per rule: `min_s_exhaustive.csv`.

There is no limit on the number of subsets in the script, and the number evaluated equals the full count of the sizes below k for every rule. If the sizes up to and
**including** k were enumerated, {a['rules'] - len(big)} rules would stay within 10 million subsets and four would not. That last size is not needed for the proof: one satisfying subset of
size k is enough. The four, all of which agree:

| Rule | Atoms | min\\|S\\| = k | Subsets smaller than k (all evaluated) | Subsets up to and including k |
|---|---:|---:|---:|---:|
{bg}

What it shares with the main code is the pySigma parse tree and the definition of an atom, so it tests the algorithm, not the parsing. The separate parser of
`revision/semantics/oracle.py` gives the same min|S| in {a['equal']} of {a['rules']} (`min_s_314.csv`).

## The excluded rule

`{x1['rule'].rsplit('/', 1)[1]}` has {x1['atoms']} positive atoms. The main algorithm stops because it stores every minimal path and there are more than 20,000. Neither
measure needs that list: enumeration gives min|S| = {x1['min_S']}, and the oracle gives cut|F| = {x1['cut_F_oracle']}. With the rule included, {fr(n1 + 1, n + 1)} of the rules have cut|F| = 1, against {fr(n1, n)}.

## The 111 rules with undecided compatibility

Their cuts: {cuts['1']} rules have cut|F| = 1 and {cuts['2']} have cut|F| = 2. Removing infeasible paths can only lower a cut, so at most {cuts['2']} rules can move to 1:

- lower bound {fr(n1, n)}; upper bound {fr(up, n)}.

This covers incompatible predicates only. Implication is a separate question (Section 3.1 of the paper).

## P2b by mechanism (498 rules, backend 1.2.4)

| Lost rules | Rules | E0 (exact interval) | E1 | E1+F |
|---|---:|---:|---:|---:|
{mt}

The first four rows add up to the last. **Sections 3.7 and 5 say that metadata give 0.45 where the event arrives without the required field.** That is not
what 0.45 measures: it is the recall over all {mech['all lost rules'][0]} lost rules. Where a field was lost, metadata find none.

## Filters and the active branch ({out["R1.2"]["deletions"]:,} deletions, 919 rules, backend 2.1.1)

| Deletions | Prediction | Recall | False positives |
|---|---|---:|---:|
{ct}

- *null filters*: the deleted field makes a `field: null` filter true. It is derived from the rule and the deleted field.
- *active branch*: only the paths that the event satisfies are used. **It needs the event itself**, so it is a diagnostic, not a prediction before
  deployment. Its evaluator was corrected after the first run (Supplementary S7), so it must not be called pre-registered.
- For {none[0]} deletions the stored active-branch prediction is empty (it could not be computed); they count as "not predicted", and {none[1]} of them silenced the rule.
- The {sum(miss.values())} remaining misses: {', '.join(f'`{k}` {v}' for k, v in miss.most_common())}.

## Rule-level uncertainty of the cut prediction

| Deletions | Recall | Rules | Cluster bootstrap over rules | Rules with every silenced case predicted (exact interval) |
|---|---:|---:|---:|---:|
{it}

{BOOT:,} resamples, seed {SEED}; only silenced cases enter a recall, so only rules with at least one are counted.

## Cuts over atoms and over fields

| | atom-level minimum cut = 1 | atom-level minimum cut >= 2 |
|---|---:|---:|
| cut\\|F\\| = 1 | {e['cutF1_atom1']} | {e['cutF1_atom_ge2']} |
| cut\\|F\\| >= 2 | {e['cutF_ge2_atom1']} | {e['cutF_ge2_atom_ge2']} |

The classical minimum cut set of the fault tree, taken over atoms, calls {e['cutF1_atom_ge2']} rules ({100 * e['cutF1_atom_ge2'] / n1:.1f}% of the {n1}) robust to any single failure, although the
loss of one field silences them. The zero is by construction: an atom common to all paths makes its field necessary. Per rule: `atom_vs_field_cut.csv`.

## Section 3.2: share of the five leading fields

{100 * k5 / n5:.2f}% ({k5}/{n5}) becomes {100 * k5 / fixed:.2f}% ({k5}/{fixed}) if the 13 positive-`null` instances are removed. None of them is on the five fields.
""", encoding="utf-8", newline="\n")
