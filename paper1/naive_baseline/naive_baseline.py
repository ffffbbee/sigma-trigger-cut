"""Naive baselines for the Stage 3 P2b prediction matrix (same universe as stage3_analyse.prediction).

cut   : Paper 1's prediction (stage3_analyse.predicted): every field of some minimum cut absent.
nec   : a necessary field (in every set of M(r)) is removed by the profile.
pos   : a removed field occurs in any set of M(r) (any positive path).
any   : a removed field is named anywhere in the rule's detection, filters included.
"""
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

REPO = Path(sys.argv[1])
sys.path.insert(0, str(REPO / "paper1" / "telemetry"))
sys.path.insert(0, str(REPO / "core"))
import yaml  # noqa: E402
import stage3_analyse as S  # noqa: E402


def detection_fields(path):
    doc = yaml.safe_load((S.CORPUS / path).read_text(encoding="utf-8"))
    out = set()

    def walk(x):
        if isinstance(x, dict):
            for k, v in x.items():
                out.add(str(k).split("|")[0])
        elif isinstance(x, list):
            for y in x:
                walk(y)
    for k, v in doc["detection"].items():
        if k in ("condition", "timeframe"):
            continue
        walk(v)
    return out


def main():
    D = S.Data()
    evaluated = [rid for rid, r in D.rules.items() if r["status"] == "evaluated"]
    pool = sorted(rid for rid in evaluated if any(D.fire(rid, ds, "P1") for ds in S.DATASETS))
    cuts, fsets, anyf = {}, {}, {}
    for rid in pool:
        fs = S.rule_fieldsets(D.rules[rid]["path"])
        fsets[rid] = fs
        cut = D.p1[rid]["cut_f"]
        cuts[rid] = S.min_cuts(fs, int(cut)) if cut not in ("", "0") else []
        anyf[rid] = detection_fields(D.rules[rid]["path"])

    prof, base, scope = "P2b", "P1", "paired"
    cm = defaultdict(Counter)
    rules_cm = defaultdict(lambda: defaultdict(set))
    differ = defaultdict(Counter)   # rule -> (cut,naive_any,obs) counts
    excluded = 0
    cut_vs_nec = defaultdict(Counter)
    for rid in pool:
        fs = fsets[rid]
        nec = set.intersection(*map(set, fs)) if fs else set()
        pos = set().union(*fs) if fs else set()
        for ds in S.DATASETS:
            if ds == "D1":
                continue
            b = {r for r in D.fire(rid, ds, base) if D.in_scope(ds, scope, r)}
            x = D.fire(rid, ds, prof)
            m = D.mem[ds][prof]
            for r in b:
                if m[r - 1] != 1:
                    continue
                d = set(D.removed(ds, prof, r)) - set(D.removed(ds, base, r))
                if not d:
                    continue
                obs = r not in x
                if obs and D.null_negation(rid, ds, prof, r, d):
                    excluded += 1
                    continue
                preds = {"cut": S.predicted(cuts[rid], d, prof),
                         "nec": bool(nec & d),
                         "pos": bool(pos & d),
                         "any": bool(anyf[rid] & d)}
                for k, p in preds.items():
                    cm[k][(p, obs)] += 1
                    rules_cm[k][(p, obs)].add(rid)
                if preds["cut"] != preds["any"] or preds["cut"] != preds["pos"]:
                    differ[rid][(preds["cut"], preds["pos"], preds["any"], obs)] += 1
                if preds["cut"] != preds["nec"]:
                    cut_vs_nec[rid][(tuple(sorted(d)), tuple(sorted(tuple(sorted(c)) for c in cuts[rid])),
                                     preds["cut"], preds["nec"], obs)] += 1

    res = {"excluded_null_negation": excluded, "predictors": {}}
    for k, c in cm.items():
        tp, fp, fn, tn = c[(True, True)], c[(True, False)], c[(False, True)], c[(False, False)]
        res["predictors"][k] = {
            "tp": tp, "fp": fp, "fn": fn, "tn": tn, "n": tp + fp + fn + tn,
            "precision": round(tp / (tp + fp), 4) if tp + fp else None,
            "recall": round(tp / (tp + fn), 4) if tp + fn else None,
            "accuracy": round((tp + tn) / (tp + fp + fn + tn), 4),
            "rules": {f"{'pred' if p else 'nopred'}_{'lost' if o else 'kept'}": len(v)
                      for (p, o), v in sorted(rules_cm[k].items())}}
    res["rules_where_cut_differs_from_naive"] = [
        {"path": D.rules[rid]["path"], "cut_f": D.p1[rid]["cut_f"],
         "necessary": D.p1[rid]["necessary_fields"],
         "firings": {f"cut={a} pos={b} any={c} lost={o}": n for (a, b, c, o), n in v.items()}}
        for rid, v in sorted(differ.items(), key=lambda kv: D.rules[kv[0]]["path"])]
    res["rules_where_cut_differs_from_necessary"] = [
        {"path": D.rules[rid]["path"], "cut_f": D.p1[rid]["cut_f"],
         "cases": [{"removed": list(k[0]), "min_cuts": [list(c) for c in k[1]], "cut": k[2],
                    "nec": k[3], "lost": k[4], "firings": n} for k, n in v.items()]}
        for rid, v in sorted(cut_vs_nec.items(), key=lambda kv: D.rules[kv[0]]["path"])]
    print(json.dumps(res, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
