"""Three views of the paired sample, the verdict of item 0 and the cause of every status difference.

    python revision/backend21/compare.py --data DIR --results DIR [--estimate DIR]

Reads what run_211.py and analyse.py wrote to the --results folder and writes compare.json there; the released copy is in
revision/backend21/data/. --estimate names the folder of the earlier estimate (the 1.2.4 queries with their negations wrapped by
hand, p1_D1-D3.json), which is not released; without it the key "hand-wrapped vs 2.1.1" is left out.
"""
import csv
import json
import re
import sys
from collections import Counter, defaultdict
from math import comb
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "paper1" / "telemetry"))
import paths  # noqa: E402  (the folders, from the command line)
sys.stdout.reconfigure(encoding="utf-8")
from stage3_backend2 import norm, unwrap_coalesce, wrap_not  # noqa: E402
from stage3_evaluate import OUT as S3, identifiers  # noqa: E402

DATA = paths.RES
ESTIMATE = Path(sys.argv[sys.argv.index("--estimate") + 1]) if "--estimate" in sys.argv else None


def rd(p):
    return list(csv.DictReader(open(p, encoding="utf-8")))


csv.field_size_limit(10 ** 9)
V = {}
for v in ("124", "211"):
    d = DATA / f"analysis_{v}"
    fir = defaultdict(set)
    firp = defaultdict(set)
    for r in rd(d / "p1_firings.csv"):
        fir[r["rule_id"]].add(r["event"])
        if r["paired"] == "1":
            firp[r["rule_id"]].add(r["event"])
    V[v] = {"fir": fir, "firp": firp, "pool": set(fir), "cmp": json.loads((d / "comparison.json").read_text(encoding="utf-8")),
            "out": {(r["rule_id"], r["profile"], r["scope"]): r for r in rd(d / "stage3b_outcomes.csv")},
            "sum": json.loads((d / "stage3b_summary.json").read_text(encoding="utf-8"))}
rules = {"124": {r["id"]: r for r in json.loads((S3 / "rules.json").read_text(encoding="utf-8"))},
         "211": {r["id"]: r for r in json.loads((DATA / "rules_211.json").read_text(encoding="utf-8"))}}
path = {i: r["path"] for i, r in rules["124"].items()}
short = lambda i: path[i].rsplit("/", 1)[1]  # noqa: E731


def mcnemar(a, b):
    n = a + b
    return min(1.0, 2 * sum(comb(n, k) for k in range(min(a, b) + 1)) / 2 ** n) if n else None


MECH = {"field_missing": "field absent only", "mixed:event_missing+field_missing": "field absent and event not collected",
        "event_missing": "event not collected only"}


def measures(v, ids):
    out = {"rules": len(ids), "P1 firings": sum(len(V[v]["firp"][i]) for i in ids)}
    for prof in ("P2", "P2b", "P3"):
        R = [V[v]["out"][i, prof, "paired"] for i in ids]
        lost = [r for r in R if r["observed"] == "lost"]
        out[f"{prof} rules lost"] = f"{len(lost)}/{len(R)}"
        out[f"{prof} firings lost"] = sum(V[v]["cmp"]["per_rule"][i][f"{prof} paired"]["lost"] for i in ids)
        for e in ("E0", "E1") + (("E1F",) if prof == "P2b" else ()):
            out[f"{prof} recall {e}"] = f"{sum(r[e] == 'lost' for r in lost)}/{len(lost)}"
            out[f"{prof} false positives {e}"] = sum(r[e] == "lost" and r["observed"] == "kept" for r in R)
        if prof == "P2b":
            c = Counter(MECH.get(r["loss_mechanism"], "NULL semantics") for r in lost)
            for k in (*MECH.values(), "NULL semantics"):
                out[f"P2b mechanism: {k}"] = c[k]
            cor = [r for r in R if r["E1"] != r["observed"] == r["E1F"]]
            bad = [r for r in R if r["E1"] == r["observed"] != r["E1F"]]
            out["P2b corrected E1 to E1+F"] = len(cor)
            for k in (*MECH.values(), "NULL semantics"):
                out[f"P2b corrected, {k}"] = sum(MECH.get(r["loss_mechanism"], "NULL semantics") == k for r in cor)
            out["P2b new errors"] = len({r["rule_id"] for r in bad} | {r["rule_id"] for r in R if r["E1F"] == "lost" and r["observed"] == "kept"})
            out["P2b McNemar E1 vs E1+F p"] = mcnemar(len(cor), len(bad))
            a = sum(r["E0"] != r["observed"] == r["E1"] for r in R)
            b = sum(r["E0"] == r["observed"] != r["E1"] for r in R)
            out["P2b E0 vs E1 only-one-wrong"] = f"{a}/{b}"
    return out


pp = {v: {i for i, e in V[v]["firp"].items() if e} for v in V}
sub = {i for i in pp["124"] if V["124"]["firp"][i] == V["211"]["firp"][i]}
strict = {i for i in pp["124"] if V["124"]["fir"][i] == V["211"]["fir"][i]}
null = {i for i in pp["124"] if "other" in V["124"]["out"][i, "P2b", "paired"]["loss_mechanism"]}
views = {"i 1.2.4": measures("124", sub), "i 2.1.1": measures("211", sub),
         "i without NULL group 1.2.4": measures("124", sub - null), "i without NULL group 2.1.1": measures("211", sub - null),
         "strict subset 1.2.4": measures("124", strict), "strict subset 2.1.1": measures("211", strict),
         "ii published 498, 1.2.4": measures("124", pp["124"]),
         "ii still firing under 2.1.1": measures("211", pp["124"] & pp["211"]),
         "iii 2.1.1": measures("211", pp["211"])}
CRIT = ("P2b recall E1", "P2b recall E1F", "P2 rules lost", "P2b rules lost", "P3 rules lost",
        *(f"P2b mechanism: {k}" for k in MECH.values()), "P2b corrected E1 to E1+F")
a, b = views["i without NULL group 1.2.4"], views["i without NULL group 2.1.1"]
verdict = {"differences outside the NULL group": {k: [a[k], b[k]] for k in CRIT if a[k] != b[k]},
           "differences with the NULL group": {k: [views["i 1.2.4"][k], views["i 2.1.1"][k]] for k in CRIT
                                                if views["i 1.2.4"][k] != views["i 2.1.1"][k]},
           "rules of the subset whose status or prediction differs": [
               [short(i), p, {k: [V["124"]["out"][i, p, "paired"][k], V["211"]["out"][i, p, "paired"][k]]
                              for k in ("observed", "E0", "E1", "E1F", "loss_mechanism")
                              if V["124"]["out"][i, p, "paired"][k] != V["211"]["out"][i, p, "paired"][k]}]
               for i in sorted(sub, key=short) for p in ("P2", "P2b", "P3")
               if any(V["124"]["out"][i, p, "paired"][k] != V["211"]["out"][i, p, "paired"][k]
                      for k in ("observed", "E0", "E1", "E1F", "loss_mechanism"))],
           "new errors": {k: v["P2b new errors"] for k, v in views.items()}}


# ---- cause of a difference, from the two query texts
def cause(i):
    q1, q2 = (rules[v][i]["queries"] for v in ("124", "211"))
    res = {"status": [rules["124"][i]["status"], rules["211"][i]["status"]],
           "eval_error_1.2.4": (rules["124"][i].get("eval_errors") or [None])[0]}
    for conv in sorted(set(q1) | set(q2)):
        a, b = q1.get(conv, {}).get("sql"), q2.get(conv, {}).get("sql")
        if not a or not b:
            res[conv] = f"converted only under {'2.1.1' if b else '1.2.4' if a else 'neither'}"
            continue
        u = unwrap_coalesce(b)
        if norm(a) == norm(u) or norm(wrap_not(a)) == norm(b):
            res[conv] = "identical text" if a == b else "only the wrapping of NOT"
            continue
        ida, idb = (Counter(n for _, _, n in identifiers(x)) for x in (a, u))
        res[conv] = {"identifiers_only_1.2.4": dict(ida - idb), "identifiers_only_2.1.1": dict(idb - ida),
                     "boolean": bool(re.search(r"=(true|false)\b", a)), "1.2.4": a[:1500], "2.1.1": b[:1500]}
    return res


changed = {}
for i in sorted(set(V["124"]["fir"]) | set(V["211"]["fir"]), key=short):
    f1, f2 = V["124"]["fir"][i], V["211"]["fir"][i]
    p1, p2 = V["124"]["firp"][i], V["211"]["firp"][i]
    st = {k: [(V[v]["out"].get((i, *k.split())) or {}).get("observed", "not in pool") for v in ("124", "211")]
          for k in ("P2 paired", "P2b paired", "P3 paired", "P3 all")}
    st = {k: x for k, x in st.items() if x[0] != x[1]}
    lost = {k: [(V[v]["cmp"]["per_rule"].get(i, {}).get(k) or {}).get("lost", 0) for v in ("124", "211")]
            for k in ("P2 paired", "P2b paired", "P3 paired", "P3 all")}
    lost = {k: x for k, x in lost.items() if x[0] != x[1]}
    if f1 != f2 or st or lost:
        changed[path[i]] = {"P1 firings": [len(f1), len(f2)], "gained": len(f2 - f1), "lost": len(f1 - f2),
                            "P1 firings paired": [len(p1), len(p2)], "paired gained": len(p2 - p1), "paired lost": len(p1 - p2),
                            "status": st, "lost firings": lost, "cause": cause(i)}
res = {"sizes": {"published paired": len(pp["124"]), "comparable subset": len(sub), "strict subset": len(strict),
                 "2.1.1 paired": len(pp["211"]), "left": sorted(map(short, pp["124"] - pp["211"])),
                 "entered": sorted(map(short, pp["211"] - pp["124"])), "NULL group": sorted(map(short, null)),
                 "NULL group in subset": len(null & sub)},
       "pool": {v: [len(V[v]["pool"]), sum(map(len, V[v]["fir"].values()))] for v in V},
       "only 2.1.1": sorted(map(short, V["211"]["pool"] - V["124"]["pool"])),
       "only 1.2.4": sorted(map(short, V["124"]["pool"] - V["211"]["pool"])),
       "verdict": verdict, "views": views, "changed": changed}
est = defaultdict(int)
for ds in ("D1", "D2", "D3") if ESTIMATE else ():
    for p, r in json.loads((ESTIMATE / f"p1_{ds}.json").read_text(encoding="utf-8"))["rules"].items():
        est[p] += r["wrapped"]
ix = {p: i for i, p in path.items()}
if ESTIMATE:
    res["hand-wrapped vs 2.1.1"] = {p: [est.get(p, 0), len(V["211"]["fir"].get(ix[p], ()))] for p in sorted(set(est) | {path[i] for i in V["211"]["fir"]})
                                    if est.get(p, 0) != len(V["211"]["fir"].get(ix[p], ()))}
o = {}
for v in V:
    o[v] = {k: {"measures": {e: V[v]["sum"]["measures"][k][e]["all"] for e in ("E0", "E1")},
                "causes E1": V[v]["sum"]["error_causes"][f"{k} E1"]["by_cause"],
                **{x: V[v]["cmp"]["summary"][k][x] for x in ("pool", "rules_lost", "firings_base", "firings_lost", "rules_with_gains", "firings_gained", "causes")}}
            for k in ("P3 all", "P3 paired")}
    o[v]["P2b E1F causes"] = V[v]["sum"]["error_causes"]["P2b paired E1F"]["by_cause"]
    o[v]["P2b causes of lost firings"] = V[v]["cmp"]["summary"]["P2b paired"]["causes"]
    o[v]["P2b mcnemar (pipeline)"] = V[v]["sum"]["measures"]["P2b paired"]["mcnemar_E1_vs_E1F"]
    o[v]["prediction firing level"] = {k: x for k, x in V[v]["cmp"]["summary"]["prediction P2b paired, firing level"].items() if k not in ("disagreements",)}
res["other"] = o
res["rules firing without a profile"] = len({r["rule_id"] for r in rd(DATA / "raw_firings_211.csv") if r["table_kind"] == "main"} | V["211"]["pool"])
t = {v: {r["rule_id"]: (r["L"], r["P"]) for r in rd(DATA / f"analysis_{v}" / "stage3b_rule_types.csv")} for v in V}
res["rules with a different L or P"] = sorted(short(i) for i in set(t["124"]) & set(t["211"]) if t["124"][i] != t["211"][i])
(DATA / "compare.json").write_text(json.dumps(res, indent=1, ensure_ascii=False), encoding="utf-8")
show = {k: v for k, v in res.items() if k not in ("changed", "views")}
print(json.dumps(show, indent=1, ensure_ascii=False))
keys = list(dict.fromkeys(k for v in views.values() for k in v))
print("\n" + " | ".join(["", *views]))
for k in keys:
    print(" | ".join([k, *(str(v[k]) for v in views.values())]))
print()
for p, c in changed.items():
    print(p.rsplit("/", 1)[1], {k: v for k, v in c.items() if k != "cause"}, {k: (v if isinstance(v, (str, list)) or v is None else {x: v[x] for x in list(v)[:3]}) for k, v in c["cause"].items()})
