"""Sections 4-6 of README.md: the oracle against the main measurement.

Main side: `necessary_fields` and `cut_f` from core/results.csv; the family of minimum cuts
is not stored there, so it is rebuilt from the main code's own antichain (core/minsupport
.minsets on pySigma 1.5.0) as every field set of size cut_f that meets every minimal set,
the definition telemetry/stage3_analyse.min_cuts uses (copied below, three lines).
Oracle side: revision/semantics/oracle.py, which shares only the YAML loader.

Writes revision/semantics/compare.json (sections 4-6, and the whole-corpus run) and
revision/semantics/oracle_corpus.csv (one row per rule: both measures and whether the
families agree). Run with core/requirements.txt (pySigma 1.5.0) and the corpus checkout:

    python revision/semantics/compare.py [--seed 20261218]
"""
from __future__ import annotations

import argparse
import csv
import itertools
import json
import random
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CORPUS = ROOT / "corpus" / "sigma-corpus"
HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path[:0] = [str(HERE), str(ROOT / "core")]

from oracle import analyse_rule, load_rule  # noqa: E402
from minsupport import minsets  # noqa: E402  (main side only)
from sigma.collection import SigmaCollection  # noqa: E402

EIGHT = [
    "rules/web/webserver_generic/web_webshell_regeorg.yml",
    "rules/windows/create_remote_thread/create_remote_thread_win_hktl_cactustorch.yml",
    "rules/cloud/aws/cloudtrail/aws_cloudtrail_bucket_deleted.yml",
    "rules/cloud/aws/cloudtrail/aws_cloudtrail_guardduty_detector_deleted_or_updated.yml",
    "rules/cloud/aws/cloudtrail/aws_cloudtrail_ssm_malicious_usage.yml",
    "rules/cloud/aws/cloudtrail/aws_cloudtrail_vpc_flow_logs_deleted.yml",
    "rules/cloud/azure/signin_logs/azure_ad_risky_sign_ins_with_singlefactorauth_from_unknown_devices.yml",
    "rules-threat-hunting/windows/image_load/image_load_win_signed_dll_no_metadata.yml",
]


def min_cuts(fsets, cut):  # = telemetry/stage3_analyse.min_cuts
    if not cut or any(not f for f in fsets):
        return []
    universe = sorted(set().union(*fsets))
    return [frozenset(c) for c in itertools.combinations(universe, cut)
            if all(set(c) & f for f in fsets)]


def main_side(path, row):
    text = (CORPUS / path).read_text(encoding="utf-8")
    cut = int(row["cut_f"]) if row["cut_f"] not in ("", None) else None
    try:
        root = SigmaCollection.from_yaml(text).rules[0].detection.parsed_condition[0].parse()
        fsets = [frozenset(f for f, _ in s if f is not None) for s in minsets(root)]
        fam = sorted(sorted(c) for c in min_cuts(fsets, cut)) if cut else []
    except Exception as e:  # noqa: BLE001  antichain over the cap: results.csv has no cut either
        fam = None
        cut = cut if cut is not None else f"error: {type(e).__name__}"
    return {"cut": cut, "family": fam,
            "necessary": sorted(x for x in row["necessary_fields"].split("|") if x)}


def fam_key(f):
    return None if f is None else sorted(sorted(s) for s in f)


def stats(nec_by_rule, cut_by_rule):
    inst = Counter(f for fs in nec_by_rule.values() for f in fs)
    n = sum(inst.values())
    return {"distinct_necessary_fields": len(inst), "rule_field_instances": n,
            "hhi": round(sum((c / n) ** 2 for c in inst.values()), 6),
            "rules_with_necessary_field": sum(1 for fs in nec_by_rule.values() if fs),
            "cut_distribution": dict(sorted(Counter(str(c) for c in cut_by_rule.values()).items()))}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=20261218)
    a = ap.parse_args()
    rows = {r["path"]: r for r in csv.DictReader(open(ROOT / "core" / "results.csv", encoding="utf-8"))}

    # whole corpus, both sides
    per = {}
    for path, row in rows.items():
        o = analyse_rule(load_rule(CORPUS / path))
        m = main_side(path, row)
        per[path] = (m, o)
    out_rows = []
    for path, (m, o) in per.items():
        o_cut = o["cut"] if o["cut"] is not None else 0
        out_rows.append({"path": path, "main_cut": m["cut"], "oracle_cut": o["cut"] if o["cut"] is not None else "",
                         "oracle_reason": o["reason"] or "", "main_necessary": "|".join(m["necessary"]),
                         "oracle_necessary": "|".join(o["necessary"]),
                         "main_family": json.dumps(m["family"]), "oracle_family": json.dumps(fam_key(o["family"]) or []),
                         "family_equal": int((m["family"] or []) == (fam_key(o["family"]) or []) and m["cut"] == o_cut),
                         "positive_absence_fields": "|".join(o["positive_absence_fields"]),
                         "suppression_fields": "|".join(o["suppression_fields"])})
    with open(HERE / "oracle_corpus.csv", "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(out_rows[0]), lineterminator="\n", quoting=csv.QUOTE_ALL)
        w.writeheader()
        w.writerows(out_rows)

    res = {}
    # section 4: the eight rules and the other rules with positive absence atoms
    absent_rules = sorted(p for p, (m, o) in per.items() if o["positive_absence_fields"])
    sec4 = {}
    for path in EIGHT + [p for p in absent_rules if p not in EIGHT]:
        m, o = per[path]
        mf, of = m["family"], fam_key(o["family"]) or []
        sec4[path] = {"in_task_list": path in EIGHT,
                      "positive_absence_fields": o["positive_absence_fields"],
                      "main": {"cut": m["cut"], "necessary": m["necessary"], "family": mf},
                      "oracle": {"cut": o["cut"], "reason": o["reason"], "necessary": o["necessary"], "family": of},
                      "family_changed": mf != of, "left_family": [s for s in mf if s not in of],
                      "entered_family": [s for s in of if s not in mf]}
    res["section4"] = sec4
    res["rules_with_positive_absence_atoms"] = absent_rules

    # section 5: before / after with corrected necessary fields for the rules whose
    # necessary fields the oracle changes (all of them carry positive absence atoms)
    nec_before = {p: per[p][0]["necessary"] for p in per}
    cut_before = {p: per[p][0]["cut"] for p in per}
    changed = sorted(p for p in per if per[p][1]["reason"] is None and per[p][0]["necessary"] != per[p][1]["necessary"]
                     and per[p][1]["positive_absence_fields"])
    nec_after = dict(nec_before)
    cut_after = dict(cut_before)
    for p in changed:
        nec_after[p] = per[p][1]["necessary"]
    for p in absent_rules:
        o = per[p][1]
        cut_after[p] = o["cut"] if o["cut"] is not None else 0
    before, after = stats(nec_before, cut_before), stats(nec_after, cut_after)
    gone = sorted(set(f for fs in nec_before.values() for f in fs) - set(f for fs in nec_after.values() for f in fs))
    res["section5"] = {"corrected_rules": changed, "before": before, "after": after, "fields_gone": gone}

    # undefined cuts: main cut 0, broken down by the oracle's reason
    und = Counter(per[p][1]["reason"] or f"defined:{per[p][1]['cut']}" for p in per if per[p][0]["cut"] in (0, None))
    res["undefined_cuts_by_oracle_reason"] = dict(und)
    res["oracle_reasons_corpus"] = dict(Counter(o["reason"] or "defined" for _, o in per.values()))

    # whole-corpus agreement, outside the rules with absence atoms
    def has_absence(o):
        return bool(o["positive_absence_fields"] or o["suppression_fields"])
    ordinary = [p for p in per if not has_absence(per[p][1])]
    eq = {r["path"]: r["family_equal"] for r in out_rows}
    mism = [p for p in ordinary if not eq[p]]
    res["corpus_ordinary"] = {"rules": len(ordinary), "family_mismatches": len(mism), "examples": mism[:20]}

    # section 6: 100 rules with a defined cut and no absence atoms
    pool = sorted(p for p in ordinary if isinstance(per[p][0]["cut"], int) and per[p][0]["cut"] >= 1)
    sample = sorted(random.Random(a.seed).sample(pool, 100))
    s_mism = []
    for p in sample:
        m, o = per[p]
        if m["family"] != (fam_key(o["family"]) or []) or m["cut"] != o["cut"]:
            s_mism.append({"path": p, "main": m, "oracle": {k: o[k] for k in ("cut", "family", "reason")}})
    res["section6"] = {"seed": a.seed, "pool": len(pool), "sample": sample, "mismatches": s_mism}
    (HERE / "compare.json").write_text(json.dumps(res, indent=1, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({k: v for k, v in res.items() if k not in ("section6",)}, indent=1, ensure_ascii=False)[:20000])
    print("section 6:", res["section6"]["pool"], "pool;", len(s_mism), "mismatches")


if __name__ == "__main__":
    sys.exit(main())
