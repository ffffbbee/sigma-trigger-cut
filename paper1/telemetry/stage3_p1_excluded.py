"""Stage 3 addendum: the rules that fire on the source data but on nothing under P1.

`stage3_operability.json` records only their number (`fired_without_profile_but_not_under_P1`).
This script lists them and says why P1 silences each one. Nothing is re-evaluated: firings come
from stage3_evaluate.py, and the reason an event is dropped from stage2_profiles.Evaluator.view(),
which is asserted to agree with the membership file on every event looked at.

Per rule:
- `channel`: the channel of its firing events on the source data;
- `mechanism`: `event_dropped` if P1 drops every firing event, `field_removed` if P1 keeps every
  one but removes a field on it (`DnsLookup=False`) and the rule no longer selects the row,
  `mixed` otherwise;
- `reasons`: the reason per firing event, with counts;
- `types`: each firing (channel, EventID), with how many events of that type D1-D3 hold and how
  many of them P1 keeps. A type with kept > 0 is a type P1 collects, at least in part.

Reads what stage3_analyse.py reads, plus data/external/normalized/D*.jsonl.
Writes telemetry/results/stage3_p1_excluded.{csv,json}.

    python paper1/telemetry/stage3_p1_excluded.py
"""
from __future__ import annotations

import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import paths  # noqa: E402  (the folders, from the command line)
from stage2_profiles import NORM, Evaluator  # noqa: E402
from stage3_analyse import DATASETS, RES, Data, logsource  # noqa: E402

SHORT = {"Microsoft-Windows-Sysmon/Operational": "Sysmon"}


def fmt(c):
    return "; ".join(f"{k}: {v}" for k, v in sorted(c.items(), key=lambda kv: (-kv[1], kv[0])))


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    D = Data()
    evaluated = [r for r, x in D.rules.items() if x["status"] == "evaluated"]
    pool = {r for r in evaluated if any(D.fire(r, ds, "P1") for ds in DATASETS)}
    rules = [r for r in evaluated if r not in pool and D.firings.get(r)]

    # firing rows on the source data (the unfiltered tables only)
    rows_of = {r: {(ds, i) for conv in D.firings[r].values() for ds, kinds in conv.items()
                   for i in kinds.get("main", ())} for r in rules}
    assert all(rows_of.values()), "a rule fires only on a field-filtered copy"
    need = defaultdict(set)
    for s in rows_of.values():
        for ds, i in s:
            need[ds].add(i)

    # events of each type in D1-D3, and how many P1 keeps
    total, kept_n = Counter(), Counter()
    for ds in DATASETS:
        R = D.rows[ds]
        for c, e, k in zip(R["channel"], R["eid"], D.mem[ds]["P1"]):
            t = (R["channels"][c], e)
            total[t] += 1
            kept_n[t] += k == 1

    ev = Evaluator()
    why = {}
    for ds in DATASETS:
        with (NORM / f"{ds}.jsonl").open(encoding="utf-8") as fh:
            for i, line in enumerate(fh, 1):
                if i not in need[ds]:
                    continue
                r = json.loads(line)
                keep, reason, removed = ev.view(ds, r, "P1", Counter())
                assert keep == (D.mem[ds]["P1"][i - 1] == 1), (ds, i)
                why[ds, i] = (keep, reason, tuple(removed), (r["channel"], r["event_id"]))

    recs = []
    for rid in rules:
        reasons, types, null_neg = Counter(), Counter(), 0
        kept = 0
        for key in rows_of[rid]:
            keep, reason, removed, t = why[key]
            types[t] += 1
            if keep:
                kept += 1
                assert removed, f"{rid} {key}: kept, no field removed, yet no firing under P1"
                reasons["field removed: " + ", ".join(removed)] += 1
                null_neg += D.null_negation(rid, key[0], "P1", key[1], removed)
            else:
                reasons[reason] += 1
        n = len(rows_of[rid])
        chans = {SHORT.get(c, c) for c, _ in types}
        assert len(chans) == 1, rid
        recs.append({
            "rule_id": rid, "path": D.rules[rid]["path"], "logsource": logsource(D.rules[rid]),
            "channel": chans.pop(),
            "mechanism": ("event_dropped" if kept == 0 else
                          "field_removed" if kept == n else "mixed"),
            "firing_events": n, "firing_events_kept_by_P1": kept,
            "null_negation_events": null_neg,
            "reasons": fmt(reasons),
            "types": fmt({f"{SHORT.get(c, c)} {e}": v for (c, e), v in types.items()}),
            "types_kept_of_total": "; ".join(
                f"{SHORT.get(c, c)} {e}: {kept_n[c, e]} of {total[c, e]}" for c, e in sorted(types)),
            "any_type_collected_by_P1": int(any(kept_n[t] for t in types)),
            "_reasons": reasons, "_types": types})
    recs.sort(key=lambda x: (x["channel"], x["logsource"], x["path"]))

    out = {"pool_P1": len(pool), "fired_without_profile_but_not_under_P1": len(recs),
           "fired_without_profile": len(pool) + len(recs),
           "share_lost_by_P1": round(len(recs) / (len(pool) + len(recs)), 4),
           "channels": {}}
    for ch in sorted({r["channel"] for r in recs}):
        rs = [r for r in recs if r["channel"] == ch]
        ts = {t for r in rs for t in r["_types"]}
        out["channels"][ch] = {
            "rules": len(rs),
            "by_mechanism": dict(Counter(r["mechanism"] for r in rs)),
            "rules_firing_on_a_type_P1_keeps_elsewhere":
                sum(r["any_type_collected_by_P1"] for r in rs),
            "rules_by_set_of_reasons": dict(Counter(
                " + ".join(sorted(r["_reasons"])) for r in rs).most_common()),
            "rules_by_type": dict(sorted(Counter(
                t[1] for r in rs for t in r["_types"]).items())),
            "type_events_kept_of_total": {str(e): [kept_n[c, e], total[c, e]]
                                          for c, e in sorted(ts)},
            "null_negation_events": sum(r["null_negation_events"] for r in rs)}
    out["note"] = "rules_by_type counts a rule once per EventID it fires on, so it can exceed rules"
    (RES / "stage3_p1_excluded.json").write_text(
        json.dumps(out, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")
    cols = [k for k in recs[0] if not k.startswith("_")]
    with (RES / "stage3_p1_excluded.csv").open("w", encoding="utf-8", newline="") as fh:
        # Every field quoted: several columns list values separated by "; " (review of computers-4790162).
        w = csv.DictWriter(fh, cols, extrasaction="ignore", lineterminator="\n", quoting=csv.QUOTE_ALL)
        w.writeheader()
        w.writerows(recs)
    print(json.dumps(out, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
