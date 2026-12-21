"""Stage 1 addendum: the numbers behind the author's decisions of 2026-11-06 for Stages 2-3.

1. Runs holding both Sysmon and Security, where P1 -> P2 is compared. A run is the smallest
   unit of one simulation in each dataset: D1 an .evtx file (its folders are ATT&CK
   tactics, not runs), D2 a dataset archive, D3 the directory of a dataset (technique or
   scenario folder).
2. Fields of Sysmon 1 with no counterpart in Security 4688 after the field mapping of
   pySigma-pipeline-windows' windows_audit_pipeline (cause `no_4688_equivalent`).
3. Which files carry the volume of Sysmon 10 and Security 4663.

    python paper1/telemetry/stage1_addendum.py      # after stage1_datasets.py D1 D2 D3

Writes telemetry/results/stage1_addendum.json.
"""

from __future__ import annotations

import collections
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import paths  # noqa: E402  (the folders, from the command line)
NORM = paths.EXT / "normalized"
RES = paths.RES
SYS, SEC = "Microsoft-Windows-Sysmon/Operational", "Security"

# windows_audit_pipeline, pySigma-pipeline-windows 2.0.1: the one field mapping applied to
# rules whose log source becomes service: security (process_creation -> EventID 4688).
# `Details` -> `NewValue` is in the same mapping but concerns registry events, not 4688.
AUDIT_MAPPING = {"Image": "NewProcessName", "ParentImage": "ParentProcessName",
                 "Details": "NewValue", "LogonId": "SubjectLogonId"}


def events(d: str):
    with (NORM / f"{d}.jsonl").open(encoding="utf-8") as fh:
        for ln in fh:
            yield json.loads(ln)


def run_of(d: str, f: str) -> str:
    if d == "D3":
        return f.rsplit("/", 1)[0]
    if d == "D2":
        return f.split(":", 1)[0]
    return f


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    out = {}

    # 1 and 3 and 2 in one pass per dataset
    runs, top = {}, {"Sysmon 10": collections.Counter(), "Security 4663": collections.Counter()}
    f4688, f1 = collections.Counter(), collections.Counter()
    n4688, n1 = collections.Counter(), collections.Counter()
    for d in ("D1", "D2", "D3"):
        ch = collections.defaultdict(collections.Counter)
        for r in events(d):
            ch[run_of(d, r["file"])][r["channel"]] += 1
            key = (r["channel"], r["event_id"])
            f = r["file"].split(":", 1)[0] if d == "D2" else r["file"]
            if key == (SYS, 10):
                top["Sysmon 10"][(d, f)] += 1
            elif key == (SEC, 4663):
                top["Security 4663"][(d, f)] += 1
            elif key == (SEC, 4688):
                n4688[d] += 1
                f4688.update(list(r["fields"]))
            elif key == (SYS, 1):
                n1[d] += 1
                f1.update(list(r["fields"]))
        both = {k: v for k, v in ch.items() if v[SYS] and v[SEC]}
        runs[d] = {
            "runs": len(ch), "runs_with_sysmon_and_security": len(both),
            "events_all": sum(sum(v.values()) for v in ch.values()),
            "events_in_both_runs": sum(sum(v.values()) for v in both.values()),
            "sysmon_events_in_both_runs": sum(v[SYS] for v in both.values()),
            "security_events_in_both_runs": sum(v[SEC] for v in both.values()),
            "runs_sysmon_only": sum(1 for v in ch.values() if v[SYS] and not v[SEC]),
            "runs_security_only": sum(1 for v in ch.values() if v[SEC] and not v[SYS]),
            "runs_neither": sum(1 for v in ch.values() if not v[SYS] and not v[SEC]),
            "both_runs": sorted(both)}
    out["runs"] = runs

    no_eq = sorted(k for k in f1 if AUDIT_MAPPING.get(k, k) not in f4688)
    out["no_4688_equivalent"] = {
        "pipeline": "pySigma-pipeline-windows 2.0.1, windows_audit_pipeline(), with pySigma 1.5.0",
        "pipeline_mapping": AUDIT_MAPPING,
        "sysmon1_events": dict(n1), "event4688_events": dict(n4688),
        "sysmon1_fields_seen": sorted(f1), "event4688_fields_seen": sorted(f4688),
        "sysmon1_fields_without_4688_counterpart": no_eq,
        "same_name_different_meaning": {
            "ProcessId": "Sysmon 1: the new process; 4688: the creator (parent) process, "
                         "and in hexadecimal. The pipeline leaves the name unmapped."},
        # The author's decision of 2026-11-06: a field present in 4688 under the same name
        # but with another meaning counts as having no 4688 equivalent too.
        "no_4688_equivalent_final": sorted(set(no_eq) | {"ProcessId"}),
        # The author's decision of 2026-11-06: fields that reach 4688 under the same name or
        # through the pipeline's mapping but mean something else there. ProcessId is in
        # no_4688_equivalent; LogonId keeps the pipeline's mapping and is only flagged.
        "mapped_different_meaning": {
            "ProcessId": {"4688_field": "ProcessId", "treatment": "no_4688_equivalent",
                          "why": "Sysmon 1: the new process, decimal; 4688: the creator "
                                 "process, hexadecimal"},
            "LogonId": {"4688_field": "SubjectLogonId", "treatment": "pipeline mapping kept",
                        "why": "Sysmon 1: the new process's logon session; 4688 "
                               "SubjectLogonId: the creator's (the new process's is "
                               "TargetLogonId); they differ when a process starts under "
                               "another account"}}}

    out["volume"] = {}
    for k, c in top.items():
        t = sum(c.values())
        out["volume"][k] = {
            "events": t,
            "by_dataset": dict(collections.Counter({d: n for (d, _f), n in c.items()} and
                                                   {d: sum(n for (dd, _f), n in c.items() if dd == d)
                                                    for d in {dd for dd, _f in c}})),
            "files": len(c),
            "top_share": {str(n): round(sum(v for _, v in c.most_common(n)) / t, 4)
                          for n in (1, 3, 5, 10)},
            "top10": [{"dataset": d, "file": f, "events": n, "share": round(n / t, 4)}
                      for (d, f), n in c.most_common(10)]}

    (RES / "stage1_addendum.json").write_text(json.dumps(out, ensure_ascii=False, indent=1),
                                              encoding="utf-8")
    for d, v in runs.items():
        print(f"{d}: runs {v['runs']}, with Sysmon+Security {v['runs_with_sysmon_and_security']}, "
              f"events {v['events_in_both_runs']} of {v['events_all']}")
    print("no_4688_equivalent:", out["no_4688_equivalent"]["no_4688_equivalent_final"])
    for k, v in out["volume"].items():
        print(k, v["events"], v["by_dataset"], v["top_share"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
