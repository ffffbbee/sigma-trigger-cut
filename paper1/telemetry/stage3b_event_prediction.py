"""Stage 3b: predicting rule loss from event availability (E0 vs E1).

Unit: one rule in one profile. Two mechanisms of
loss are kept apart: the profile collects no event the rule could fire on (event missing), or the
event arrives without a field the rule needs (field missing).

Steps (run in this order; each refuses to run if its inputs are missing):

    types     static (channel, EventID) table of every profile, from the profile sources only
              -> telemetry/results/stage3b_profile_types.csv
              L(r) from the pipelines, P(r) from Paper 1's minimal paths M(r)
              -> telemetry/results/stage3b_rule_types.csv
    predict   E0, E1 and (P2b) E1+F for every (rule, profile, scope); reads no outcome
              -> telemetry/results/stage3b_predictions.csv, its SHA-256 in
                 data/external/stage3b/predictions.sha256
    evaluate  observed outcomes from the Stage 3 firings (stage3_analyse.compare), measures,
              E0/E1 differences, one cause per error, consistency checks 7.1 and 7.2
              -> telemetry/results/stage3b_outcomes.csv, stage3b_summary.json

Environment: .venv-telemetry (Python 3.13.15, pySigma 1.5.0, pySigma-backend-sqlite 1.2.4,
pysigma-pipeline-sysmon 2.0.0, pysigma-pipeline-windows 2.0.1), the Stage 3 environment.
Nothing in core/, paper1/ or the Stage 3 / Stage 4 results is written.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import itertools
import json
import re
import sqlite3
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import paths  # noqa: E402  (the folders, from the command line)

RES = paths.RES
EXT = paths.EXT
S3 = EXT / "stage3"
OUT = EXT / "stage3b"
CORPUS = paths.CORPUS

F_PROFILE_TYPES = RES / "stage3b_profile_types.csv"
F_RULE_TYPES = RES / "stage3b_rule_types.csv"
F_PRED = RES / "stage3b_predictions.csv"
F_PRED_SHA = OUT / "predictions.sha256"
F_OUTCOMES = RES / "stage3b_outcomes.csv"
F_SUMMARY = RES / "stage3b_summary.json"

SEC = "Security"
SYSMON = "Microsoft-Windows-Sysmon/Operational"
PS_OP = "Microsoft-Windows-PowerShell/Operational"
PS_CLASSIC = "Windows PowerShell"
PS_CORE = "PowerShellCore/Operational"
ANY = "*"
PROFILES_TABLE = ("P1", "P2", "P2b", "P3")
# (profile, scope) evaluated; scope `paired` = 498-rule pool, `all` = 905-rule pool (Stage 3)
CASES = (("P2", "paired"), ("P2b", "paired"), ("P3", "paired"), ("P3", "all"))
ON = ("collected", "partial")
AUDIT_CATS = {"process_creation", "registry_event", "registry_set", "registry_add"}
SYS_IDENTS = {"channel", "eventid", "operationtype"}

# The `source` column of stage3b_profile_types.csv states the basis of each label: a published
# document, or a rule of the profile definition with the name that implements it here.
SRC_DEF = "profile definition (stage2_profiles.py)"
SRC_AUDIT = "Audit-Policy-Recommendations.md (MicrosoftDocs/windowsserverdocs 2205ce8)"
SRC_XLSX = "WindowsSecurityAuditEvents.xlsx (Download Center 50034)"


def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def now() -> str:
    return dt.datetime.now().isoformat(timespec="seconds")


def versions() -> dict:
    from importlib.metadata import version
    out = {"python": sys.version.split()[0]}
    for p in ("pySigma", "pySigma-backend-sqlite", "pysigma-pipeline-sysmon",
              "pysigma-pipeline-windows", "PyYAML", "openpyxl", "pyparsing"):
        try:
            out[p] = version(p)
        except Exception:  # noqa: BLE001
            out[p] = None
    return out


# ====================================================================== 2. profile types
def xlsx_subcategories() -> dict[int, list[str]]:
    import openpyxl
    from stage2_profiles import SRC
    wb = openpyxl.load_workbook(SRC / "WindowsSecurityAuditEvents.xlsx", read_only=True)
    subs = defaultdict(set)
    for row in list(wb["Security Audit Events"].iter_rows(values_only=True))[1:]:
        if row[2] is not None:
            subs[int(row[2])].add(str(row[1]).strip())
    return {e: sorted(v) for e, v in sorted(subs.items())}


def security_setting(policy, sub, column, role):
    """(success, failure) audited for subcategory `sub` on a host of `role`; None if the
    subcategory is not in the recommendations. Same reading as stage2_profiles.setting()."""
    from stage2_profiles import on
    tab = "Windows Server" if role == "dc" else "Windows Client"
    pol = policy[tab]
    cell = pol.get(sub)
    if cell is None and " / " in sub:
        parts = [pol.get(x.strip()) for x in sub.split(" / ")]
        if all(parts):
            return tuple(any(on(pp[column][i], role) for pp in parts) for i in (0, 1))
    if cell is None:
        return None
    return tuple(on(cell[column][i], role) for i in (0, 1))


def profile_types() -> list[dict]:
    """Every (channel, EventID) type and its status under each profile, from the profile
    definition (Stage 2 sources) only. `*` = every EventID of the channel without a row of its
    own; channel `*` = every channel without a row of its own."""
    from stage2_profiles import (ALIASES, EVENTLOG_SERVICE, EID_TYPE, PROFILES, PS_BASELINE_NOT_SET,
                                 PS_BASELINE_OFF, PS_LOGGING_ONLY, SRC, SYSMON_OFF_BY_DEFAULT,
                                 SYSMON_TYPES, SYSMON_UNFILTERED, SysmonConfig, audit_policy,
                                 check_sources)
    check_sources()
    policy = audit_policy()
    subs = xlsx_subcategories()
    cfgs = {"sysmon_modular": SysmonConfig(SRC / "sysmonconfig-excludes-only.xml"),
            "swift": SysmonConfig(SRC / "swift-sysmonconfig-export.xml")}
    cfg_file = {"sysmon_modular": "sysmon-modular sysmonconfig-excludes-only.xml (a45dedb)",
                "swift": "SwiftOnSecurity sysmonconfig-export.xml (1836897)"}
    rows = []

    def add(ch, eid, prof, status, reason, source, detail=""):
        rows.append({"channel": ch, "event_id": eid, "profile": prof, "status": status,
                     "reason": reason, "detail": detail, "source": source})

    # ---- Security
    for prof in PROFILES_TABLE:
        p = PROFILES[prof]
        col = {"stronger": "stronger", "default": "default"}[p["audit"]]
        colname = {"stronger": "Stronger Recommendation", "default": "Windows Default"}[col]
        for eid in sorted(EVENTLOG_SERVICE):
            add(SEC, str(eid), prof, "collected", "event log service event: not governed by the audit policy",
                f"{SRC_DEF}: the event log service writes these events whatever the audit policy (EVENTLOG_SERVICE)")
        for eid, ss in subs.items():
            if eid in EVENTLOG_SERVICE:
                continue
            on_by = {}
            res = set()
            for sub, role in itertools.product(ss, ("client", "dc")):
                s = ALIASES.get(sub, sub)
                if s == "Process Creation" and p["process_creation"]:
                    st = tuple(x == "Yes" for x in p["process_creation"])
                else:
                    st = security_setting(policy, s, col, role)
                    if st is None:
                        st = (False, False)  # not in the recommendations: not collected
                on_by[(sub, role)] = st[0] or st[1]
                res |= {r for r, x in zip("SF", st) if x}
            n_on = sum(on_by.values())
            subtxt = " | ".join(ss)
            src = f"{SRC_XLSX}: EventID -> {subtxt}; {SRC_AUDIT}, column '{colname}', Client and Server tabs"
            if prof == "P2b" and "Process Creation" in ss:
                src += "; Microsoft Security Baseline Win10 22H2 / Server 2022: Audit Process Creation = Success"
            if any(ALIASES.get(s, s) not in policy["Windows Client"] and " / " not in s for s in ss):
                src += "; subcategory not in the recommendations -> not collected"
            if n_on == len(on_by):
                add(SEC, str(eid), prof, "collected", f"subcategory audited ({'+'.join(sorted(res))})", src)
            elif n_on == 0:
                add(SEC, str(eid), prof, "not_collected", "subcategory not audited", src)
            else:
                roles_on = sorted({r for (s, r), v in on_by.items() if v})
                subs_on = sorted({s for (s, r), v in on_by.items() if v})
                why = (f"audited only on host role {'/'.join(roles_on)}" if len(subs_on) == len(ss)
                       else f"audited only for subcategory {'/'.join(subs_on)}")
                add(SEC, str(eid), prof, "partial", why, src)
        add(SEC, ANY, prof, "collected",
            "EventID not in Microsoft's table: subcategory unknown, treated as collected",
            f"{SRC_DEF}: an event of unknown subcategory is kept (view)")

    # ---- Sysmon
    eids = sorted({e for es in SYSMON_TYPES.values() for e in es} | SYSMON_UNFILTERED)
    for prof in PROFILES_TABLE:
        p = PROFILES[prof]
        if p["sysmon"] is None:
            for e in eids:
                add(SYSMON, str(e), prof, "not_collected", "Sysmon not installed",
                    f"{SRC_DEF}: no Sysmon in this profile (PROFILES)")
            add(SYSMON, ANY, prof, "not_collected", "Sysmon not installed",
                f"{SRC_DEF}: no Sysmon in this profile (PROFILES)")
            continue
        cfg = cfgs[p["sysmon"]]
        f = cfg_file[p["sysmon"]]
        for e in eids:
            if e in SYSMON_UNFILTERED:
                add(SYSMON, str(e), prof, "collected", "not filterable (service state, config change, error)",
                    f"sysmon.md; {SRC_DEF}: events 4, 16 and 255 are not filtered (SYSMON_UNFILTERED)")
                continue
            t = EID_TYPE[e]
            bs = cfg.blocks.get(t)
            if not bs:
                if e in SYSMON_OFF_BY_DEFAULT:
                    add(SYSMON, str(e), prof, "not_collected", f"{t} not in the configuration; disabled by default",
                        f"{f}; sysmon.md ('disabled by default')")
                else:
                    add(SYSMON, str(e), prof, "collected",
                        f"{t} not in the configuration; default undocumented, treated as collected",
                        f"{f}; sysmon.md states no default for this type; a second variant (u) drops it",
                        detail="undocumented default")
                continue
            inc = [b for b in bs if b.onmatch == "include"]
            exc = [b for b in bs if b.onmatch == "exclude"]
            n_inc = sum(len(b.units) for b in inc)
            n_exc = sum(len(b.units) for b in exc)
            if inc and n_inc == 0:
                add(SYSMON, str(e), prof, "not_collected", f"{t}: onmatch=include with no rule (matches nothing)",
                    f"{f}; sysmon.md ('only matched events are included')")
            elif n_inc or n_exc:
                kind = " and ".join(k for k, n in (("include", n_inc), ("exclude", n_exc)) if n)
                add(SYSMON, str(e), prof, "partial", f"{t}: {kind} filter ({n_inc + n_exc} rules/conditions)",
                    f"{f}; sysmon.md")
            else:
                add(SYSMON, str(e), prof, "collected", f"{t}: onmatch=exclude with no rule (everything kept)",
                    f"{f}; sysmon.md")
        add(SYSMON, ANY, prof, "collected", "Sysmon EventID without a filter tag: kept",
            f"{SRC_DEF}: an EventID without a filter tag is kept (SysmonConfig.keep)")

    # ---- PowerShell (Windows PowerShell 5.1 logs)
    for prof in PROFILES_TABLE:
        p = PROFILES[prof]
        for ch, e in sorted(PS_LOGGING_ONLY):
            key = (ch, e)
            if p["powershell"] == "windows default":
                add(ch, str(e), prof, "not_collected", "module / script block logging not enabled (default)",
                    "about_Logging (PowerShell 5.1, PowerShell-Docs ebaa235)")
            elif key in PS_BASELINE_OFF:
                add(ch, str(e), prof, "not_collected", "script block invocation logging deleted by the baseline",
                    "Microsoft Security Baseline Win10 22H2 / Server 2022")
            elif key in PS_BASELINE_NOT_SET:
                add(ch, str(e), prof, "collected", "Module Logging not set by the baseline: as collected",
                    "Microsoft Security Baseline Win10 22H2 / Server 2022 (setting absent); "
                    f"{SRC_DEF}: a setting the sources leave unset stays as collected", detail="as collected, flagged")
            else:
                add(ch, str(e), prof, "collected", "Script Block Logging enabled by the baseline",
                    "Microsoft Security Baseline Win10 22H2 / Server 2022")
        for ch in (PS_OP, PS_CLASSIC):
            add(ch, ANY, prof, "collected", "events not tied to module / script block logging: unchanged",
                f"{SRC_DEF}: only the events of module and script block logging depend on these settings (PS_LOGGING_ONLY); "
                "400, 403, 600, 40961, 40962, 53504 remain")
        # PowerShell 7 log: no Stage 2 source names it. P2/P2b are 'strictly default' and its
        # logging is the same opt-in feature; in P1/P3 a setting that is not set stays as collected.
        for e in (4103, 4104, 4105, 4106):
            if p["powershell"] == "windows default":
                add(PS_CORE, str(e), prof, "not_collected",
                    "PowerShell 7 logging not configured by the profile (default)",
                    "no published source of the profile names PowerShell 7; interpretation: its logging is opt-in, as in Windows PowerShell 5.1",
                    detail="interpretation; sensitivity in summary")
            else:
                add(PS_CORE, str(e), prof, "collected", "not set by the profile's sources: as collected",
                    "no published source of the profile names PowerShell 7; interpretation: a setting the sources leave unset stays as collected", detail="interpretation")
        add(PS_CORE, ANY, prof, "collected", "not tied to logging settings: unchanged",
            f"{SRC_DEF}: no change to the other events of this channel")
    # ---- every other channel
    for prof in PROFILES_TABLE:
        add(ANY, ANY, prof, "collected", "other channels: unchanged by every profile",
            f"{SRC_DEF}: no change to the other channels")
    return rows


class Types:
    """Status lookup on the profile type table."""

    def __init__(self, rows):
        self.st = {(r["channel"], r["event_id"], r["profile"]): r for r in rows}
        self.by_channel = defaultdict(set)
        for r in rows:
            self.by_channel[r["channel"]].add(r["event_id"])

    def row(self, ch, eid, prof):
        for k in ((ch, eid, prof), (ch, ANY, prof), (ANY, ANY, prof)):
            if k in self.st:
                return self.st[k]
        raise KeyError((ch, eid, prof))

    def status(self, ch, eid, prof):
        return self.row(ch, eid, prof)["status"]

    def expand(self, types):
        """A wildcard type (ch, *) stands for every EventID of the channel: its own rows and
        the `*` row (EventIDs without a row)."""
        out = set()
        for ch, e in types:
            if e == ANY:
                out |= {(ch, x) for x in self.by_channel.get(ch, ())} | {(ch, ANY)}
            else:
                out.add((ch, e))
        return out

    def any_on(self, types, prof):
        return any(self.status(ch, e, prof) in ON for ch, e in self.expand(types))


def load_types() -> Types:
    rows = list(csv.DictReader(open(F_PROFILE_TYPES, encoding="utf-8")))
    return Types(rows)


# ====================================================================== 3. rule types
def probe_types(category, service, conv) -> list[tuple[str, str]]:
    """(channel, EventID) types the pipelines map a log source to: a probe rule with that
    log source and one dummy field, converted with the Stage 3 pipelines."""
    from sigma.backends.sqlite import sqliteBackend
    from sigma.collection import SigmaCollection
    from sigma.pipelines.sysmon import sysmon_pipeline
    from sigma.pipelines.windows import windows_audit_pipeline, windows_logsource_pipeline
    pl = (sysmon_pipeline() + windows_logsource_pipeline()) if conv == "primary" else \
        (windows_audit_pipeline() + windows_logsource_pipeline())
    ls = "    product: windows\n" + (f"    category: {category}\n" if category else "") + \
        (f"    service: {service}\n" if service else "")
    y = ("title: probe\nid: 00000000-0000-0000-0000-000000000000\nlogsource:\n" + ls +
         "detection:\n    sel:\n        ZzProbe: x\n    condition: sel\n")
    qs = sqliteBackend(processing_pipeline=pl).convert(SigmaCollection.from_yaml(y))
    out = set()
    for q in qs:
        chans = re.findall(r"\bChannel='((?:[^']|'')*)'", q)
        eids = re.findall(r"\bEventID=(\d+)", q)
        for ch in chans:
            for e in (eids or [ANY]):
                out.add((ch, e))
    return sorted(out)


def probe_field(category, conv, field) -> str | None:
    """Column a Sigma field binds to on the type the pipeline maps `category` to."""
    from sigma.backends.sqlite import sqliteBackend
    from sigma.collection import SigmaCollection
    from sigma.pipelines.sysmon import sysmon_pipeline
    from sigma.pipelines.windows import windows_audit_pipeline, windows_logsource_pipeline
    from stage3_evaluate import identifiers
    pl = (sysmon_pipeline() + windows_logsource_pipeline()) if conv == "primary" else \
        (windows_audit_pipeline() + windows_logsource_pipeline())
    y = ("title: probe\nid: 00000000-0000-0000-0000-000000000000\nlogsource:\n    product: windows\n"
         f"    category: {category}\ndetection:\n    sel:\n        {field}: zzprobe\n    condition: sel\n")
    try:
        qs = sqliteBackend(processing_pipeline=pl).convert(SigmaCollection.from_yaml(y))
    except Exception:  # noqa: BLE001 - a field the pipeline rejects has no column
        return None
    names = {n for q in qs for _, _, n in identifiers(q.split(" WHERE ", 1)[1])
             if n.lower() not in SYS_IDENTS}
    return next(iter(names)) if len(names) == 1 else None


def minimal_paths(path):
    """Paper 1's antichain M(r) (core/minsupport.minsets), atoms (field, canonical value)."""
    import yaml
    from minsupport import minsets
    from sigma.rule import SigmaRule
    doc = yaml.safe_load((CORPUS / path).read_text(encoding="utf-8"))
    rule = SigmaRule.from_dict(doc)
    return minsets(rule.detection.parsed_condition[0].parse())


EID_ATOM = re.compile(r"^SigmaNumber\(number=(\d+)\)$|^SigmaString\('?(\d+)'?\)$")


def path_eids(S):
    """EventID values the EventID atoms of path S require: None if S has no EventID atom;
    a set (possibly empty) otherwise; 'unparsed' if an atom is not a plain number."""
    vals = []
    for f, v in S:
        if f and f.lower() == "eventid":
            m = EID_ATOM.match(v)
            if not m:
                return "unparsed"
            vals.append(m.group(1) or m.group(2))
    if not vals:
        return None
    return set(vals) if len(set(vals)) == 1 else set()   # two different values: unsatisfiable


def fmt_types(ts):
    return "|".join(f"{c}:{e}" for c, e in sorted(ts))


def parse_types(s):
    if not s:
        return set()
    return {tuple(x.rsplit(":", 1)) for x in s.split("|")}


def step_types() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    rows = profile_types()
    with open(F_PROFILE_TYPES, "w", encoding="utf-8", newline="") as fh:
        # Every field quoted: reasons and sources contain "; " (review of computers-4790162).
        w = csv.DictWriter(fh, fieldnames=["channel", "event_id", "profile", "status", "reason", "detail", "source"],
                           quoting=csv.QUOTE_ALL)
        w.writeheader()
        w.writerows(rows)
    rules = {r["id"]: r for r in json.loads((S3 / "rules.json").read_text(encoding="utf-8"))}
    p1 = {r["id"]: r for r in csv.DictReader(open(paths.CORE / "results.csv", encoding="utf-8"))}
    pool = [r["rule_id"] for r in csv.DictReader(open(RES / "rule_operability.csv", encoding="utf-8"))]
    cache = {}
    out = []
    stats = Counter()
    for rid in pool:
        r = rules[rid]
        L = set()
        convs = [c for c, q in r["queries"].items() if "sql" in q]
        for conv in convs:
            key = (r["category"], r.get("service"), conv)
            if key not in cache:
                cache[key] = probe_types(r["category"], r.get("service"), conv)
            L |= set(cache[key])
            # every channel the pipelines add must be named by the rule's own query (which may
            # name more: a rule can constrain Channel in its detection)
            assert {c for c, _ in cache[key]} <= set(r["queries"][conv]["channels"]), (rid, conv)
        M = minimal_paths(r["path"])
        P = set()
        unparsed = 0
        for S in M:
            ev = path_eids(S)
            if ev is None or ev == "unparsed":
                unparsed += ev == "unparsed"
                P |= L
                continue
            for ch, e in L:
                for v in ev:
                    if e == ANY or e == v:
                        P.add((ch, v))
        restricts = "yes" if P != L else "no"
        stats[restricts] += 1
        if unparsed:
            stats["paths with an unparsed EventID atom"] += unparsed
        if not P:
            stats["P(r) empty"] += 1
        out.append({"rule_id": rid, "path": r["path"],
                    "logsource": r["category"] or f"service:{r.get('service')}",
                    "product": r["product"], "category": r["category"] or "", "service": r.get("service") or "",
                    "conversions": "|".join(sorted(convs)), "n_paths": len(M),
                    "n_paths_with_eventid": sum(1 for S in M if path_eids(S) is not None),
                    "L": fmt_types(L), "P": fmt_types(P), "eventid_restricts": restricts,
                    "cut_f": p1[rid]["cut_f"], "necessary_fields": p1[rid]["necessary_fields"]})
    with open(F_RULE_TYPES, "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(out[0]))
        w.writeheader()
        w.writerows(out)
    info = {"written": now(), "versions": versions(), "pool": len(out), "stats": dict(stats),
            "probes": {f"{k[0] or ''}|{k[1] or ''}|{k[2]}": v for k, v in cache.items()},
            "profile_types_rows": len(rows),
            "profile_types_sha256": sha256(F_PROFILE_TYPES), "rule_types_sha256": sha256(F_RULE_TYPES)}
    (OUT / "types_info.json").write_text(json.dumps(info, indent=1, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({k: v for k, v in info.items() if k != "probes"}, indent=1, ensure_ascii=False))
    return 0


# ====================================================================== 4. predictions
def rule_cuts(path, cut_f, necessary):
    """Minimum field cuts from Paper 1's M(r) and cut|F| (stage3_analyse.min_cuts); the
    necessary fields are checked against core/results.csv."""
    from stage3_analyse import min_cuts
    M = minimal_paths(path)
    fs = [frozenset(f for f, _ in s if f is not None) for s in M]
    nec = set.intersection(*map(set, fs)) if fs else set()
    assert sorted(nec) == sorted(x for x in necessary.split("|") if x), path
    return min_cuts(fs, int(cut_f)) if cut_f not in ("", "0") else []


def removed_fields(prof, ch, eid) -> set[str]:
    """Fields the profile removes on a type it collects (Sigma names). P2b on 4688: the command
    line (field filter) and the 19 no_4688_equivalent fields (Stage 1 addendum, decision of
    2026-11-06), which no 4688 event carries."""
    from stage3_evaluate import no4688
    if prof == "P2b" and (ch, eid) == (SEC, "4688"):
        return {"CommandLine"} | set(no4688())
    return set()


def step_predict() -> int:
    T = load_types()
    rt = list(csv.DictReader(open(F_RULE_TYPES, encoding="utf-8")))
    # pool membership only: no outcome column of rule_operability.csv is read
    pool_cols = ("rule_id", "events_P1", "events_P1_paired")
    scope = {}
    for r in csv.DictReader(open(RES / "rule_operability.csv", encoding="utf-8")):
        r = {k: r[k] for k in pool_cols}
        scope[r["rule_id"]] = {"all": int(r["events_P1"]) > 0, "paired": int(r["events_P1_paired"]) > 0}
    rows = []
    for r in rt:
        L, P = parse_types(r["L"]), parse_types(r["P"])
        cuts = None
        for prof, sc in CASES:
            if not scope[r["rule_id"]][sc]:
                continue
            e0 = int(not T.any_on(L, prof))
            e1 = int(not T.any_on(P, prof))
            e1f = ""
            if prof == "P2b":
                if e1:
                    e1f = 1
                else:
                    if cuts is None:
                        cuts = rule_cuts(r["path"], r["cut_f"], r["necessary_fields"])
                    coll = [t for t in T.expand(P) if T.status(*t, prof) in ON]
                    e1f = int(bool(cuts) and all(any(c <= removed_fields(prof, *t) for c in cuts)
                                                 for t in coll))
            rows.append({"rule_id": r["rule_id"], "path": r["path"], "profile": prof, "scope": sc,
                         "eventid_restricts": r["eventid_restricts"], "pred_E0": e0, "pred_E1": e1,
                         "pred_E1F": e1f})
    with open(F_PRED, "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    h = sha256(F_PRED)
    F_PRED_SHA.write_text(f"{h}  {paths.label(F_PRED)}  written {now()}\n", encoding="utf-8")
    print(f"{len(rows)} predictions, SHA-256 {h}")
    print(Counter((r["profile"], r["scope"]) for r in rows))
    return 0


# ====================================================================== evaluation helpers
def matrix(pairs):
    """pairs of (predicted, observed), 1 = lost."""
    c = Counter(pairs)
    tp, fp, fn, tn = c[(1, 1)], c[(1, 0)], c[(0, 1)], c[(0, 0)]
    n = tp + fp + fn + tn
    prec = tp / (tp + fp) if tp + fp else None
    rec = tp / (tp + fn) if tp + fn else None
    f1 = 2 * prec * rec / (prec + rec) if prec and rec else (0.0 if prec == 0 or rec == 0 else None)
    r4 = lambda x: None if x is None else round(x, 4)  # noqa: E731
    return {"n": n, "tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": r4(prec), "recall": r4(rec),
            "accuracy": r4((tp + tn) / n) if n else None, "f1": r4(f1)}


def mcnemar(rows, a, b):
    """Exact McNemar test (two-sided binomial on the discordant rules) of predictors a and b on
    the same rules: `a_only_wrong` = a errs and b is right, `b_only_wrong` = the reverse."""
    from math import comb
    wrong = lambda r, p: (r[p] == "lost") != (r["observed"] == "lost")  # noqa: E731
    x = sum(1 for r in rows if wrong(r, a) and not wrong(r, b))
    y = sum(1 for r in rows if wrong(r, b) and not wrong(r, a))
    n = x + y
    p = None if n == 0 else min(1.0, 2 * sum(comb(n, k) for k in range(min(x, y) + 1)) / 2 ** n)
    return {f"{a}_only_wrong": x, f"{b}_only_wrong": y, "discordant": n,
            "p_exact_two_sided": None if p is None else float(f"{p:.4g}")}


class Diagnoser:
    """One cause per prediction error (task §6), from the Stage 3 firings."""

    def __init__(self, D, T, rt):
        self.D, self.T, self.rt = D, T, rt
        self._present = {}
        self._fmap = {}
        self._events = {}
        self._con = {}
        self._mp = {}

    def con(self, ds):
        if ds not in self._con:
            self._con[ds] = sqlite3.connect(S3 / f"{ds}.sqlite")
            self._tabs = getattr(self, "_tabs", {})
            self._tabs[ds] = {ch: t for ch, t, _ in self._con[ds].execute("SELECT channel, tbl, n FROM channels")}
        return self._con[ds]

    def table(self, ds, ch):
        self.con(ds)
        return self._tabs[ds].get(ch)

    def paths(self, rid):
        if rid not in self._mp:
            self._mp[rid] = minimal_paths(self.D.rules[rid]["path"])
        return self._mp[rid]

    def event_type(self, ds, r):
        rows = self.D.rows[ds]
        return rows["channels"][rows["channel"][r - 1]], str(rows["eid"][r - 1])

    def column(self, rid, ch, eid, field):
        """Column of the Stage 3 table a Sigma field binds to on this type; None = never binds."""
        from stage3_evaluate import no4688
        rule = self.D.rules[rid]
        cat = rule["category"]
        if ch == SEC and eid in ("4688", "4657") and cat in AUDIT_CATS:
            if cat == "process_creation" and field in set(no4688()):
                return None
            key = (cat, field)
            if key not in self._fmap:
                self._fmap[key] = probe_field(cat, "audit", field)
            return self._fmap[key]
        return field

    def present(self, ds_list, ch, eid, col):
        key = (tuple(ds_list), ch, eid, col.lower())
        if key not in self._present:
            ok = False
            for ds in ds_list:
                t = self.table(ds, ch)
                if not t:
                    continue
                cols = {x[1].lower() for x in self.con(ds).execute(f"PRAGMA table_info({t})")}
                if col.lower() not in cols:
                    continue
                q = f"SELECT 1 FROM {t} WHERE " + ("" if eid == ANY else "EventID=? AND ") + \
                    f"`{col}` IS NOT NULL LIMIT 1"
                if self.con(ds).execute(q, () if eid == ANY else (eid,)).fetchone():
                    ok = True
                    break
            self._present[key] = ok
        return self._present[key]

    def events_under(self, ds_list, scope, prof, ch, eid):
        """Number of in-scope events of the type kept by the profile's event filter."""
        key = (tuple(ds_list), scope, prof, ch, eid)
        if key not in self._events:
            n = 0
            for ds in ds_list:
                rows = self.D.rows[ds]
                try:
                    ci = rows["channels"].index(ch)
                except ValueError:
                    continue
                m, mp2 = self.D.mem[ds][prof], self.D.mem[ds]["P2"]
                own = self.T.by_channel.get(ch, set())
                for i, (c, e) in enumerate(zip(rows["channel"], rows["eid"])):
                    if c == ci and ((eid == ANY and str(e) not in own) or str(e) == eid) and m[i] == 1 and \
                            (scope == "all" or mp2[i] != 2):
                        n += 1
            self._events[key] = n
        return self._events[key]

    def mechanism_b_on_type(self, rid, prof, scope, ch, eid):
        """Would the rule fire on an in-scope event of this type kept by the profile, if every
        condition on a field the event lacks took Sigma's value for an absent field
        (stage3_analyse.absent_as_sigma)? True = the evaluation path (SQL NOT over NULL), not
        the values, keeps the rule silent there. None = a condition form the rewrite does not
        handle."""
        from stage3_analyse import PROFILE_FF, absent_as_sigma
        from stage3_evaluate import identifiers, query, regexp
        ds_list = ("D2", "D3") if scope == "paired" else ("D1", "D2", "D3")
        rule = self.D.rules[rid]
        conds = [q["sql"] for q in rule["queries"].values() if "sql" in q and ch in q.get("channels", [])]
        if not conds or eid == ANY:
            return False
        for ds in ds_list:
            t = self.table(ds, ch)
            if not t:
                continue
            con = self.con(ds)
            con.create_function("REGEXP", 2, regexp, deterministic=True)
            ff = PROFILE_FF.get(prof)
            names = {x[0] for x in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            src = f"{ff}_{t}" if ff and f"{ff}_{t}" in names else t
            cols = {x[1].lower() for x in con.execute(f"PRAGMA table_info({t})")}
            m, mp2 = self.D.mem[ds][prof], self.D.mem[ds]["P2"]
            ok_rows = {r for (r,) in con.execute(f"SELECT _rid FROM {t} WHERE EventID=?", (eid,))
                       if m[r - 1] == 1 and (scope == "all" or mp2[r - 1] != 2)}
            if not ok_rows:
                continue
            for c in conds:
                idents = {n for _, _, n in identifiers(c)} - {"Channel", "EventID"}
                absent = sorted(n for n in idents if n.lower() not in cols or n.startswith("__no4688_")
                                or not self.present(ds_list, ch, eid, n)
                                or n in removed_fields(prof, ch, eid))
                rew = absent_as_sigma(c, absent)
                if rew is None:
                    return None
                schema = con.execute("SELECT sql FROM sqlite_master WHERE name=?", (t,)).fetchone()[0]
                con.execute("DROP TABLE IF EXISTS temp.mb")
                con.execute(schema.replace(f"CREATE TABLE {t} ", "CREATE TEMP TABLE mb ", 1))
                con.execute(f"INSERT INTO mb SELECT * FROM {t} WHERE EventID=?", (eid,))
                if src != t:   # the profile's field filter: those rows as the profile sees them
                    con.execute(f"DELETE FROM mb WHERE _rid IN (SELECT _rid FROM {src})")
                    con.execute(f"INSERT INTO mb SELECT * FROM {src} WHERE EventID=?", (eid,))
                hit = set(query(con, "mb", rew, Counter())) & ok_rows
                if hit:
                    return True
        return False

    def type_cause(self, rid, prof, scope, ch, eid):
        """Why the rule fires on no event of a type the predictor counted as available."""
        ds_list = ("D2", "D3") if scope == "paired" else ("D1", "D2", "D3")
        own = self.T.by_channel.get(ch, set()) - {ANY}
        if eid == ANY:
            # the `*` type: if every path names its EventIDs, look at those EventIDs one by one
            evs = [path_eids(S) for S in self.paths(rid)]
            concrete = set().union(*[e - own for e in evs if isinstance(e, set)]) if evs else set()
            if concrete and all(isinstance(e, set) for e in evs):
                res = [self.type_cause(rid, prof, scope, ch, v) for v in sorted(concrete)]
                for k in ("field_missing", "mapping", "value_mismatch", "other"):
                    hit = [r for r in res if r[0] == k]
                    if hit:
                        return hit[0][0], f"{ch} EventID(s) {sorted(concrete)} (no row of their own): {hit[0][1]}"
        app = []
        for S in self.paths(rid):
            ev = path_eids(S)
            # the `*` type stands for the EventIDs of the channel that have no row of their own
            if ev is None or ev == "unparsed" or (eid == ANY and (ev - own)) or eid in ev:
                app.append(S)
        if not app:
            return "value_mismatch", "EventID atoms of every minimal path exclude this type"
        removed = removed_fields(prof, ch, eid)
        never, prof_blocked, free = set(), set(), 0
        for S in app:
            fields = sorted({f for f, _ in S if f and f.lower() != "eventid"})
            nv = [f for f in fields if (c := self.column(rid, ch, eid, f)) is None
                  or not self.present(ds_list, ch, eid, c)]
            if nv:
                never |= set(nv)
                continue
            pr = [f for f in fields if f in removed]
            if pr:
                prof_blocked |= set(pr)
                continue
            free += 1
        if not free:
            if prof_blocked:
                return "field_missing", f"profile removes {sorted(prof_blocked)} on {ch} {eid}"
            return "mapping", f"every path needs a field no {ch} {eid} event carries: {sorted(never)}"
        if self.events_under(ds_list, scope, prof, ch, eid):
            mb = self.mechanism_b_on_type(rid, prof, scope, ch, eid)
            if mb:
                return "other", (f"mechanism B on {ch} {eid}: with Sigma's value for absent fields the rule "
                                 f"fires on an event the profile keeps; SQL NOT over NULL drops it")
            return "value_mismatch", (f"{ch} {eid} events arrive with the fields; no condition met"
                                      + (" (mechanism-B check not applicable: condition form not handled)"
                                         if mb is None else ""))
        return "other", f"no {ch} {eid} event in scope under {prof}"

    def fn_cause(self, rid, prof, scope, S):
        """Predicted kept, observed lost. S = the predictor's type set (L or P)."""
        D, T = self.D, self.T
        ds_list = ("D2", "D3") if scope == "paired" else ("D1", "D2", "D3")
        Sx = T.expand(S)
        kinds = Counter()
        partial_types, coll_dropped = set(), set()
        for ds in ds_list:
            b = {r for r in D.fire(rid, ds, "P1") if D.in_scope(ds, scope, r)}
            x = D.fire(rid, ds, prof)
            for r in b - x:
                ch, eid = self.event_type(ds, r)
                if D.mem[ds][prof][r - 1] == 1:
                    d = set(D.removed(ds, prof, r)) - set(D.removed(ds, "P1", r))
                    if d and D.null_negation(rid, ds, prof, r, d):
                        kinds["mechanism_b"] += 1
                    elif d:
                        kinds["field"] += 1
                    else:
                        kinds["arrived_no_field_removed"] += 1
                    continue
                st = T.status(ch, eid, prof)
                inS = (ch, eid) in Sx or (ch, ANY) in Sx
                if st == "partial" and inS:
                    kinds["partial"] += 1
                    partial_types.add((ch, eid))
                elif st == "collected" and inS:
                    kinds["collected_dropped"] += 1
                    coll_dropped.add((ch, eid))
                else:
                    kinds["not_collected_or_outside"] += 1
        fk = dict(kinds)
        if kinds["field"]:
            return "field_missing", "P1 firing events arrive without a field the profile removes", fk
        if kinds["mechanism_b"]:
            return "other", "mechanism B: SQL NOT over NULL (Stage 3 §6)", fk
        if kinds["partial"]:
            return "partial_collection", "firing events filtered out on partial type(s) " + fmt_types(partial_types), fk
        if kinds["collected_dropped"]:
            return "other", "firing events of type(s) marked collected were dropped by the Stage 2 filter: " + \
                fmt_types(coll_dropped), fk
        if kinds["arrived_no_field_removed"]:
            return "other", "firing events arrived with no field removed but the rule did not fire", fk
        # the predictor relied on types on which the rule did not fire under P1
        avail = sorted(t for t in Sx if T.status(*t, prof) in ON)
        tc = Counter()
        ex = {}
        for ch, eid in avail:
            c, why = self.type_cause(rid, prof, scope, ch, eid)
            key = c if c != "value_mismatch" else ("value_mismatch_eventid" if why.startswith("EventID") else c)
            tc[key] += 1
            ex.setdefault(key, f"{ch}:{eid}: {why}")
        for k in ("field_missing", "mapping", "value_mismatch", "other", "value_mismatch_eventid"):
            if tc[k]:
                cause = "value_mismatch" if k == "value_mismatch_eventid" else k
                det = ex[k] + (f" (+{sum(tc.values()) - 1} other available types: {dict(tc)})"
                               if sum(tc.values()) > 1 else "")
                return cause, det, fk | {"available_type_causes": dict(tc)}
        return "other", "no available type found", fk

    def fp_cause(self, rid, prof, scope, S):
        """Predicted lost, observed kept."""
        D, T = self.D, self.T
        ds_list = ("D2", "D3") if scope == "paired" else ("D1", "D2", "D3")
        Sx = T.expand(S)
        Lx = T.expand(parse_types(self.rt[rid]["L"]))
        seen = Counter()
        for ds in ds_list:
            for r in D.fire(rid, ds, prof):
                if not D.in_scope(ds, scope, r):
                    continue
                ch, eid = self.event_type(ds, r)
                inS = (ch, eid) in Sx or (ch, ANY) in Sx
                inL = (ch, eid) in Lx or (ch, ANY) in Lx
                st = T.status(ch, eid, prof)
                seen[(ch, eid, inS, inL, st)] += 1
        for (ch, eid, inS, inL, st), n in seen.items():
            if not inL:
                return "mapping", f"fires on {ch} {eid}, outside L(r)", {}
            if not inS:
                return "mapping", f"fires on {ch} {eid}, outside P(r)", {}
        (ch, eid, _, _, st), n = next(iter(seen.items())) if seen else ((None, None, 0, 0, None), 0)
        if seen:
            return "other", f"fires on {ch} {eid}, marked {st} in the type table ({n} events)", {}
        return "other", "kept with no in-scope firing", {}


# ====================================================================== 5-7. evaluate
def step_evaluate() -> int:
    from stage3_analyse import Data, compare
    h = sha256(F_PRED)
    rec = F_PRED_SHA.read_text(encoding="utf-8").split()[0]
    if h != rec:
        sys.exit(f"stage3b_predictions.csv changed after it was hashed: {h} != {rec}")
    t0 = now()
    T = load_types()
    rt = {r["rule_id"]: r for r in csv.DictReader(open(F_RULE_TYPES, encoding="utf-8"))}
    preds = list(csv.DictReader(open(F_PRED, encoding="utf-8")))
    D = Data()
    obs, mech, per_rule_all = {}, {}, {}
    for prof, sc in CASES:
        res = compare(D, sorted(rt), prof, "P1", sc)
        pr = res["_per_rule"]
        per_rule_all[(prof, sc)] = {"pool": len(pr), "lost": len(res["_lost_rules"])}
        for rid, v in pr.items():
            obs[(rid, prof, sc)] = int(v["prof"] == 0)
    # loss mechanism per lost rule (firing-level causes of Stage 3)
    for prof, sc in CASES:
        ds_list = ("D2", "D3") if sc == "paired" else ("D1", "D2", "D3")
        for rid in rt:
            if obs.get((rid, prof, sc)) != 1:
                continue
            c = Counter()
            for ds in ds_list:
                b = {r for r in D.fire(rid, ds, "P1") if D.in_scope(ds, sc, r)}
                for r in b - D.fire(rid, ds, prof):
                    if D.mem[ds][prof][r - 1] != 1:
                        c["event_missing"] += 1
                    else:
                        d = set(D.removed(ds, prof, r)) - set(D.removed(ds, "P1", r))
                        c["field_missing" if d and not D.null_negation(rid, ds, prof, r, d) else "other"] += 1
            mech[(rid, prof, sc)] = ("event_missing" if set(c) == {"event_missing"} else
                                     "field_missing" if set(c) == {"field_missing"} else
                                     "other" if set(c) == {"other"} else "mixed:" + "+".join(sorted(c)))
    for p in preds:
        k = (p["rule_id"], p["profile"], p["scope"])
        assert k in obs, f"prediction for a rule outside the Stage 3 pool: {k}"
    n_pred = Counter((p["profile"], p["scope"]) for p in preds)
    for (prof, sc), v in per_rule_all.items():
        assert v["pool"] == n_pred[(prof, sc)], (prof, sc, v, n_pred[(prof, sc)])

    dg = Diagnoser(D, T, rt)
    rows = []
    errors = []
    for p in preds:
        rid, prof, sc = p["rule_id"], p["profile"], p["scope"]
        o = obs[(rid, prof, sc)]
        row = {"rule_id": rid, "path": p["path"], "profile": prof, "scope": sc,
               "logsource": rt[rid]["logsource"], "eventid_restricts": p["eventid_restricts"],
               "observed": "lost" if o else "kept", "loss_mechanism": mech.get((rid, prof, sc), ""),
               "E0": "lost" if p["pred_E0"] == "1" else "kept",
               "E1": "lost" if p["pred_E1"] == "1" else "kept",
               "E1F": "" if p["pred_E1F"] == "" else ("lost" if p["pred_E1F"] == "1" else "kept")}
        for pred, S in (("E0", parse_types(rt[rid]["L"])), ("E1", parse_types(rt[rid]["P"])),
                        ("E1F", parse_types(rt[rid]["P"]))):
            row[f"cause_{pred}"] = row[f"cause_detail_{pred}"] = ""
            if row[pred] == "":
                continue
            pv = int(row[pred] == "lost")
            if pv == o:
                continue
            if o == 1:
                c, det, fk = dg.fn_cause(rid, prof, sc, S)
                kind = "FN"
            else:
                if pred == "E1F" and row["E1"] == "kept":
                    c, det, fk = "other", "E1+F: a minimum cut lies within the fields P2b removes on 4688, but the rule fired", {}
                    fires = Counter(dg.event_type(ds, r) for ds in ("D2", "D3")
                                    for r in D.fire(rid, ds, prof) if D.in_scope(ds, sc, r))
                    det += f" on {dict((f'{a} {b}', n) for (a, b), n in fires.items())}"
                else:
                    c, det, fk = dg.fp_cause(rid, prof, sc, S)
                kind = "FP"
            row[f"cause_{pred}"], row[f"cause_detail_{pred}"] = c, det
            errors.append({"predictor": pred, "kind": kind, "rule_id": rid, "path": p["path"], "profile": prof,
                           "scope": sc, "logsource": rt[rid]["logsource"],
                           "eventid_restricts": p["eventid_restricts"], "cause": c, "detail": det,
                           "firing_kinds": fk})
        rows.append(row)
    with open(F_OUTCOMES, "w", encoding="utf-8", newline="") as fh:
        # Every field quoted: cause details contain "; " (review of computers-4790162).
        w = csv.DictWriter(fh, fieldnames=list(rows[0]), quoting=csv.QUOTE_ALL)
        w.writeheader()
        w.writerows(rows)

    # ---- measures
    meas = {}
    for prof, sc in CASES:
        sub = [r for r in rows if r["profile"] == prof and r["scope"] == sc]
        m = {}
        for pred in ("E0", "E1", "E1F"):
            if pred == "E1F" and prof != "P2b":
                continue
            pairs = lambda rs: [(int(r[pred] == "lost"), int(r["observed"] == "lost")) for r in rs]  # noqa: E731
            m[pred] = {"all": matrix(pairs(sub)),
                       "eventid_restricts=yes": matrix(pairs([r for r in sub if r["eventid_restricts"] == "yes"])),
                       "eventid_restricts=no": matrix(pairs([r for r in sub if r["eventid_restricts"] == "no"]))}
        trans = Counter()
        for r in sub:
            o = r["observed"] == "lost"
            lab = lambda p: ("TP" if o else "FP") if r[p] == "lost" else ("FN" if o else "TN")  # noqa: E731
            trans[f"{lab('E0')}->{lab('E1')}"] += 1
        m["E0_to_E1_rule_transitions"] = dict(sorted(trans.items()))
        m["mcnemar_E0_vs_E1"] = mcnemar(sub, "E0", "E1")
        if prof == "P2b":
            m["mcnemar_E1_vs_E1F"] = mcnemar(sub, "E1", "E1F")
        m["observed_lost"] = sum(r["observed"] == "lost" for r in sub)
        m["pool"] = len(sub)
        m["loss_mechanism"] = dict(Counter(r["loss_mechanism"] for r in sub if r["observed"] == "lost"))
        meas[f"{prof} {sc}"] = m

    # ---- E0 / E1 differences
    diffs = []
    for r in rows:
        if r["E0"] == r["E1"]:
            continue
        rid, prof = r["rule_id"], r["profile"]
        L, P = parse_types(rt[rid]["L"]), parse_types(rt[rid]["P"])
        p_on = sorted(f"{c}:{e}={T.status(c, e, prof)}" for c, e in T.expand(P))
        l_on = sorted({f"{c}:{e}" for c, e in T.expand(L) if T.status(c, e, prof) in ON})
        reason = (f"every type of P(r) is not_collected under {prof} ({'; '.join(p_on)}); "
                  f"L(r) has {len(l_on)} collected/partial type(s), e.g. {', '.join(l_on[:3])}")
        diffs.append({"path": r["path"], "profile": prof, "scope": r["scope"], "observed": r["observed"],
                      "E0": r["E0"], "E1": r["E1"], "logsource": r["logsource"], "L": rt[rid]["L"],
                      "P": rt[rid]["P"], "reason": reason,
                      "P_status": "; ".join(f"{c}:{e} {T.row(c, e, prof)['status']} ({T.row(c, e, prof)['reason']})"
                                            for c, e in sorted(T.expand(P)))})

    # ---- error causes
    causes = {}
    for prof, sc in CASES:
        for pred in ("E0", "E1", "E1F"):
            es = [e for e in errors if e["profile"] == prof and e["scope"] == sc and e["predictor"] == pred]
            if pred == "E1F" and prof != "P2b":
                continue
            c = Counter((e["kind"], e["cause"]) for e in es)
            m = meas[f"{prof} {sc}"][pred]["all"]
            tot = m["fp"] + m["fn"]
            causes[f"{prof} {sc} {pred}"] = {
                "errors": len(es), "fp_plus_fn": tot, "sums": len(es) == tot,
                "by_cause": {f"{k} {c_}": v for (k, c_), v in sorted(c.items())},
                "one_cause_each": all(e["cause"] in ("partial_collection", "field_missing", "value_mismatch",
                                                     "mapping", "other") for e in es),
                # FN whose lost P1 firings point to more than one cause (the cause is then the first
                # in the order field_missing, mechanism B, partial_collection, ...)
                "fn_with_more_than_one_cause_bearing_firing_kind": sum(
                    1 for e in es if len([k for k in e["firing_kinds"]
                                          if k not in ("available_type_causes", "not_collected_or_outside")]) > 1),
                "available_type_cause_combinations": dict(Counter(
                    json.dumps(e["firing_kinds"].get("available_type_causes"), sort_keys=True)
                    for e in es if e["firing_kinds"].get("available_type_causes")))}

    summary = {"evaluated": t0, "versions": versions(),
               "predictions_sha256": h, "predictions_hash_record": F_PRED_SHA.read_text(encoding="utf-8").strip(),
               "stage3_pools": {f"{k[0]} {k[1]}": v for k, v in per_rule_all.items()},
               "group_sizes": group_sizes(rt, rows),
               "measures": meas, "e0_e1_differences": diffs, "error_causes": causes, "errors": errors,
               "type_table": type_table_summary(T)}
    summary["sensitivity_powershell7"] = sensitivity_ps7(T, rt, rows)
    summary["static_table_vs_stage2_membership"] = static_vs_membership(D, T)
    summary["check_7_1_stage4"] = check_stage4()
    summary["check_7_2_p2b_vs_deletion"] = check_p2b_deletion(D)
    F_SUMMARY.write_text(json.dumps(summary, indent=1, ensure_ascii=False, default=str), encoding="utf-8")
    print(json.dumps({k: summary[k] for k in ("stage3_pools", "group_sizes", "error_causes")}, indent=1,
                     ensure_ascii=False)[:8000])
    for k, v in meas.items():
        print(k, {p: v[p]["all"] for p in ("E0", "E1", "E1F") if p in v}, v["E0_to_E1_rule_transitions"])
    print("7.1", json.dumps(summary["check_7_1_stage4"], ensure_ascii=False)[:1500])
    print("7.2", json.dumps({k: v for k, v in summary["check_7_2_p2b_vs_deletion"].items() if k != "differences"},
                            ensure_ascii=False))
    return 0


def group_sizes(rt, rows):
    out = {"pool_905": dict(Counter(r["eventid_restricts"] for r in rt.values()))}
    for prof, sc in CASES:
        sub = [r for r in rows if r["profile"] == prof and r["scope"] == sc]
        out[f"{prof} {sc}"] = dict(Counter(r["eventid_restricts"] for r in sub))
    out["restricts_yes_by_logsource"] = dict(Counter(r["logsource"] for r in rt.values()
                                                     if r["eventid_restricts"] == "yes"))
    out["empty_P"] = [r["path"] for r in rt.values() if not r["P"]]
    return out


def type_table_summary(T):
    c = Counter()
    for (ch, e, prof), r in T.st.items():
        c[f"{prof} {ch if ch in (SEC, SYSMON, ANY) else 'PowerShell/' + ch} {r['status']}"] += 1
    return dict(sorted(c.items()))


def sensitivity_ps7(T, rt, rows):
    """E0/E1 with PowerShellCore/Operational 4103-4106 marked collected under P2/P2b."""
    out = {}
    for prof in ("P2", "P2b"):
        flips = Counter()
        for r in rows:
            if r["profile"] != prof:
                continue
            for pred, key in (("E0", "L"), ("E1", "P")):
                S = T.expand(parse_types(rt[r["rule_id"]][key]))
                if r[pred] == "lost" and any(c == PS_CORE for c, _ in S):
                    flips[f"{pred}: lost -> kept, observed {r['observed']}"] += 1
        out[prof] = dict(flips)
    return out


def static_vs_membership(D, T):
    """How the static type table (from the configuration) agrees with the Stage 2 event filter
    (applied to the data): in-scope events by (status of their type, kept by Stage 2)."""
    out = {}
    for prof, sc in (("P2", "paired"), ("P2b", "paired"), ("P3", "paired"), ("P3", "all")):
        c = Counter()
        bad = Counter()
        for ds in ("D1", "D2", "D3"):
            if sc == "paired" and ds == "D1":
                continue
            rows = D.rows[ds]
            m, mp2 = D.mem[ds][prof], D.mem[ds]["P2"]
            st = {}
            for i, (ci, e) in enumerate(zip(rows["channel"], rows["eid"])):
                if sc == "paired" and mp2[i] == 2:
                    continue
                key = (ci, e)
                if key not in st:
                    st[key] = T.status(rows["channels"][ci], str(e), prof)
                kept = m[i] == 1
                c[f"{st[key]} / {'kept' if kept else 'dropped'}"] += 1
                if (st[key] == "not_collected" and kept) or (st[key] == "collected" and not kept):
                    bad[f"{rows['channels'][ci]} {e}: {st[key]} but {'kept' if kept else 'dropped'}"] += 1
        out[f"{prof} {sc}"] = {"events": dict(c), "disagreements_by_type": dict(bad.most_common())}
    return out


def check_stage4():
    """7.1: Stage 4 disagreement categories, firing level and rule level, from the CSVs."""
    pr = {r["pid"]: r for r in csv.DictReader(open(RES / "stage4_predictions.csv", encoding="utf-8"))}
    oc = {r["pid"]: r for r in csv.DictReader(open(RES / "stage4_outcomes.csv", encoding="utf-8"))}
    assert set(pr) == set(oc)
    firing = Counter()
    overlap = Counter()
    rule_cats = defaultdict(set)
    pr_path = {p["rule_id"]: p["path"] for p in pr.values()}
    n = 0
    for pid, p in pr.items():
        o = oc[pid]
        if p["pred_cut"] == o["silenced"]:
            continue
        n += 1
        eng = p["ref_fires_after"] != "" and (p["ref_fires_after"] == "1") != (o["fires_after"] == "1")
        nul = o["silenced"] == "1" and p["null_filter_hit"] == "1" and p["pred_event_aware"] == "0"
        evp = p["pred_event_aware"] != "" and p["pred_event_aware"] == o["silenced"]
        hits = [k for k, v in (("engine", eng), ("null_filter", nul), ("event_path", evp)) if v]
        overlap[len(hits)] += 1
        cat = hits[0] if hits else "other"
        firing[cat] += 1
        rule_cats[p["rule_id"]].add(cat)
    rule = Counter(c for cs in rule_cats.values() for c in cs)
    multi = {pr_path[rid]: sorted(cs) for rid, cs in rule_cats.items() if len(cs) > 1}
    return {"firing_level": {"total_disagreements": n, "by_category": dict(firing),
                             "sum": sum(firing.values()),
                             "rows_matching_k_category_predicates": dict(overlap),
                             "mutually_exclusive": overlap.get(2, 0) == 0 and overlap.get(3, 0) == 0},
            "rule_level": {"rules_with_a_disagreement": len(rule_cats),
                           "rules_per_category": dict(rule),
                           "sum_over_categories": sum(rule.values()),
                           "rules_in_more_than_one_category": len(multi),
                           "rules_in_more_than_one_category_list": multi}}


def check_p2b_deletion(D):
    """7.2: every (rule, 4688 event) firing under P1 (paired runs), the event with the command line
    and the no_4688_equivalent fields deleted (column NULL = key absent, values unchanged), the
    rule's queries run on it; compared with the P2b outcome on the same event."""
    from stage3_evaluate import no4688, query, regexp
    nf = list(no4688())
    out = Counter()
    present_n = Counter()
    diffs = []
    rules_n = set()
    for ds in ("D2", "D3"):
        con = sqlite3.connect(S3 / f"{ds}.sqlite")
        con.create_function("REGEXP", 2, regexp, deterministic=True)
        tabs = {ch: t for ch, t, _ in con.execute("SELECT channel, tbl, n FROM channels")}
        t = tabs[SEC]
        cols = {x[1].lower(): x[1] for x in con.execute(f"PRAGMA table_info({t})")}
        delete = [cols[f.lower()] for f in ["CommandLine"] + nf if f.lower() in cols]
        schema = con.execute("SELECT sql FROM sqlite_master WHERE name=?", (t,)).fetchone()[0]
        con.execute(schema.replace(f"CREATE TABLE {t} ", "CREATE TEMP TABLE del4688 ", 1))
        rows = D.rows[ds]
        ci = rows["channels"].index(SEC)
        for rid in sorted(D.rules):
            if D.rules[rid]["status"] != "evaluated":
                continue
            evs = [r for r in D.fire(rid, ds, "P1") if D.in_scope(ds, "paired", r)
                   and rows["channel"][r - 1] == ci and rows["eid"][r - 1] == 4688]
            if not evs:
                continue
            p2b = D.fire(rid, ds, "P2b")
            conds = [q["sql"] for q in D.rules[rid]["queries"].values() if "sql" in q and SEC in q.get("channels", [])]
            for r in evs:
                rules_n.add(rid)
                con.execute("DELETE FROM del4688")
                con.execute(f"INSERT INTO del4688 SELECT * FROM {t} WHERE _rid=?", (r,))
                present = [c for c in delete
                           if con.execute(f"SELECT `{c}` IS NOT NULL FROM del4688").fetchone()[0]]
                con.execute("UPDATE del4688 SET " + ", ".join(f"`{c}`=NULL" for c in delete))
                fires = any(query(con, "del4688", c, Counter()) for c in conds)
                in_p2b_events = D.mem[ds]["P2b"][r - 1] == 1
                p2b_fires = r in p2b
                out["firings"] += 1
                out["event_kept_by_P2b"] += in_p2b_events
                for c in present:
                    present_n[c] += 1
                if any(c.lower() != "commandline" for c in present):
                    out["firings with a no_4688_equivalent column present and deleted"] += 1
                agree = fires == p2b_fires
                out["agree" if agree else "differ"] += 1
                out[f"deletion {'fires' if fires else 'silent'} / P2b {'fires' if p2b_fires else 'silent'}"] += 1
                if not agree:
                    diffs.append({"rule": D.rules[rid]["path"], "event": f"{ds}:{r}",
                                  "deletion_fires": fires, "p2b_fires": p2b_fires,
                                  "fields_present_and_deleted": present,
                                  "queries": sorted(k for k, q in D.rules[rid]["queries"].items()
                                                    if "sql" in q and SEC in q.get("channels", []))})
        con.close()
    res = dict(out)
    res["rules"] = len(rules_n)
    res["deleted_columns_rule"] = ["CommandLine"] + nf
    res["deleted_columns_present_in_the_event"] = dict(present_n.most_common())
    res["differences"] = diffs
    res["differences_by_rule"] = dict(Counter(d["rule"] for d in diffs))
    return res


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser()
    ap.add_argument("step", choices=["types", "predict", "evaluate"])
    a = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    return {"types": step_types, "predict": step_predict, "evaluate": step_evaluate}[a.step]()


if __name__ == "__main__":
    sys.exit(main())
