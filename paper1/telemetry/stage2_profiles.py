"""Stage 2 of the telemetry-profile study: collection profiles as filters on the data.

A profile only removes: whole events (the event filter) or fields of an event (the field
filter). It never adds or changes a value. Each rule is taken from a named, published source
recorded in telemetry/profiles.json with its version and SHA-256; the script refuses to run if
a source file on disk does not match.

Profiles, with the author's decisions of 2026-11-06:

    P1  audit policy: "Stronger Recommendation" of Microsoft's audit policy recommendations,
        Windows Server tab for a domain controller, Windows Client tab otherwise;
        Sysmon: sysmon-modular `sysmonconfig-excludes-only.xml`;
        PowerShell: Microsoft Security Baseline (Script Block Logging on, invocation
        start/stop off; Module Logging not set -> as collected, flagged);
        4688 command line: not set by any P1 source -> as collected, flagged.
    P2  audit policy: "Windows Default"; no Sysmon; PowerShell module and script block
        logging not enabled; 4688 command line not configured (default).
    P2b as P2, plus "Audit Process Creation" for success, the Microsoft Security Baseline
        value; 4688 therefore present, without its command line. Rules of category
        process_creation are evaluated on it in Stage 3 (windows_audit_pipeline).
    P3  as P1 except the Sysmon configuration: SwiftOnSecurity `sysmonconfig-export.xml`.

Host role: a computer is a domain controller if it logs a KDC event (Security 4768, 4769 or
4771, which only a domain controller's Kerberos service writes) or anything in the
`Directory Service` log; otherwise a client. An event with no computer name has an
undetermined role: the client tab is used, and the server tab is reported as a sensitivity.

Sysmon event types absent from a configuration (sysmon.md): 3 and 7 are "disabled by
default" and need explicit enabling -> dropped; the documentation says neither for the
others -> both variants are computed (`u` columns: those types dropped).

Scope: P2 and P2b only on the paired runs, those with both Sysmon and
Security (117 in D2, 88 in D3); P1 and P3 on every run; D1 has P1 and P3 only.

    python paper1/telemetry/stage2_profiles.py      # after stage1_datasets.py D1 D2 D3, stage1_addendum.py

Writes telemetry/results/stage2_profiles.json and, per dataset, one line per event of
data/external/normalized/<D>.jsonl to data/external/profiles/membership_<D>.tsv with the
columns of MEMBERSHIP_COLUMNS: 1 kept, 0 dropped, - not evaluated.
"""

from __future__ import annotations

import collections
import hashlib
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import paths  # noqa: E402  (the folders, from the command line)
SRC = paths.EXT / "profiles"
NORM = paths.EXT / "normalized"
RES = paths.RES
MANIFEST = paths.HERE / "profiles.json"

SEC = "Security"
SYSMON = "Microsoft-Windows-Sysmon/Operational"
PS_OP = "Microsoft-Windows-PowerShell/Operational"
PS_CLASSIC = "Windows PowerShell"


# ------------------------------------------------------------------ sources
def check_sources() -> dict:
    man = json.loads(MANIFEST.read_text(encoding="utf-8"))
    for k, v in man["sources"].items():
        got = hashlib.sha256((SRC / v["file"]).read_bytes()).hexdigest()
        if got != v["sha256"]:
            sys.exit(f"source {k}: {v['file']} has SHA-256 {got}, expected {v['sha256']}")
    return man


# ------------------------------------------------------------ audit policy
def audit_policy() -> dict:
    """tab -> subcategory -> column -> (success, failure) as the raw cell tokens
    ("Yes", "No", "DC", "IF", "" for an empty cell) of Audit-Policy-Recommendations.md."""
    t = (SRC / "Audit-Policy-Recommendations.md").read_text(encoding="utf-8")
    parts = re.split(r"\n# \[([^\]]+)\]\([^)]*\)\n", t)
    out = {}
    for tab, body in zip(parts[1::2], parts[2::2]):
        pol = {}
        for ln in body.splitlines():
            m = re.match(r"\|\s*Audit ([^|<]+?)\s*(?:<sup>\d</sup>)?\s*\|(.*)$", ln)
            if not m or m.group(1).startswith("Policy Category"):
                continue
            ticks = []
            rest = re.sub(r"`([^`]*)`",
                          lambda mm: (ticks.append(mm.group(1)) or f"@{len(ticks) - 1}@"),
                          m.group(2))
            cells = [c.strip() for c in rest.split("|")][:3]
            vals = []
            for c in cells:
                if c.startswith("@"):
                    sf = [x.strip() for x in ticks[int(c.strip("@"))].split("|")]
                    # One cell holds a bare `Yes` (MPSSVC Rule-Level Policy Change, Stronger,
                    # client tab): read as success only.
                    vals.append((sf[0], sf[1] if len(sf) > 1 else ""))
                else:
                    vals.append(("", ""))
            while len(vals) < 3:
                vals.append(("", ""))
            pol[m.group(1).strip()] = dict(zip(("default", "baseline", "stronger"), vals))
        out[tab] = pol
    return out


def on(token: str, role: str) -> bool:
    """A cell token for a host of the given role: `DC` is on only on a domain controller,
    `IF` (if needed) and an empty cell are off."""
    return token == "Yes" or (token == "DC" and role == "dc")


def task_names() -> tuple[dict, dict]:
    """Security task code -> subcategory, read off the events that carry both (NXLog's
    Category, the rendered <Task> of Splunk XML); EventID -> subcategory from Microsoft's
    WindowsSecurityAuditEvents.xlsx, used only for a code with no name in the data and an
    EventID the workbook gives exactly one subcategory."""
    names = collections.defaultdict(collections.Counter)
    for d in ("D1", "D2", "D3"):
        with (NORM / f"{d}.jsonl").open(encoding="utf-8") as fh:
            for ln in fh:
                if '"channel": "Security"' not in ln:
                    continue
                r = json.loads(ln)
                if r.get("task") is not None and r.get("task_name"):
                    names[r["task"]][r["task_name"]] += 1
    code = {}
    for c, cnt in names.items():
        if len(cnt) != 1:
            sys.exit(f"task code {c} carries more than one name in the data: {dict(cnt)}")
        code[c] = next(iter(cnt))
    import openpyxl
    wb = openpyxl.load_workbook(SRC / "WindowsSecurityAuditEvents.xlsx", read_only=True)
    by_eid = collections.defaultdict(set)
    for row in list(wb["Security Audit Events"].iter_rows(values_only=True))[1:]:
        if row[2] is not None:
            by_eid[int(row[2])].add(str(row[1]).strip())
    return code, {e: next(iter(v)) for e, v in by_eid.items() if len(v) == 1}


EVENTLOG_SERVICE = {1100, 1102, 1104, 1105, 1108}
ALIASES = {"Central Policy Staging": "Central Access Policy Staging"}
KDC_EVENTS = {4768, 4769, 4771}


def host_key(d: str, computer) -> str | None:
    if not computer:
        return None
    return f"{d}:{str(computer).strip().lower().split('.')[0]}"


def host_roles() -> tuple[dict, dict]:
    roles, why = {}, collections.Counter()
    for d in ("D1", "D2", "D3"):
        with (NORM / f"{d}.jsonl").open(encoding="utf-8") as fh:
            for ln in fh:
                r = json.loads(ln)
                h = host_key(d, r.get("computer"))
                if h is None:
                    continue
                roles.setdefault(h, "client")
                if (r["channel"] == SEC and r["event_id"] in KDC_EVENTS) or \
                        r["channel"] == "Directory Service":
                    roles[h] = "dc"
    return roles, why


# ---------------------------------------------------------------- Sysmon
SYSMON_TYPES = {
    "ProcessCreate": [1], "FileCreateTime": [2], "NetworkConnect": [3], "ProcessTerminate": [5],
    "DriverLoad": [6], "ImageLoad": [7], "CreateRemoteThread": [8], "RawAccessRead": [9],
    "ProcessAccess": [10], "FileCreate": [11], "RegistryEvent": [12, 13, 14],
    "FileCreateStreamHash": [15], "PipeEvent": [17, 18], "WmiEvent": [19, 20, 21],
    "DnsQuery": [22], "FileDelete": [23], "ClipboardChange": [24], "ProcessTampering": [25],
    "FileDeleteDetected": [26], "FileBlockExecutable": [27], "FileBlockShredding": [28],
    "FileExecutableDetected": [29]}
EID_TYPE = {e: t for t, es in SYSMON_TYPES.items() for e in es}
SYSMON_UNFILTERED = {4, 16, 255}          # service state, config change, error
SYSMON_OFF_BY_DEFAULT = {3, 7}            # sysmon.md: "disabled by default"
CONDITIONS = {"is", "is not", "is any", "contains", "contains any", "contains all", "excludes",
              "excludes any", "excludes all", "begin with", "end with", "not begin with",
              "not end with", "less than", "more than", "image"}


class Cond:
    __slots__ = ("field", "cond", "val", "parts")

    def __init__(self, field: str, cond: str, val: str):
        self.field, self.cond, self.val = field, cond.lower(), (val or "").lower()
        self.parts = [p for p in self.val.split(";") if p != ""]

    def match(self, fields: dict, stats: collections.Counter) -> bool:
        v = fields.get(self.field)
        if v is None:
            stats[f"condition on a field absent from the event: {self.field}"] += 1
            v = ""
        v = str(v).lower()
        c, x = self.cond, self.val
        if c == "is":
            return v == x
        if c == "is not":
            return v != x
        if c == "is any":
            return v in self.parts
        if c == "contains":
            return x in v
        if c == "contains any":
            return any(p in v for p in self.parts)
        if c == "contains all":
            return all(p in v for p in self.parts)
        if c == "excludes":
            return x not in v
        if c == "excludes any":
            return any(p not in v for p in self.parts)
        if c == "excludes all":
            return all(p not in v for p in self.parts)
        if c == "begin with":
            return v.startswith(x)
        if c == "end with":
            return v.endswith(x)
        if c == "not begin with":
            return not v.startswith(x)
        if c == "not end with":
            return not v.endswith(x)
        if c == "less than":
            return v < x
        if c == "more than":
            return v > x
        if c == "image":
            return v == x or v.rsplit("\\", 1)[-1] == x
        raise ValueError(c)


class Block:
    """One event-type element. `relation` is the groupRelation of its RuleGroup; None outside
    a RuleGroup, where rules on the same field are OR and on different fields AND (sysmon.md)."""

    def __init__(self, el, relation):
        self.onmatch = el.get("onmatch")
        self.relation = relation
        self.units = []
        self.unsupported = collections.Counter()
        for ch in el:
            if not isinstance(ch.tag, str):
                continue
            if ch.tag == "Rule":
                cs = [self._cond(c) for c in ch if isinstance(c.tag, str)]
                self.units.append(("rule", (ch.get("groupRelation") or "or").lower(),
                                   [c for c in cs if c]))
            else:
                c = self._cond(ch)
                if c:
                    self.units.append(("cond", c))

    def _cond(self, el):
        cond = (el.get("condition") or "is").lower()
        if cond not in CONDITIONS:
            self.unsupported[cond] += 1
            return None
        return Cond(el.tag, cond, el.text or "")

    def match(self, fields, stats) -> bool:
        if not self.units:
            return False

        def unit(u):
            if u[0] == "cond":
                return u[1].match(fields, stats)
            rel, cs = u[1], u[2]
            return all(c.match(fields, stats) for c in cs) if rel == "and" else \
                any(c.match(fields, stats) for c in cs)

        if self.relation == "and":
            return all(unit(u) for u in self.units)
        if self.relation == "or":
            return any(unit(u) for u in self.units)
        by_field = collections.defaultdict(list)
        rules = []
        for u in self.units:
            (by_field[u[1].field].append(u) if u[0] == "cond" else rules.append(u))
        return all(any(unit(u) for u in us) for us in by_field.values()) and \
            all(unit(u) for u in rules)


class SysmonConfig:
    def __init__(self, path: Path):
        root = ET.parse(path).getroot()
        self.schema = root.get("schemaversion")
        self.globals = {c.tag: (c.text or "").strip() for c in root
                        if isinstance(c.tag, str) and c.tag != "EventFiltering"}
        self.blocks = collections.defaultdict(list)
        self.unsupported = collections.Counter()
        for ch in root.find("EventFiltering"):
            if not isinstance(ch.tag, str):
                continue
            if ch.tag == "RuleGroup":
                rel = (ch.get("groupRelation") or "or").lower()
                for t in ch:
                    if isinstance(t.tag, str):
                        self._add(t, rel)
            else:
                self._add(ch, None)

    def _add(self, el, rel):
        b = Block(el, rel)
        self.unsupported.update(b.unsupported)
        self.blocks[el.tag].append(b)

    def keep(self, eid, fields, stats, undocumented="keep") -> tuple[bool, str | None]:
        if eid in SYSMON_UNFILTERED:
            return True, None
        t = EID_TYPE.get(eid)
        if t is None:
            stats[f"Sysmon EventID {eid} has no filter tag; kept"] += 1
            return True, None
        bs = self.blocks.get(t)
        if not bs:
            if eid in SYSMON_OFF_BY_DEFAULT:
                return False, "sysmon: type not in the configuration, disabled by default"
            stats[f"Sysmon {t} ({eid}) not in the configuration (undocumented default)"] += 1
            if undocumented == "drop":
                return False, "sysmon: type not in the configuration (undocumented default)"
            return True, None
        if any(b.match(fields, stats) for b in bs if b.onmatch == "exclude"):
            return False, "sysmon: excluded by a rule"
        inc = [b for b in bs if b.onmatch == "include"]
        if inc and not any(b.match(fields, stats) for b in inc):
            return False, "sysmon: not matched by an include rule"
        return True, None


# --------------------------------------------------------------- profiles
PROFILES = {
    "P1": {"audit": "stronger", "process_creation": None, "cmdline_4688": "as collected",
           "sysmon": "sysmon_modular", "powershell": "baseline"},
    "P2": {"audit": "default", "process_creation": None, "cmdline_4688": "removed",
           "sysmon": None, "powershell": "windows default"},
    "P2b": {"audit": "default", "process_creation": ("Yes", ""), "cmdline_4688": "removed",
            "sysmon": None, "powershell": "windows default"},
    "P3": {"audit": "stronger", "process_creation": None, "cmdline_4688": "as collected",
           "sysmon": "swift", "powershell": "baseline"},
}
# Windows PowerShell 5.1 events that exist only when module or script block logging is on
# (about_Logging): 4103 module logging, 4104 script block logging, 4105/4106 script block
# invocation start/stop; 800 in the classic log is pipeline execution, written by module
# logging. Microsoft Security Baseline (Windows 10 22H2, Windows Server 2022): Script Block
# Logging Enabled, "Log script block invocation start / stop events" deleted, Module Logging
# not set.
PS_LOGGING_ONLY = {(PS_OP, 4103), (PS_OP, 4104), (PS_OP, 4105), (PS_OP, 4106), (PS_CLASSIC, 800)}
PS_BASELINE_OFF = {(PS_OP, 4105), (PS_OP, 4106)}
PS_BASELINE_NOT_SET = {(PS_OP, 4103), (PS_CLASSIC, 800)}

# Column order of the membership files. `u`: Sysmon types with an undocumented default
# dropped; `s`: server tab for hosts whose role is undetermined.
MEMBERSHIP_COLUMNS = ["P1", "P1u", "P1s", "P2", "P2b", "P3", "P3u", "P3s"]
VARIANTS = {"P1": ("P1", "keep", False), "P1u": ("P1", "drop", False),
            "P1s": ("P1", "keep", True), "P2": ("P2", "keep", False),
            "P2b": ("P2b", "keep", False), "P3": ("P3", "keep", False),
            "P3u": ("P3", "drop", False), "P3s": ("P3", "keep", True)}


class Evaluator:
    def __init__(self):
        self.man = check_sources()
        self.policy = audit_policy()
        self.task_code, self.eid_sub = task_names()
        self.roles, _ = host_roles()
        self.sysmon = {"sysmon_modular": SysmonConfig(SRC / "sysmonconfig-excludes-only.xml"),
                       "swift": SysmonConfig(SRC / "swift-sysmonconfig-export.xml")}

    def subcategory(self, r, stats) -> str | None:
        if r.get("task") in self.task_code:
            return self.task_code[r["task"]]
        if r.get("task_name"):
            return r["task_name"]
        if r["event_id"] in self.eid_sub:
            stats["Security: subcategory from the EventID table (task code without a name)"] += 1
            return self.eid_sub[r["event_id"]]
        return None

    def setting(self, sub, column, role, server_for_unknown):
        tab = "Windows Server" if role == "dc" or (role is None and server_for_unknown) \
            else "Windows Client"
        pol = self.policy[tab]
        cell = pol.get(sub)
        if cell is None and " / " in sub:
            parts = [pol.get(x.strip()) for x in sub.split(" / ")]
            if all(parts):
                return tuple(any(on(pp[column][i], role or "member") for pp in parts)
                             for i in (0, 1))
        if cell is None:
            return None
        return tuple(on(cell[column][i], role or "member") for i in (0, 1))

    def view(self, d, r, variant: str, stats, ps_warning_kept=False):
        """-> (kept, reason, removed_fields) for one event under one profile variant."""
        pname, undocumented, server_unknown = VARIANTS[variant]
        p = PROFILES[pname]
        ch, eid = r["channel"], r["event_id"]
        removed = []
        if ch == SEC:
            if eid in EVENTLOG_SERVICE:
                return True, None, removed
            sub = self.subcategory(r, stats)
            h = host_key(d, r.get("computer"))
            role = self.roles.get(h) if h else None
            if role is None:
                stats["Security: host role undetermined (no computer name); client tab"] += 1
            if sub is None:
                stats["Security: subcategory unknown; kept"] += 1
            else:
                sub = ALIASES.get(sub, sub)
                if sub == "Process Creation" and p["process_creation"]:
                    s, f = (x == "Yes" for x in p["process_creation"])
                else:
                    st = self.setting(sub, p["audit"], role, server_unknown)
                    if st is None:
                        stats[f"Security: subcategory not in the recommendations ({sub}); "
                              f"not collected"] += 1
                        s, f = False, False
                    else:
                        s, f = st
                ar = r.get("audit_result")
                if ar is None:
                    stats["Security: audit result unknown; kept if either is audited"] += 1
                    keep = s or f
                else:
                    keep = s if ar == "success" else f
                if not keep:
                    return False, f"audit: {sub} not audited for {ar or 'either result'}", removed
            if eid == 4688:
                if p["cmdline_4688"] == "removed":
                    if "CommandLine" in r["fields"]:
                        removed.append("CommandLine")
                else:
                    stats["4688 command line: not set by the profile's sources; as collected"] += 1
            return True, None, removed
        if ch == SYSMON:
            if p["sysmon"] is None:
                return False, "sysmon: not installed", removed
            cfg = self.sysmon[p["sysmon"]]
            kept, why = cfg.keep(eid, r["fields"], stats, undocumented)
            if not kept:
                return False, why, removed
            if eid == 3 and cfg.globals.get("DnsLookup", "").lower() == "false":
                removed += [f for f in ("SourceHostname", "DestinationHostname")
                            if f in r["fields"]]
            return True, None, removed
        if ch in (PS_OP, PS_CLASSIC):
            key = (ch, eid)
            if p["powershell"] == "windows default" and key in PS_LOGGING_ONLY:
                if ps_warning_kept and key == (PS_OP, 4104) and r.get("level") == 3:
                    return True, None, removed
                return False, "powershell: module / script block logging not enabled", removed
            if p["powershell"] == "baseline":
                if key in PS_BASELINE_OFF:
                    return False, "powershell: script block invocation logging off (baseline)", \
                        removed
                if key in PS_BASELINE_NOT_SET:
                    stats["PowerShell: module logging not set by the baseline; as collected"] += 1
        return True, None, removed


# ------------------------------------------------------------------ driver
def run_of(d: str, f: str) -> str:
    if d == "D3":
        return f.rsplit("/", 1)[0]
    if d == "D2":
        return f.split(":", 1)[0]
    return f


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ev = Evaluator()
    add = json.loads((RES / "stage1_addendum.json").read_text(encoding="utf-8"))
    paired = {d: set(add["runs"][d]["both_runs"]) for d in ("D2", "D3")}
    role_count = collections.Counter(ev.roles.values())
    out = {"profiles": PROFILES, "variants": VARIANTS, "membership_columns": MEMBERSHIP_COLUMNS,
           "sources": ev.man["sources"],
           "host_roles": {"rule": "dc if the host logs Security 4768/4769/4771 or the "
                                  "Directory Service log; client otherwise",
                          "counts": dict(role_count),
                          "dc_hosts": sorted(h for h, r in ev.roles.items() if r == "dc")},
           "sysmon_configs": {k: {"schemaversion": c.schema, "globals": c.globals,
                                  "event_types": {t: [b.onmatch for b in bs]
                                                  for t, bs in sorted(c.blocks.items())},
                                  "unsupported_conditions": dict(c.unsupported)}
                              for k, c in ev.sysmon.items()},
           "audit_policy": ev.policy, "task_code_names": ev.task_code, "datasets": {}}
    paired_variants = ("P1", "P1u", "P2", "P2b", "P3", "P3u")
    all_variants = ("P1", "P1u", "P1s", "P3", "P3u", "P3s")
    for d in ("D1", "D2", "D3"):
        scopes = {"all": all_variants}
        if d != "D1":
            scopes["paired"] = paired_variants
        agg = {s: {v: {"in": 0, "kept": 0, "dropped": collections.Counter(),
                       "dropped_by_event": collections.Counter(),
                       "fields_removed": collections.Counter(), "notes": collections.Counter()}
                   for v in vs} for s, vs in scopes.items()}
        sens = {p: {"in": 0, "kept": 0} for p in ("P2", "P2b")} if d != "D1" else None
        with (SRC / f"membership_{d}.tsv").open("w", encoding="utf-8") as mem, \
                (NORM / f"{d}.jsonl").open(encoding="utf-8") as fh:
            mem.write("\t".join(MEMBERSHIP_COLUMNS) + "\n")
            for ln in fh:
                r = json.loads(ln)
                is_paired = d != "D1" and run_of(d, r["file"]) in paired[d]
                row = {}
                for v in MEMBERSHIP_COLUMNS:
                    in_all = v in all_variants
                    in_paired = is_paired and v in paired_variants
                    if not in_all and not in_paired:
                        row[v] = "-"
                        continue
                    stats = collections.Counter()
                    kept, why, removed = ev.view(d, r, v, stats)
                    row[v] = "1" if kept else "0"
                    for s, vs in scopes.items():
                        if v not in vs or (s == "paired" and not is_paired):
                            continue
                        a = agg[s][v]
                        a["in"] += 1
                        a["notes"].update(stats)
                        if kept:
                            a["kept"] += 1
                            for f in removed:
                                a["fields_removed"][f"{r['channel']} {r['event_id']}: {f}"] += 1
                        else:
                            a["dropped"][why] += 1
                            a["dropped_by_event"][f"{r['channel']} {r['event_id']}"] += 1
                if sens is not None and is_paired:
                    for p in ("P2", "P2b"):
                        k, _w, _r = ev.view(d, r, p, collections.Counter(), ps_warning_kept=True)
                        sens[p]["in"] += 1
                        sens[p]["kept"] += k
                mem.write("\t".join(row[v] for v in MEMBERSHIP_COLUMNS) + "\n")
        res = {s: {v: {"events": a["in"], "kept": a["kept"], "dropped": a["in"] - a["kept"],
                       "dropped_by_reason": dict(a["dropped"].most_common()),
                       "dropped_by_event": dict(a["dropped_by_event"].most_common()),
                       "fields_removed_by_event": dict(a["fields_removed"].most_common()),
                       "notes": dict(a["notes"].most_common())}
                   for v, a in vs.items()} for s, vs in agg.items()}
        if sens is not None:
            res["sensitivity_keep_warning_4104"] = sens
        out["datasets"][d] = res
        for s, vs in res.items():
            if not s.startswith("sens"):
                print(d, s, {v: (x["events"], x["kept"]) for v, x in vs.items()})
    (RES / "stage2_profiles.json").write_text(json.dumps(out, ensure_ascii=False, indent=1),
                                              encoding="utf-8")
    print("host roles:", dict(role_count))
    return 0


if __name__ == "__main__":
    sys.exit(main())
