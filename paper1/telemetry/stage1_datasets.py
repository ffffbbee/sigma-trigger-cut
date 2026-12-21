"""Stage 1 of the telemetry-profile study: inventory and normalisation of the datasets.

Reads the downloaded archives under data/external/ (git-ignored) directly, without
unpacking them to disk: antivirus software may remove members of D2 on extraction (two
Empire samples, on 2026-11-06), and a count that depends on the antivirus is not
reproducible. The archive and its SHA-256 are the input; nothing else is.

Writes one normalised JSONL per dataset to data/external/normalized/ and the numbers the
Stage 1 counts to telemetry/results/stage1_<id>.json. Nothing here touches the first
paper's code.

Normalised record, one per event, original field names kept:

    {"dataset", "file", "format", "channel", "event_id", "provider", "fields": {...}}

`format` and `provider` are outside the format the task names. `format` says which reader
produced the record, because the sources differ in how faithfully they keep the event's own
fields; `provider` is kept because Sigma rules select on it (Provider_Name) and it is not an
EventData field. `fields` holds only the event's own data:

* D1, EVTX: the named <Data> elements of <EventData>, or the children of the single element
  under <UserData>. System attributes are not fields.
* D2, five source formats, each read by its own rule (see D2_FORMATS below):
  - winlogbeat 6.x: the `event_data` object;
  - Sentinel SecurityEvent: the named <Data> elements of the `EventData` XML string;
  - Sentinel WindowsEvent: the `EventData` JSON string;
  - NXLog im_msvistalog and a flat JSON with TimeCreated: every top-level key except the
    envelope the collector adds. There the event's data sits beside the envelope, so a key
    in both places cannot be told apart; such keys are counted, not guessed.
  Records that are not Windows events (Linux syslog/auditd in the Log4Shell set) are
  counted and not written.

    python paper1/telemetry/stage1_datasets.py D1
    python paper1/telemetry/stage1_datasets.py D2
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import io
import json
import re
import sys
import tarfile
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import paths  # noqa: E402  (the folders, from the command line)
EXT = paths.EXT
NORM = EXT / "normalized"
RES = paths.RES

ARCHIVES = {
    "D1": EXT / "D1" / "EVTX-ATTACK-SAMPLES-4ceed2f.zip",
    "D2": EXT / "D2" / "Security-Datasets-d9d40ef.zip",
}

# Envelope of the two flat formats: keys the collector writes from <System>, from the
# rendering of the event, or on the way through Logstash. For NXLog the list is the
# im_msvistalog field list (https://docs.nxlog.co/refman/current/im/msvistalog.html) plus
# the Logstash keys seen in the files; for the TimeCreated format it is the set of keys
# present in at least 77% of its (channel, EventID) pairs.
ENVELOPE_NX = {
    "EventTime", "EventReceivedTime", "Hostname", "Keywords", "SeverityValue", "Severity",
    "EventID", "SourceName", "ProviderGuid", "Version", "Task", "OpcodeValue", "Opcode",
    "RecordNumber", "ActivityID", "RelatedActivityID", "ExecutionProcessID", "ThreadID",
    "Channel", "Domain", "AccountName", "UserID", "AccountType", "Category", "Message",
    "SourceModuleName", "SourceModuleType",
    "@timestamp", "@version", "host", "port", "tags", "EventTypeOrignal", "type",
}
ENVELOPE_TC = {
    "Channel", "Hostname", "TimeCreated", "EventID", "Message", "Task", "SourceName", "Level",
    "Keywords", "@timestamp", "ProviderGuid", "ProviderName",
}


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def text(v):
    """An EVTX JSON value: a scalar, or {'#text': ..., '#attributes': ...}."""
    if isinstance(v, dict):
        return v.get("#text")
    return v


# Two values of <System> kept outside `fields` for Stage 2: the audit result (the Audit
# Success / Audit Failure bits of Keywords), which decides whether a Security event is
# collected under a subcategory set for success or failure only, and the level, which decides
# whether PowerShell 4104 is the warning-level record Windows writes even with script block
# logging off. Neither is an EventData field, so neither goes into `fields`.
KW_SUCCESS, KW_FAILURE = 0x0020000000000000, 0x0010000000000000
NX_LEVEL = {"CRITICAL": 1, "ERROR": 2, "WARNING": 3, "INFO": 4, "DEBUG": 5}


def audit_result(keywords) -> str | None:
    if keywords is None or keywords == "":
        return None
    if isinstance(keywords, list):
        t = " ".join(str(k) for k in keywords).lower()
        return "success" if "audit success" in t else "failure" if "audit failure" in t else None
    if isinstance(keywords, str) and not keywords.strip().lstrip("-").isdigit():
        t = keywords.strip().lower()
        if t.startswith("0x"):
            k = int(t, 16)
        elif "audit success" in t:
            return "success"
        elif "audit failure" in t:
            return "failure"
        else:
            return None
    else:
        k = int(keywords) & 0xFFFFFFFFFFFFFFFF
    return "success" if k & KW_SUCCESS else "failure" if k & KW_FAILURE else None


def as_int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return v


class NullOut:
    def write(self, _s):
        pass


class Stats:
    def __init__(self, dsid: str, label: str | None = None):
        self.dsid = dsid
        self.label = label or dsid
        self.files = 0
        self.files_with_events = 0
        self.events = 0
        self.channels = collections.Counter()
        self.event_ids = collections.Counter()          # (channel, event_id)
        self.failures = collections.Counter()           # cause -> count
        self.failure_examples = collections.defaultdict(list)
        self.skipped = collections.Counter()            # not failures: excluded by rule
        self.formats = collections.Counter()            # format -> events
        self.format_files = collections.Counter()       # format -> files
        self.field_forms = collections.Counter()
        self.field_names = collections.Counter()        # (channel, field) -> events
        self.shadow = collections.Counter()             # envelope key seen, by format
        self.meta = collections.Counter()               # audit_result values seen

    def fail(self, cause: str, where: str, n: int = 1):
        self.failures[cause] += n
        if len(self.failure_examples[cause]) < 10:
            self.failure_examples[cause].append(where)

    def add(self, out, file, fmt, channel, event_id, provider, fields: dict,
            meta: dict | None = None):
        self.events += 1
        meta = meta or {}
        self.meta[("audit_result", meta.get("audit_result"))] += 1
        self.formats[fmt] += 1
        self.channels[channel] += 1
        self.event_ids[(channel, event_id)] += 1
        for k in fields:
            self.field_names[(channel, k)] += 1
        out.write(json.dumps({"dataset": self.dsid, "file": file, "format": fmt,
                              "channel": channel, "event_id": event_id,
                              "provider": provider,
                              "audit_result": meta.get("audit_result"),
                              "level": meta.get("level"), "task": meta.get("task"),
                              "task_name": meta.get("task_name"),
                              "computer": meta.get("computer"), "fields": fields},
                             ensure_ascii=False) + "\n")

    def dump(self, extra: dict):
        top = collections.Counter()
        for (_c, e), n in self.event_ids.items():
            top[e] += n
        res = {
            "dataset": self.dsid, **extra,
            "files_read": self.files, "files_with_events": self.files_with_events,
            "events": self.events,
            "formats_events": dict(self.formats.most_common()),
            "formats_files": dict(self.format_files.most_common()),
            "channels": {str(k): v for k, v in self.channels.most_common()},
            "event_ids_top20": [[e, n] for e, n in top.most_common(20)],
            "event_ids_by_channel_top20": [[c, e, n] for (c, e), n in
                                           self.event_ids.most_common(20)],
            "distinct_event_ids": len(top),
            "distinct_channel_event_ids": len(self.event_ids),
            "parse_failures": dict(self.failures),
            "parse_failure_examples": dict(self.failure_examples),
            "skipped_by_rule": dict(self.skipped),
            "audit_result_values": {str(v): n for (_k, v), n in self.meta.items()},
            "field_forms": dict(self.field_forms),
            "field_names_by_channel": {
                str(c): dict(sorted(((f, n) for (cc, f), n in self.field_names.items()
                                     if cc == c), key=lambda x: -x[1]))
                for c in self.channels},
        }
        RES.mkdir(parents=True, exist_ok=True)
        p = RES / f"stage1_{self.label}.json"
        p.write_text(json.dumps(res, ensure_ascii=False, indent=1), encoding="utf-8")
        print(f"{self.label}: {self.files} files, {self.events} events, "
              f"{len(self.channels)} channels, failures {dict(self.failures)}, "
              f"skipped {dict(self.skipped)} -> {paths.label(p)}")


# --------------------------------------------------------------------------- D1: EVTX
def d1():
    import evtx
    st = Stats("D1")
    etw, etw_prov = collections.Counter(), collections.Counter()
    za = zipfile.ZipFile(ARCHIVES["D1"])
    NORM.mkdir(parents=True, exist_ok=True)
    with (NORM / "D1.jsonl").open("w", encoding="utf-8") as out:
        for name in sorted(za.namelist()):
            if not name.lower().endswith(".evtx"):
                continue
            rel = name.split("/", 1)[1]
            st.files += 1
            st.format_files["EVTX"] += 1
            n0 = st.events
            try:
                recs = evtx.PyEvtxParser(io.BytesIO(za.read(name))).records_json()
                while True:
                    try:
                        r = next(recs)
                    except StopIteration:
                        break
                    except Exception as e:                       # noqa: BLE001
                        st.fail(f"record: {type(e).__name__}", rel)
                        continue
                    ev = json.loads(r["data"])["Event"]
                    sysd = ev.get("System") or {}
                    prov = ((sysd.get("Provider") or {}).get("#attributes") or {}).get("Name")
                    fields, form = {}, "no EventData/UserData"
                    ed, ud = ev.get("EventData"), ev.get("UserData")
                    if isinstance(ed, dict):
                        named = {k: text(v) for k, v in ed.items()
                                 if not k.startswith("#") and k != "Data"}
                        if named:
                            fields, form = named, "EventData named"
                        else:
                            form = "EventData unnamed or empty"
                    elif isinstance(ud, dict):
                        inner = [v for k, v in ud.items() if not k.startswith("#")]
                        if len(inner) == 1 and isinstance(inner[0], dict):
                            fields = {k: text(v) for k, v in inner[0].items()
                                      if not k.startswith("#")}
                            form = "UserData element"
                        else:
                            form = "UserData other"
                    if not sysd.get("Channel"):
                        # An ETW trace saved as EVTX (Microsoft-Windows-RPC in PetitPotam and
                        # Zerologon): no event log channel, so no collection profile -- audit
                        # policy or Sysmon -- produces it. Excluded by the author's decision of
                        # 2026-11-06 and counted.
                        st.skipped["ETW trace without an event log channel"] += 1
                        etw[rel] += 1
                        etw_prov[prov] += 1
                        continue
                    st.field_forms[form] += 1
                    st.add(out, rel, "EVTX", sysd.get("Channel"),
                           as_int(text(sysd.get("EventID"))), prov, fields,
                           {"audit_result": audit_result(text(sysd.get("Keywords"))),
                            "level": as_int(text(sysd.get("Level"))),
                            "task": as_int(text(sysd.get("Task"))),
                            "computer": text(sysd.get("Computer"))})
            except Exception as e:                               # noqa: BLE001
                st.fail(f"file: {type(e).__name__}: {e}"[:120], rel)
            if st.events > n0:
                st.files_with_events += 1
            elif rel in etw:
                st.skipped["file holding only an ETW trace"] += 1
    st.dump({"archive": ARCHIVES["D1"].name, "archive_sha256": sha256(ARCHIVES["D1"]),
             "parser": "evtx (pyevtx-rs) 0.8.9", "source_format": "EVTX",
             "excluded_etw_by_file": dict(etw), "excluded_etw_by_provider": dict(etw_prov)})


# ------------------------------------------------------------------- D2: five formats
RAW = "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/"


def d2_selection(za: zipfile.ZipFile):
    """Every file of type Host listed in the metadata of a dataset whose platform includes
    Windows, resolved in the archive case-insensitively (the Log4Shell metadata writes
    `log4shell` for the directory `Log4Shell`). Read off the metadata, not chosen."""
    import yaml
    names = za.namelist()
    pre = names[0].split("/")[0] + "/"
    low = {n.lower(): n for n in names}
    sel, missing = {}, []
    for n in sorted(names):
        if "/_metadata/" not in n or not n.endswith(".yaml"):
            continue
        d = yaml.safe_load(za.read(n))
        if "Windows" not in (d.get("platform") or []):
            continue
        for f in d.get("files") or []:
            if str(f.get("type")).lower() != "host":
                continue
            link = f.get("link") or ""
            k = low.get((pre + link[len(RAW):]).lower()) if link.startswith(RAW) else None
            if k:
                sel.setdefault(k, []).append(d.get("id"))
            else:
                missing.append([d.get("id"), link])
    return sel, missing


def members(blob: bytes, name: str):
    if name.lower().endswith((".tar.gz", ".tgz")):
        t = tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz")
        for m in t.getmembers():
            if m.isfile():
                yield m.name, t.extractfile(m).read()
    else:
        zf = zipfile.ZipFile(io.BytesIO(blob))
        for m in zf.namelist():
            if not m.endswith("/"):
                yield m, zf.read(m)


def xml_data(s: str) -> dict:
    root = ET.fromstring(s)
    return {d.get("Name"): (d.text or "") for d in root.iter() if d.tag.endswith("Data")
            and d.get("Name") is not None}


def classify(r: dict) -> str:
    if "@metadata" in r and "event_data" in r or "log_name" in r:
        return "winlogbeat"
    if "TenantId" in r:
        if r.get("Type") == "SecurityEvent":
            return "sentinel-SecurityEvent"
        if r.get("Type") == "WindowsEvent":
            return "sentinel-WindowsEvent"
        if r.get("Type") == "Event":
            return "sentinel-Event"
        if r.get("Type") == "Syslog" or "Facility" in r or "SyslogMessage" in r:
            return "syslog (not Windows)"
        return f"sentinel-{r.get('Type')}"
    if "SourceModuleType" in r:
        return "nxlog"
    if "TimeCreated" in r:
        return "flat-TimeCreated"
    return "unknown"


def read_d2(r: dict, fmt: str, st: Stats):
    """-> (channel, event_id, provider, fields) or None when the record has no event."""
    if fmt == "winlogbeat":
        ed = r.get("event_data") or {}
        st.field_forms["winlogbeat event_data" if ed else "winlogbeat no event_data"] += 1
        return (r.get("log_name"), as_int(r.get("event_id")), r.get("source_name"),
                dict(ed), set())
    if fmt == "sentinel-SecurityEvent":
        ed = r.get("EventData")
        fields = xml_data(ed) if ed else {}
        st.field_forms["Sentinel EventData XML" if fields else "Sentinel no EventData"] += 1
        return (r.get("Channel"), as_int(r.get("EventID")), r.get("EventSourceName"), fields, set())
    if fmt == "sentinel-WindowsEvent":
        ed = r.get("EventData")
        fields = json.loads(ed) if isinstance(ed, str) and ed else (ed or {})
        st.field_forms["Sentinel EventData JSON" if fields else "Sentinel no EventData"] += 1
        return (r.get("Channel"), as_int(r.get("EventID")), r.get("Provider"), fields, set())
    if fmt == "sentinel-Event":
        # The Log Analytics Event table keeps the parameters unnamed (ParameterXml): the
        # event is present but no field name survives.
        st.field_forms["Sentinel Event table: parameters unnamed"] += 1
        return (r.get("EventLog"), as_int(r.get("EventID")), r.get("Source"), {}, set())
    if fmt in ("nxlog", "flat-TimeCreated"):
        env = ENVELOPE_NX if fmt == "nxlog" else ENVELOPE_TC
        # NXLog writes its own EventType (INFO, AUDIT_SUCCESS...). Where Logstash moved it
        # to EventTypeOrignal, the EventType left is the event's own (Sysmon 12-14).
        own_et = fmt == "nxlog" and "EventTypeOrignal" in r
        fields = {k: v for k, v in r.items()
                  if k not in env and not (k == "EventType" and fmt == "nxlog" and not own_et)}
        dropped = {k for k in r if k not in fields}
        for k in dropped:
            st.shadow[(fmt, k)] += 1
        st.field_forms[f"{fmt}: top-level keys minus envelope"] += 1
        return (r.get("Channel"), as_int(r.get("EventID")), r.get("SourceName"), fields,
                dropped)
    return None


# Decisions of the author, 2026-11-06:
# * `security` and `Security` are one channel, written `Security`;
# * the GoldenSAML set is excluded: its rows are already flattened and partly renamed in
#   Sentinel (ProcessId_dynamic, Protocol_string), so they are not raw events;
# * an event is ambiguous when the collector's envelope took a key that, for the same
#   channel and EventID, is a real EventData field in the EVTX reference (D1). Ambiguous
#   events are kept out of D2.jsonl and the main numbers, written to D2_ambiguous.jsonl, and
#   the numbers are given again with them included, as a robustness check.
CHANNEL_CANON = {"security": "Security"}
EXCLUDE_D2 = {"datasets/compound/GoldenSAMLADFSMailAccess/":
              "GoldenSAML: Sentinel rows already flattened and renamed, not raw events"}


def d1_reference() -> dict:
    """(channel, EventID) -> EventData names seen in D1, the EVTX reference."""
    p = NORM / "D1.jsonl"
    if not p.exists():
        sys.exit("D2 needs the D1 reference: run `stage1_datasets.py D1` first")
    ref = collections.defaultdict(set)
    with p.open(encoding="utf-8") as fh:
        for ln in fh:
            r = json.loads(ln)
            ref[(r["channel"], r["event_id"])].update(r["fields"])
    return ref


def d2_meta(r: dict, fmt: str) -> dict:
    if fmt == "winlogbeat":
        return {"audit_result": audit_result(r.get("keywords")),
                "level": {"information": 4, "warning": 3, "error": 2, "critical": 1}.get(
                    str(r.get("level", "")).lower()),
                "task_name": r.get("task"), "computer": r.get("computer_name")}
    if fmt == "nxlog":
        # NXLog's own EventType is AUDIT_SUCCESS / AUDIT_FAILURE for Security; Logstash may have
        # moved it to EventTypeOrignal. Keywords is the signed 64-bit value.
        et = r.get("EventTypeOrignal") or r.get("EventType")
        ar = {"AUDIT_SUCCESS": "success", "AUDIT_FAILURE": "failure"}.get(str(et))
        return {"audit_result": ar or audit_result(r.get("Keywords")),
                "level": NX_LEVEL.get(str(r.get("Severity", "")).upper()),
                "task": as_int(r.get("Task")), "task_name": r.get("Category"),
                "computer": r.get("Hostname")}
    if fmt == "flat-TimeCreated":
        return {"audit_result": audit_result(r.get("Keywords")), "level": as_int(r.get("Level")),
                "task": as_int(r.get("Task")), "computer": r.get("Hostname")}
    if fmt.startswith("sentinel"):
        return {"audit_result": None, "level": as_int(r.get("Level") or r.get("EventLevel")),
                "task": as_int(r.get("Task")), "computer": r.get("Computer")}
    return {}


def d2():
    st = Stats("D2")
    st_all = Stats("D2", "D2_with_ambiguous")
    ref = d1_reference()
    ambiguous = collections.Counter()
    canon = collections.Counter()
    za = zipfile.ZipFile(ARCHIVES["D2"])
    sel, missing = d2_selection(za)
    NORM.mkdir(parents=True, exist_ok=True)
    with (NORM / "D2.jsonl").open("w", encoding="utf-8") as out,             (NORM / "D2_ambiguous.jsonl").open("w", encoding="utf-8") as out_amb:
        for k in sorted(sel):
            rel = k.split("/", 1)[1]
            why = next((v for pre, v in EXCLUDE_D2.items() if rel.startswith(pre)), None)
            if why:
                st.skipped[f"file excluded: {why}"] += 1
                continue
            st.files += 1
            st_all.files += 1
            n0 = st.events
            fmts_here = set()
            try:
                mem = list(members(za.read(k), k))
            except Exception as e:                               # noqa: BLE001
                st.fail(f"archive: {type(e).__name__}", rel)
                continue
            for m, blob in mem:
                if "__MACOSX/" in m or Path(m).name.startswith("._"):
                    st.skipped["macOS resource-fork member"] += 1
                    continue
                if not m.lower().endswith(".json"):
                    st.skipped[f"non-JSON member listed as Host ({Path(m).suffix})"] += 1
                    continue
                for ln, raw in enumerate(blob.decode("utf-8", "replace").splitlines(), 1):
                    raw = raw.strip()
                    if not raw:
                        continue
                    where = f"{rel}:{m}:{ln}"
                    try:
                        r = json.loads(raw)
                    except Exception:                            # noqa: BLE001
                        st.fail("line is not JSON", where)
                        continue
                    if not isinstance(r, dict):
                        st.fail("JSON value is not an object", where)
                        continue
                    fmt = classify(r)
                    if fmt == "syslog (not Windows)":
                        st.skipped["Linux syslog/auditd record"] += 1
                        continue
                    try:
                        got = read_d2(r, fmt, st)
                    except Exception as e:                       # noqa: BLE001
                        st.fail(f"{fmt}: {type(e).__name__}", where)
                        continue
                    if got is None:
                        st.fail(f"unrecognised record format ({fmt})", where)
                        continue
                    ch, eid, prov, fields, dropped = got
                    if ch is None or eid is None:
                        st.fail(f"{fmt}: no channel or EventID", where)
                        continue
                    if ch in CHANNEL_CANON:
                        canon[f"{ch} -> {CHANNEL_CANON[ch]}"] += 1
                        ch = CHANNEL_CANON[ch]
                    fmts_here.add(fmt)
                    clash = sorted(dropped & ref.get((ch, eid), set()))
                    meta = d2_meta(r, fmt)
                    st_all.add(out_amb if clash else NullOut(), f"{rel}:{m}", fmt, ch, eid,
                               prov, fields, meta)
                    if clash:
                        for c in clash:
                            ambiguous[f"{fmt} | {ch} {eid} | {c}"] += 1
                        continue
                    st.add(out, f"{rel}:{m}", fmt, ch, eid, prov, fields, meta)
            for f in fmts_here:
                st.format_files[f] += 1
            if st.events > n0:
                st.files_with_events += 1
            else:
                st.skipped["selected file with no Windows event"] += 1
    st_all.failures, st_all.skipped = st.failures, st.skipped
    st_all.files_with_events = st.files_with_events
    st_all.format_files = st.format_files
    st_all.dump({"note": "robustness check: the main D2 numbers with the ambiguous events "
                 "included"})
    st.dump({"channel_canonicalised": dict(canon),
             "ambiguous_events": sum(ambiguous.values()) and st_all.events - st.events,
             "ambiguous_by_format_event_field": dict(ambiguous.most_common()),"archive": ARCHIVES["D2"].name, "archive_sha256": sha256(ARCHIVES["D2"]),
             "selection": "every 'Host' file in the metadata of a Windows-platform dataset",
             "selected_files": len(sel), "metadata_links_missing": missing,
             "envelope_nxlog": sorted(ENVELOPE_NX),
             "envelope_flat_TimeCreated": sorted(ENVELOPE_TC),
             "envelope_keys_seen": {f"{f}:{k}": n for (f, k), n in sorted(st.shadow.items())}})


# ------------------------------------------------------- D3: Splunk XmlWinEventLog
def d3():
    """Variant E' of attack_data, read from the files stage1_d3_fetch.py verified. A file
    stored once per content hash is read once: several repository paths can hold the same
    bytes, and reading each would count its events twice."""
    man = json.loads((RES / "stage1_D3_fetch.json").read_text(encoding="utf-8"))
    st = Stats("D3")
    by_oid = collections.defaultdict(list)
    for r in man["manifest"]:
        if r["status"] in ("present", "downloaded"):
            by_oid[r["sha256"]].append(r)
    st.skipped["duplicate path of an already read file"] = sum(len(v) - 1 for v in by_oid.values())
    st.skipped["selected file not verified (not read)"] = sum(
        1 for r in man["manifest"] if r["status"] not in ("present", "downloaded"))
    ev_re = re.compile(rb"<Event[ >].*?</Event>", re.S)
    NORM.mkdir(parents=True, exist_ok=True)
    with (NORM / "D3.jsonl").open("w", encoding="utf-8") as out:
        for oid, rows in sorted(by_oid.items(), key=lambda x: x[1][0]["path"]):
            rel = rows[0]["path"]
            st.files += 1
            st.format_files["XmlWinEventLog"] += 1
            n0 = st.events
            try:
                blob = (EXT / "D3" / "files" / f"{oid}.log").read_bytes()
            except OSError as e:
                st.fail(f"file unreadable: {type(e).__name__}", rel)
                continue
            for m in ev_re.finditer(blob):
                try:
                    root = ET.fromstring(m.group(0))
                except ET.ParseError:
                    st.fail("event XML does not parse", rel)
                    continue
                ns = lambda t: [c for c in root.iter() if c.tag.split("}")[-1] == t]  # noqa: E731
                ch = next((c.text for c in ns("Channel")), None)
                eid = next((c.text for c in ns("EventID")), None)
                prov = next((c.get("Name") for c in ns("Provider")), None)
                ed = ns("EventData")
                ud = ns("UserData")
                if ed:
                    fields = {d.get("Name"): (d.text or "") for d in ed[0]
                              if d.get("Name") is not None}
                    form = "EventData named" if fields else "EventData unnamed or empty"
                elif ud and len(ud[0]) == 1:
                    fields = {c.tag.split("}")[-1]: (c.text or "") for c in ud[0][0]}
                    form = "UserData element"
                else:
                    fields, form = {}, "no EventData/UserData"
                if not ch:
                    st.fail("event without a channel", rel)
                    continue
                if ch.startswith("Linux-"):
                    # Sysmon for Linux: undescribed *linux-sysmon.log files classed as Sysmon
                    # by their file name. Not Windows telemetry; excluded as the Linux records
                    # of D2 are.
                    st.skipped["Sysmon for Linux event (not Windows)"] += 1
                    continue
                st.field_forms[form] += 1
                kw = next((c.text for c in ns("Keywords")), None)
                tasks = [c.text for c in ns("Task")]
                lv = next((c.text for c in ns("Level")), None)
                st.add(out, rel, "XmlWinEventLog", ch, as_int(eid), prov, fields,
                       {"audit_result": audit_result(kw), "level": as_int(lv),
                        "task": as_int(tasks[0]) if tasks else None,
                        "task_name": tasks[1] if len(tasks) > 1 else None,
                        "computer": next((c.text for c in ns("Computer")), None)})
            if st.events > n0:
                st.files_with_events += 1
            else:
                st.skipped["verified file with no event"] += 1
    st.dump({"commit": man["commit"], "variant": man["variant"],
             "selected_files": man["files"], "verified_files": man["verified"],
             "verified_bytes": man.get("verified_bytes"),
             "source_format": "Splunk XmlWinEventLog (one <Event> per record)"})


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser()
    ap.add_argument("dataset", choices=["D1", "D2", "D3"])
    a = ap.parse_args()
    {"D1": d1, "D2": d2, "D3": d3}[a.dataset]()
    return 0


if __name__ == "__main__":
    sys.exit(main())
