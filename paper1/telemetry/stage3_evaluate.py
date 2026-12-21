"""Stage 3, part 1: evaluate the corpus rules on the normalised telemetry.

This script evaluates the collection profiles with pySigma 1.5.0, pySigma-backend-sqlite 1.2.4 and
pipelines sysmon 2.0.0 and windows 2.0.1. The field-deletion run (stage4_field_deletion.py) used a
different stack: pySigma 2.0.3, backend 2.1.1, pipelines sysmon 3.0.0 and windows 3.0.0. Both
represent an absent field as NULL, by different code. Backend 2.1.1 translates a negation as
NOT COALESCE((...), 0); under 1.2.4 a negated comparison over a NULL field is NULL and the event
is dropped, under 2.1.1 it is true, as in Sigma semantics.
See revision/semantics/README.md.

Log sources are bound by pySigma pipelines (pySigma 1.5.0):
- `primary`: `sysmon_pipeline()` (pySigma-pipeline-sysmon 2.0.0) + `windows_logsource_pipeline()`
  (pySigma-pipeline-windows 2.0.1). Sysmon categories get `EventID`, every Windows service gets
  `Channel`.
- `audit`: `windows_audit_pipeline()` + `windows_logsource_pipeline()`, only for the categories
  that pipeline maps to Security events: process_creation (4688) and registry_event /
  registry_set / registry_add (4657). In the 4688 query, the 19 `no_4688_equivalent` fields of
  Stage 1 (decision of 2026-11-06, `ProcessId` included) are renamed so that they never bind to a
  4688 column: a rule cannot use the creator's `ProcessId` as the new process's.
A rule fires on an event if either query selects it.

Field filters of the profiles (Stage 2) are applied to copies of the affected rows:
- `ffP1`: Sysmon 3 rows, `SourceHostname` and `DestinationHostname` NULL (P1, P1u, P1s:
  sysmon-modular `DnsLookup=False`);
- `ffP2b`: Security 4688 rows, `CommandLine` NULL (P2b).

Writes data/external/stage3/{D1,D2,D3}.sqlite, rows.pkl, firings.pkl, rules.json (not tracked;
the analysis step `stage3_analyse.py` turns them into the tracked results).

    python paper1/telemetry/stage3_evaluate.py build      # the tables
    python paper1/telemetry/stage3_evaluate.py run        # the rules
"""
from __future__ import annotations

import argparse
import csv
import functools
import json
import pickle
import re
import sqlite3
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import paths  # noqa: E402  (the folders, from the command line)
EXT = paths.EXT
OUT = EXT / "stage3"
CORPUS = paths.CORPUS
RES = paths.RES
DATASETS = ("D1", "D2", "D3")

SYSMON = "Microsoft-Windows-Sysmon/Operational"
SEC = "Security"
SYS_COLS = {"Channel": "channel", "EventID": "event_id", "Provider_Name": "provider",
            "Computer": "computer", "Level": "level", "Task": "task"}
FIELD_FILTERS = {  # name -> (channel, event id, fields removed); Stage 2, stage2_profiles.view()
    "ffP1": (SYSMON, 3, ("SourceHostname", "DestinationHostname")),
    "ffP2b": (SEC, 4688, ("CommandLine",)),
}
AUDIT_CATS = {"process_creation", "registry_event", "registry_set", "registry_add"}


def no4688() -> list[str]:
    a = json.loads((RES / "stage1_addendum.json").read_text(encoding="utf-8"))
    return a["no_4688_equivalent"]["no_4688_equivalent_final"]


# ------------------------------------------------------------------ build
def sval(v):
    if v is None:
        return None
    if isinstance(v, (dict, list)):
        return json.dumps(v, ensure_ascii=False)
    return str(v)


def build(ds: str) -> dict:
    src = EXT / "normalized" / f"{ds}.jsonl"
    OUT.mkdir(parents=True, exist_ok=True)
    db = OUT / f"{ds}.sqlite"
    if db.exists():
        db.unlink()
    # pass 1: columns per channel. SQLite column names are case-insensitive, so names that
    # differ only in case share one column (the first spelling seen is kept).
    cols: dict[str, dict[str, str]] = {}
    for line in open(src, encoding="utf-8"):
        r = json.loads(line)
        d = cols.setdefault(r["channel"], {c.lower(): c for c in SYS_COLS})
        for k in r["fields"]:
            d.setdefault(k.lower(), k)
    con = sqlite3.connect(db)
    con.executescript("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;")
    tables, order = {}, {}
    for i, (ch, d) in enumerate(sorted(cols.items())):
        t = f"t{i}"
        tables[ch] = t
        order[ch] = list(d.values())
        con.execute(f"CREATE TABLE {t} (_rid INTEGER PRIMARY KEY, "
                    + ", ".join(f"`{c}` TEXT COLLATE NOCASE" for c in order[ch]) + ")")
    con.execute("CREATE TABLE channels (channel TEXT, tbl TEXT, n INTEGER)")
    # pass 2: rows; rid = line number in the JSONL = line number in membership_<ds>.tsv
    stats = Counter()
    buf = defaultdict(list)
    files, runs, ch_ix, eids = [], [], [], []
    fidx: dict[str, int] = {}

    def flush(ch):
        o = order[ch]
        con.executemany(f"INSERT INTO {tables[ch]} VALUES ({','.join('?' * (len(o) + 1))})",
                        buf[ch])
        buf[ch].clear()

    chs = sorted(cols)
    chpos = {c: i for i, c in enumerate(chs)}
    for rid, line in enumerate(open(src, encoding="utf-8"), 1):
        r = json.loads(line)
        ch = r["channel"]
        row = {}
        for c, k in SYS_COLS.items():
            row[c.lower()] = sval(r.get(k))
        for k, v in r["fields"].items():
            kl = k.lower()
            if kl in (c.lower() for c in SYS_COLS):
                stats[f"field shadowed by a System column: {ch} {r['event_id']} {k}"] += 1
                continue
            if kl in row:
                stats[f"case variants in one event, first kept: {ch} {r['event_id']} {k}"] += 1
                continue
            row[kl] = sval(v)
        buf[ch].append([rid] + [row.get(c.lower()) for c in order[ch]])
        if len(buf[ch]) >= 5000:
            flush(ch)
        f = r["file"]
        if f not in fidx:
            fidx[f] = len(fidx)
        files.append(fidx[f])
        ch_ix.append(chpos[ch])
        eids.append(r["event_id"])
    for ch in chs:
        if buf[ch]:
            flush(ch)
    for ch, t in tables.items():
        n = con.execute(f"SELECT count(*) FROM {t}").fetchone()[0]
        con.execute("INSERT INTO channels VALUES (?,?,?)", (ch, t, n))
        con.execute(f"CREATE INDEX {t}_eid ON {t}(EventID)")
    # field-filter copies: same schema (and so the same collation), affected rows only
    for ff, (ch, eid, flds) in FIELD_FILTERS.items():
        if ch not in tables:
            continue
        t = tables[ch]
        have = [f for f in flds if f.lower() in {c.lower() for c in order[ch]}]
        if not have:
            continue
        schema = con.execute("SELECT sql FROM sqlite_master WHERE name=?", (t,)).fetchone()[0]
        con.execute(schema.replace(f"CREATE TABLE {t} ", f"CREATE TABLE {ff}_{t} ", 1))
        cond = " OR ".join(f"`{f}` IS NOT NULL" for f in have)
        con.execute(f"INSERT INTO {ff}_{t} SELECT * FROM {t} WHERE EventID='{eid}' AND ({cond})")
        con.execute(f"UPDATE {ff}_{t} SET " + ", ".join(f"`{f}`=NULL" for f in have))
        stats[f"rows in {ff}"] = con.execute(f"SELECT count(*) FROM {ff}_{t}").fetchone()[0]
    con.commit()
    con.close()
    rows = {"files": list(fidx), "file": files, "channels": chs, "channel": ch_ix, "eid": eids}
    with open(OUT / f"rows_{ds}.pkl", "wb") as fh:
        pickle.dump(rows, fh)
    info = {"dataset": ds, "events": len(files), "tables": {c: len(o) for c, o in order.items()},
            "stats": dict(stats)}
    print(json.dumps({k: v for k, v in info.items() if k != "tables"}, ensure_ascii=False)[:2000])
    return info


# ------------------------------------------------------------------ rules
TOK = re.compile(r"'(?:[^']|'')*'|`[^`]*`|[A-Za-z_][A-Za-z0-9_]*|\s+|.", re.S)
KW = {"SELECT", "FROM", "WHERE", "AND", "OR", "NOT", "LIKE", "ESCAPE", "REGEXP", "IS", "NULL",
      "GLOB", "IN", "CAST", "AS", "INTEGER", "TRUE", "FALSE", "BETWEEN", "COLLATE", "NOCASE",
      "EXISTS", "CASE", "WHEN", "THEN", "ELSE", "END"}


def identifiers(sql: str) -> list[tuple[int, int, str]]:
    """(start, end, name) of every column reference outside string literals."""
    out = []
    toks = [(m.start(), m.end(), m.group(0)) for m in TOK.finditer(sql)]
    for i, (a, b, t) in enumerate(toks):
        if t[0] == "`":
            out.append((a, b, t[1:-1]))
        elif (t[0].isalpha() or t[0] == "_") and t.upper() not in KW:
            nxt = next((x[2] for x in toks[i + 1:] if not x[2].isspace()), "")
            if nxt != "(":
                out.append((a, b, t))
    return out


def rename(sql: str, fn) -> str:
    parts, last = [], 0
    for a, b, name in identifiers(sql):
        parts.append(sql[last:a])
        parts.append(fn(name))
        last = b
    parts.append(sql[last:])
    return "".join(parts)


PREFIX = "SELECT * FROM <TABLE_NAME> WHERE "


def convert_rules() -> list[dict]:
    from sigma.backends.sqlite import sqliteBackend
    from sigma.collection import SigmaCollection
    from sigma.pipelines.sysmon import sysmon_pipeline
    from sigma.pipelines.windows import windows_audit_pipeline, windows_logsource_pipeline

    nf = set(no4688())
    rows = [r for r in csv.DictReader(open(paths.CORE / "results.csv", encoding="utf-8"))]
    out = []
    for r in rows:
        rec = {"path": r["path"], "id": r["id"], "product": r["logsource_product"],
               "category": r["logsource_category"], "queries": {}, "status": None}
        if r["logsource_product"] != "windows":
            rec["status"] = "not a Windows rule"
            out.append(rec)
            continue
        if r["error"]:
            rec["status"] = "Paper 1 parse error"
            out.append(rec)
            continue
        text = (CORPUS / r["path"]).read_text(encoding="utf-8")
        y = yaml_load(text)
        rec["service"] = (y.get("logsource") or {}).get("service")
        convs = [("primary", sysmon_pipeline() + windows_logsource_pipeline())]
        if r["logsource_category"] in AUDIT_CATS:
            convs.append(("audit", windows_audit_pipeline() + windows_logsource_pipeline()))
        for name, pl in convs:
            try:
                qs = sqliteBackend(processing_pipeline=pl).convert(SigmaCollection.from_yaml(text))
            except Exception as e:  # noqa: BLE001 - recorded per rule
                rec["queries"][name] = {"error": f"{type(e).__name__}: {str(e)[:300]}"}
                continue
            conds = []
            for q in qs:
                assert q.startswith(PREFIX), q[:80]
                conds.append(q[len(PREFIX):])
            cond = " OR ".join(f"({c})" for c in conds) if len(conds) > 1 else conds[0]
            if name == "audit" and r["logsource_category"] == "process_creation":
                cond = rename(cond, lambda f: f"`__no4688_{f}`" if f in nf else f)
            chans = sorted(set(re.findall(r"\bChannel='((?:[^']|'')*)'", cond)))
            rec["queries"][name] = {"sql": cond, "channels": chans}
        prim = rec["queries"].get("primary", {})
        if "error" in prim:
            rec["status"] = "conversion error"
        elif not prim.get("channels"):
            rec["status"] = "log source not bound to a channel by the pipelines"
        else:
            rec["status"] = "evaluated"
        out.append(rec)
    return out


def yaml_load(text):
    import yaml
    return yaml.safe_load(text)


@functools.lru_cache(maxsize=4096)
def _rx(p):
    return re.compile(p)


def regexp(p, v):
    return v is not None and _rx(p).search(str(v)) is not None


def query(con, table, cond, added: Counter) -> list[int]:
    sql = f"SELECT _rid FROM {table} WHERE {cond}"
    for _ in range(80):
        try:
            return [x[0] for x in con.execute(sql)]
        except sqlite3.OperationalError as e:
            m = re.search(r"no such column: (.+)", str(e))
            if not m:
                raise
            col = m.group(1).strip().strip("`\"")
            con.execute(f"ALTER TABLE {table} ADD COLUMN `{col}` TEXT COLLATE NOCASE")
            added[col] += 1
    raise RuntimeError("columns")


def run(datasets=DATASETS) -> None:
    t0 = time.time()
    rules = convert_rules()
    print(f"converted {len(rules)} rules in {time.time() - t0:.0f}s", flush=True)
    print(Counter(r["status"] for r in rules), flush=True)
    cons, tabs = {}, {}
    for ds in datasets:
        con = sqlite3.connect(OUT / f"{ds}.sqlite")
        con.create_function("REGEXP", 2, regexp, deterministic=True)
        cons[ds] = con
        names = {x[0] for x in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        tabs[ds] = {}
        for ch, t, n in con.execute("SELECT channel, tbl, n FROM channels"):
            kinds = {"main": t}
            for ff in FIELD_FILTERS:
                if f"{ff}_{t}" in names:
                    kinds[ff] = f"{ff}_{t}"
            tabs[ds][ch.lower()] = kinds
    firings = {}
    added = Counter()
    todo = [r for r in rules if r["status"] == "evaluated"]
    for i, r in enumerate(todo, 1):
        res = {}
        for conv, q in r["queries"].items():
            if "sql" not in q:
                continue
            for ds in datasets:
                for ch in q["channels"]:
                    kinds = tabs[ds].get(ch.lower())
                    if not kinds:
                        continue
                    for kind, t in kinds.items():
                        try:
                            ids = query(cons[ds], t, q["sql"], added)
                        except sqlite3.OperationalError as e:
                            r.setdefault("eval_errors", []).append(f"{ds} {t}: {e}")
                            continue
                        if ids:
                            res.setdefault(conv, {}).setdefault(ds, {}).setdefault(kind, []).extend(ids)
        firings[r["id"]] = res
        if i % 200 == 0:
            print(f"{i}/{len(todo)} rules, {time.time() - t0:.0f}s", flush=True)
    for con in cons.values():
        con.commit()
        con.close()
    with open(OUT / "firings.pkl", "wb") as fh:
        pickle.dump(firings, fh)
    (OUT / "rules.json").write_text(json.dumps(rules, ensure_ascii=False, indent=0),
                                    encoding="utf-8")
    (OUT / "run_info.json").write_text(json.dumps(
        {"columns_added_as_null": dict(added.most_common()), "seconds": round(time.time() - t0)},
        indent=1), encoding="utf-8")
    print(f"done in {time.time() - t0:.0f}s; rules with a firing: "
          f"{sum(1 for v in firings.values() if v)}")


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser()
    ap.add_argument("step", choices=["build", "run"])
    ap.add_argument("--datasets", nargs="*", default=list(DATASETS))
    a = ap.parse_args()
    if a.step == "build":
        info = [build(ds) for ds in a.datasets]
        (OUT / "build_info.json").write_text(json.dumps(info, ensure_ascii=False, indent=1),
                                             encoding="utf-8")
    else:
        run(a.datasets)
    return 0


if __name__ == "__main__":
    sys.exit(main())
