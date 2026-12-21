"""Item 5: count rules and firings from the raw 2.1.1 query results, with none of the project's code.

Reads raw_firings_211.csv, the profile membership files and the ids of the field-filter copies
(ffP1_*, ffP2b_*) in the Stage 3 tables. An event whose row has a filter copy under the profile counts if
the copy was selected; any other event counts if the original row was selected; the profile must keep the event.

    python -I revision/backend21/independent_count.py <data folder> <raw_firings_211.csv>

The data folder is the one passed as --data to the other scripts.
"""
import csv
import json
import sqlite3
import sys
from pathlib import Path

data, raw = Path(sys.argv[1]).resolve(), Path(sys.argv[2])
csv.field_size_limit(10 ** 9)
keep, paired, copies = {}, {}, {}
for ds in ("D1", "D2", "D3"):
    with open(data / f"profiles/membership_{ds}.tsv", encoding="utf-8") as fh:
        head = next(fh).split()
        lines = [x.split() for x in fh]
    for p in ("P1", "P2", "P2b", "P3"):
        k = head.index(p)
        keep[ds, p] = {n for n, x in enumerate(lines, 1) if x[k] == "1"}
    k = head.index("P2")
    paired[ds] = {n for n, x in enumerate(lines, 1) if x[k] != "-"} if ds != "D1" else set()
    con = sqlite3.connect(f"file:{(data / f'stage3/{ds}.sqlite').as_posix()}?mode=ro", uri=True)
    for (t,) in con.execute("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'ffP%'").fetchall():
        copies.setdefault((ds, t.split("_")[0]), set()).update(x for (x,) in con.execute(f"SELECT _rid FROM {t}"))
COPY = {"P1": "ffP1", "P2b": "ffP2b"}
hits = {p: set() for p in ("P1", "P2", "P2b", "P3")}
with open(raw, encoding="utf-8", newline="") as fh:
    for r in csv.DictReader(fh):
        ds = r["dataset"]
        for p in hits:
            cp = COPY.get(p)
            if r["table_kind"] not in ("main", cp):
                continue
            has = copies.get((ds, cp), set())
            for e in map(int, r["event_ids"].split()):
                if e in keep[ds, p] and (r["table_kind"] != "main" or e not in has):
                    hits[p].add((r["rule_id"], ds, e))
out = {}
for scope in ("all", "paired"):
    f = {p: {x for x in v if scope == "all" or x[2] in paired[x[1]]} for p, v in hits.items()}
    base = {x[0] for x in f["P1"]}
    out[scope] = {"P1 rules": len(base), "P1 firings": len(f["P1"])}
    for p in ("P2", "P2b", "P3") if scope == "paired" else ("P3",):
        out[scope][f"{p} rules lost"] = len(base - {x[0] for x in f[p]})
        out[scope][f"{p} firings lost"] = len(f["P1"] - f[p])
print(json.dumps(out, indent=1))
