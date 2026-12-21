"""Did SQL's NOT-over-NULL (mechanism B) change any outcome of Paper 1's SQLite field-deletion test?

For every row of Table S3 (paper1/field_deletion/ablation_sqlite_results.csv) this repeats the
evaluation of ablation_run.py on the same event, with the field deleted, twice:
- `rerun_as_is`: the query the installed SQLite backend writes, as ablation_run.py runs it;
- `sigma_semantics`: the same query with every condition on the deleted field replaced by the
  value Sigma gives it on an absent field (telemetry/stage3_analyse.py `absent_as_sigma`:
  a value condition and IS NOT NULL are false, IS NULL is true).
Mechanism B is a row where the first is silent and the second fires. A row whose query the
rewrite does not handle (a field reference, an unquoted number) is marked `rewrite_unhandled`.
The table name is set to `logs`, as ablation_run.py names its table: backend 1.2.4 writes the
placeholder `<TABLE_NAME>`, which ablation_run.py does not replace. Writes only <out.json>.

    python semantics_check.py <repo root> <out.json> --corpus <SigmaHQ checkout at da9bb07> \
        --results <folder holding stage1_addendum.json>
"""
import csv, glob, json, re, sqlite3, sys
from pathlib import Path

ROOT = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(ROOT / "paper1" / "telemetry"))
sys.path.insert(0, str(ROOT / "paper1" / "field_deletion"))
from ablation_events import load, flat  # noqa: E402
from stage3_analyse import absent_as_sigma  # noqa: E402
from sigma.collection import SigmaCollection  # noqa: E402
from sigma.backends.sqlite import sqliteBackend  # noqa: E402

from paths import CORPUS as SIG  # noqa: E402  (--corpus <checkout>)
B = sqliteBackend()


def evaluate(sql, ev):  # ablation_run.evaluate, unchanged in logic
    cols = dict(ev)
    for _ in range(60):
        con = sqlite3.connect(":memory:")
        con.create_function("REGEXP", 2, lambda p, v: v is not None and re.search(p, str(v)) is not None)
        names = list(cols)
        con.execute("CREATE TABLE logs (%s)" % ",".join('"%s" TEXT COLLATE NOCASE' % n for n in names)
                    if names else "CREATE TABLE logs (dummy)")
        if names:
            con.execute("INSERT INTO logs VALUES (%s)" % ",".join("?" * len(names)),
                        [None if v is None else str(v) for v in cols.values()])
        try:
            return len(con.execute(sql).fetchall()) > 0
        except sqlite3.OperationalError as e:
            m = re.search(r"no such column: (.+)", str(e))
            if not m:
                raise
            cols[m.group(1).strip('"')] = None
    raise RuntimeError("cols")


rows = list(csv.DictReader(open(ROOT / "paper1/field_deletion/ablation_sqlite_results.csv", encoding="utf-8")))
cache = {}
out = []
for r in rows:
    if r["status"] != "ok":
        out.append({**r, "check": "skipped: " + r["status"]})
        continue
    path = r["path"]
    if path not in cache:
        txt = (SIG / path).read_text(encoding="utf-8")
        rule = SigmaCollection.from_yaml(txt)
        sql = B.convert(rule)[0].replace("<TABLE_NAME>", "logs")
        rid = rule.rules[0].id
        js = glob.glob(str(SIG / "regression_data" / "**" / f"{rid}.json"), recursive=True)
        evs = [flat(o) for o in load(js[0])]
        try:
            fired = [e for e in evs if evaluate(sql, e)]
            cache[path] = (sql, fired[0] if fired else None)
        except Exception as e:  # noqa: BLE001
            cache[path] = (sql, "error: " + str(e)[:80])
    sql, ev = cache[path]
    if not isinstance(ev, dict):
        out.append({"path": path, "dropped_field": r["dropped_field"], "field_role": r["field_role"],
                    "csv_fires": r["fires_after_drop"], "check": f"rerun failed: {ev}"})
        continue
    f = r["dropped_field"]
    e2 = {k: v for k, v in ev.items() if k != f}
    as_is = evaluate(sql, e2)
    rew = absent_as_sigma(sql, [f])
    sig = evaluate(rew, e2) if rew is not None else None
    out.append({"path": path, "dropped_field": f, "field_role": r["field_role"],
                "csv_fires": r["fires_after_drop"], "rerun_as_is": as_is, "sigma_semantics": sig,
                "rewrite_unhandled": rew is None, "sql": sql if (rew is None or sig != as_is) else None})
json.dump(out, open(sys.argv[2], "w", encoding="utf-8"), indent=1, ensure_ascii=False)
ok = [o for o in out if "check" not in o]
print("rows", len(out), "evaluated", len(ok))
import collections
print("not evaluated:", collections.Counter(o["check"] for o in out if "check" in o))
print("rerun == csv:", sum(str(o["rerun_as_is"]) == o["csv_fires"] for o in ok))
print("mechanism B (as-is silent, Sigma fires):", [(Path(o["path"]).name, o["dropped_field"], o["field_role"]) for o in ok if o["rerun_as_is"] is False and o["sigma_semantics"] is True])
print("reverse (as-is fires, Sigma silent):", [(Path(o["path"]).name, o["dropped_field"]) for o in ok if o["rerun_as_is"] is True and o["sigma_semantics"] is False])
print("rewrite unhandled:", sorted({(Path(o["path"]).name, o["dropped_field"]) for o in ok if o["rewrite_unhandled"]}))
print("rerun != csv:", [(Path(o["path"]).name, o["dropped_field"], o["csv_fires"], o["rerun_as_is"]) for o in ok if str(o["rerun_as_is"]) != o["csv_fires"]])
