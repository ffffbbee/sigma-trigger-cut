"""Stage 3 evaluation of D1-D3 with the 2.x stack (pySigma 2.0.3, backend 2.1.1, pipelines 3.0.0).

convert   every Windows rule of core/results.csv, with stage3_backend2.convert (the conversion of the
          existing 2.x recount, which itself covers only rules evaluable under 1.2.4 and D2-D3), statuses
          as in stage3_evaluate.convert_rules; also the probes Stage 3b takes from the pipelines (L(r) and
          the 4688/4657 column of a field), so that predictions use the same stack.
run       every query on the Stage 3 tables, opened read-only, in WORKERS processes. One raw row per (rule,
          conversion, dataset, table kind) with the ids of the selected events.

    python revision/backend21/run_211.py --data DIR --results DIR --corpus DIR

Environment: pySigma 2.0.3, pySigma-backend-sqlite 2.1.1, pysigma-pipeline-sysmon 3.0.0, pysigma-pipeline-windows 3.0.0. DIR of --data holds the Stage 3 tables (stage3/D1-D3.sqlite,
built by stage3_evaluate.py build), DIR of --results stage1_addendum.json. Writes raw_firings_211.csv (one list of event ids per rule: not released), rules_211.json and
run_info.json to the --results folder; the last two are released in revision/backend21/data/.
"""
import csv
import json
import sqlite3
import sys
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "paper1" / "telemetry"))
import paths  # noqa: E402  (the folders, from the command line)
from stage3_evaluate import AUDIT_CATS, CORPUS, FIELD_FILTERS, OUT, regexp, yaml_load  # noqa: E402

DATA = paths.RES
WORKERS = 3
CHUNK = 60
csv.field_size_limit(10 ** 9)


def work(tables, ds, rules):
    from stage3_backend2 import query_ro
    con = sqlite3.connect(f"file:{(Path(tables) / f'{ds}.sqlite').as_posix()}?mode=ro", uri=True)
    con.create_function("REGEXP", 2, regexp, deterministic=True)
    names = {x[0] for x in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    tabs = {ch.lower(): {"main": t} | {ff: f"{ff}_{t}" for ff in FIELD_FILTERS if f"{ff}_{t}" in names}
            for ch, t, _ in con.execute("SELECT channel, tbl, n FROM channels")}
    rows, errs = [], []
    for r in rules:
        for conv, q in r["queries"].items():
            if "sql" not in q:
                continue
            for ch in q["channels"]:
                for kind, t in (tabs.get(ch.lower()) or {}).items():
                    try:
                        ids = query_ro(con, t, q["sql"], Counter())
                    except sqlite3.OperationalError as e:
                        errs.append([r["id"], f"{ds} {t}: {e}"])
                        continue
                    if ids:
                        rows.append([r["id"], conv, ds, kind, " ".join(map(str, sorted(ids)))])
    con.close()
    return rows, errs


def main():
    from stage3_backend2 import convert, versions
    from stage3b_event_prediction import probe_field, probe_types
    from stage4_field_deletion import rule_fields_2x
    t0 = time.time()
    todo, skipped = [], Counter()
    for r in csv.DictReader(open(paths.CORE / "results.csv", encoding="utf-8")):
        if r["logsource_product"] != "windows":
            skipped["not a Windows rule"] += 1
        elif r["error"]:
            skipped["Paper 1 parse error"] += 1
        else:
            y = yaml_load((CORPUS / r["path"]).read_text(encoding="utf-8"))
            todo.append({"path": r["path"], "id": r["id"], "category": r["logsource_category"],
                         "service": (y.get("logsource") or {}).get("service"), "status": "evaluated"})
    rules = convert(todo)
    probes, fields = {}, {}
    for r in rules:
        r["product"] = "windows"
        p = r["queries"].get("primary", {})
        r["status"] = ("conversion error" if "error" in p else "evaluated" if p.get("channels")
                       else "log source not bound to a channel by the pipelines")
        for conv, q in r["queries"].items():
            k = f"{r['category']}|{r['service'] or ''}|{conv}"
            if "sql" in q and k not in probes:
                probes[k] = probe_types(r["category"], r["service"], conv)
        if r["category"] in AUDIT_CATS:
            for f in rule_fields_2x((CORPUS / r["path"]).read_text(encoding="utf-8")):
                k = f"{r['category']}|{f}"
                if k not in fields:
                    fields[k] = probe_field(r["category"], "audit", f)
    ev = [r for r in rules if r["status"] == "evaluated"]
    print(f"converted in {time.time() - t0:.0f}s", dict(Counter(r["status"] for r in rules)), flush=True)
    raw, errs, n = [], [], 0
    with ProcessPoolExecutor(WORKERS) as ex:
        fs = [ex.submit(work, str(OUT), ds, ev[i:i + CHUNK]) for ds in ("D2", "D3", "D1") for i in range(0, len(ev), CHUNK)]
        for f in as_completed(fs):
            a, b = f.result()
            raw += a
            errs += b
            n += 1
            if n % 15 == 0:
                print(f"{n}/{len(fs)} chunks {time.time() - t0:.0f}s", flush=True)
    for r in rules:
        e = [m for i, m in errs if i == r["id"]]
        if e:
            r["eval_errors"] = sorted(e)
    with open(DATA / "raw_firings_211.csv", "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["rule_id", "conversion", "dataset", "table_kind", "event_ids"])
        w.writerows(sorted(raw))
    (DATA / "rules_211.json").write_text(json.dumps(rules, ensure_ascii=False, indent=0), encoding="utf-8")
    (DATA / "run_info.json").write_text(json.dumps(
        {"versions": versions(), "sqlite": sqlite3.sqlite_version, "status": dict(Counter(r["status"] for r in rules)),
         "skipped": dict(skipped), "eval_errors": errs, "seconds": round(time.time() - t0),
         "probe_types": probes, "audit_columns": fields}, indent=1, ensure_ascii=False), encoding="utf-8")
    print(f"done in {time.time() - t0:.0f}s; raw rows {len(raw)}; errors {len(errs)}", flush=True)


if __name__ == "__main__":
    main()
