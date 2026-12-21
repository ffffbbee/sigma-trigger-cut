"""Stage 3 robustness check: P1 -> P2b (paired runs) and the prediction matrix on SQLite backend 2.x.

The main Stage 3 run uses pySigma 1.5.0 with pySigma-backend-sqlite 1.2.4. That backend writes a
negation as `NOT x`, which is NULL on an absent field (mechanism B);
backend 2.x writes `NOT COALESCE((x), 0)`, which is true there, as Sigma reads it. Backend 2.x
needs pySigma 2.x, and pySigma 2.x needs pySigma-pipeline-sysmon/windows 3.x (2.0.x will not
install beside it), so this check changes the pipelines too; `query_diff` in the output separates
the two by comparing the queries with the COALESCE wrapper removed.

Only the P1 -> P2b comparison on the paired runs (D2, D3) and its prediction matrix are
recomputed. min|S| and cut|F| are not: the prediction uses the minimum cuts derived from Paper 1's
measures exactly as stage3_analyse.py derives them, in the main environment.

Two steps, two environments:

    .venv-telemetry-b2/Scripts/python.exe paper1/telemetry/stage3_backend2.py evaluate   # pySigma 2.x, ~40 min
    .venv-telemetry/Scripts/python.exe    paper1/telemetry/stage3_backend2.py compare    # pySigma 1.5.0
    .venv-telemetry/Scripts/python.exe    paper1/telemetry/stage3_backend2.py attribute  # any environment

`attribute` takes every rule whose P1 -> P2b outcome differs between the runs, wraps the
negations of its 1.2.4 query as 2.x writes them (`wrap_not`), runs it, and records whether that
alone gives the 2.x firings; what it does not explain comes from another difference in the
queries (pipelines 3.x, or 1.2.4's own rendering).

`evaluate` reads data/external/stage3/D2.sqlite and D3.sqlite read-only (a column a query needs
but a table lacks is read as NULL, which is what stage3_evaluate.py's all-NULL column gives) and
writes data/external/stage3/backend2/{rules.json, firings.pkl, run_info.json}. `compare` writes
telemetry/results/stage3_backend2_p2b.json.
"""
from __future__ import annotations

import json
import pickle
import re
import sqlite3
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import paths  # noqa: E402  (the folders, from the command line)
from stage3_evaluate import (AUDIT_CATS, CORPUS, FIELD_FILTERS, OUT, RES,  # noqa: E402
                             identifiers, no4688, regexp, rename, yaml_load)

B2 = OUT / "backend2"
DATASETS = ("D2", "D3")  # the paired runs; D1 has none
PREFIXES = ("SELECT * FROM logs WHERE ", "SELECT * FROM <TABLE_NAME> WHERE ")


def versions():
    from importlib.metadata import version
    return {p: version(p) for p in ("pySigma", "pySigma-backend-sqlite", "pysigma-pipeline-sysmon",
                                    "pysigma-pipeline-windows")} | {"python": sys.version.split()[0]}


# ------------------------------------------------------------------ evaluate (pySigma 2.x)
def convert(main_rules):
    """stage3_evaluate.convert_rules for the rules the main run evaluated, on this pySigma."""
    from sigma.backends.sqlite import sqliteBackend
    from sigma.collection import SigmaCollection
    from sigma.pipelines.sysmon import sysmon_pipeline
    from sigma.pipelines.windows import windows_audit_pipeline, windows_logsource_pipeline
    nf = set(no4688())
    out = []
    for m in main_rules:
        if m["status"] != "evaluated":
            continue
        rec = {"path": m["path"], "id": m["id"], "category": m["category"], "service": m.get("service"),
               "queries": {}, "status": "evaluated"}
        text = (CORPUS / m["path"]).read_text(encoding="utf-8")
        convs = [("primary", sysmon_pipeline() + windows_logsource_pipeline())]
        if m["category"] in AUDIT_CATS:
            convs.append(("audit", windows_audit_pipeline() + windows_logsource_pipeline()))
        for name, pl in convs:
            try:
                qs = sqliteBackend(processing_pipeline=pl).convert(SigmaCollection.from_yaml(text))
            except Exception as e:  # noqa: BLE001 - recorded per rule
                rec["queries"][name] = {"error": f"{type(e).__name__}: {str(e)[:300]}"}
                continue
            conds = []
            for q in qs:
                pre = next(p for p in PREFIXES if q.startswith(p))
                conds.append(q[len(pre):])
            cond = " OR ".join(f"({c})" for c in conds) if len(conds) > 1 else conds[0]
            if name == "audit" and m["category"] == "process_creation":
                cond = rename(cond, lambda f: f"`__no4688_{f}`" if f in nf else f)
            chans = sorted(set(re.findall(r"\bChannel='((?:[^']|'')*)'", cond)))
            rec["queries"][name] = {"sql": cond, "channels": chans}
        out.append(rec)
    return out


def query_ro(con, table, cond, nulls: Counter):
    """Like stage3_evaluate.query, but a missing column is read as NULL instead of being added."""
    missing = set()
    for _ in range(80):
        sql = cond if not missing else rename(cond, lambda f: "NULL" if f.lower() in missing else f)
        try:
            return [x[0] for x in con.execute(f"SELECT _rid FROM {table} WHERE {sql}")]
        except sqlite3.OperationalError as e:
            m = re.search(r"no such column: (.+)", str(e))
            if not m:
                raise
            col = m.group(1).strip().strip("`\"").lower()
            missing.add(col)
            nulls[col] += 1
    raise RuntimeError("columns")


def evaluate():
    t0 = time.time()
    main_rules = json.loads((OUT / "rules.json").read_text(encoding="utf-8"))
    rules = convert(main_rules)
    print(f"converted {len(rules)} rules in {time.time() - t0:.0f}s", flush=True)
    cons, tabs = {}, {}
    for ds in DATASETS:
        con = sqlite3.connect(f"file:{(OUT / f'{ds}.sqlite').as_posix()}?mode=ro", uri=True)
        con.create_function("REGEXP", 2, regexp, deterministic=True)
        cons[ds] = con
        names = {x[0] for x in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        tabs[ds] = {}
        for ch, t, _ in con.execute("SELECT channel, tbl, n FROM channels"):
            kinds = {"main": t}
            for ff in FIELD_FILTERS:
                if f"{ff}_{t}" in names:
                    kinds[ff] = f"{ff}_{t}"
            tabs[ds][ch.lower()] = kinds
    firings, nulls = {}, Counter()
    for i, r in enumerate(rules, 1):
        res = {}
        for conv, q in r["queries"].items():
            if "sql" not in q:
                continue
            for ds in DATASETS:
                for ch in q["channels"]:
                    for kind, t in (tabs[ds].get(ch.lower()) or {}).items():
                        try:
                            ids = query_ro(cons[ds], t, q["sql"], nulls)
                        except sqlite3.OperationalError as e:
                            r.setdefault("eval_errors", []).append(f"{ds} {t}: {e}")
                            continue
                        if ids:
                            res.setdefault(conv, {}).setdefault(ds, {}).setdefault(kind, []).extend(ids)
        firings[r["id"]] = res
        if i % 200 == 0:
            print(f"{i}/{len(rules)} rules, {time.time() - t0:.0f}s", flush=True)
    B2.mkdir(parents=True, exist_ok=True)
    with open(B2 / "firings.pkl", "wb") as fh:
        pickle.dump(firings, fh)
    (B2 / "rules.json").write_text(json.dumps(rules, ensure_ascii=False, indent=0), encoding="utf-8")
    (B2 / "run_info.json").write_text(json.dumps(
        {"versions": versions(), "datasets": DATASETS, "columns_read_as_null": dict(nulls.most_common()),
         "seconds": round(time.time() - t0)}, indent=1), encoding="utf-8")
    print(f"done in {time.time() - t0:.0f}s")
    return 0


# ------------------------------------------------------------------ compare (pySigma 1.5.0)
def unwrap_coalesce(sql: str) -> str:
    """`NOT COALESCE((x), 0)` -> `NOT (x)`, so a 2.x query can be compared with a 1.2.4 one."""
    key = "COALESCE(("
    out, i = [], 0
    while True:
        j = sql.find(key, i)
        if j < 0:
            out.append(sql[i:])
            return "".join(out)
        out.append(sql[i:j] + "(")
        k, depth, lit = j + len(key), 1, False
        while depth:
            c = sql[k]
            if c == "'":
                lit = not lit
            elif not lit:
                depth += c == "("
                depth -= c == ")"
            k += 1
        inner = sql[j + len(key):k - 1]
        assert sql[k:k + 4] == ", 0)", sql[k:k + 10]
        out.append(unwrap_coalesce(inner) + ")")
        i = k + 4


def norm(sql: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"\(\s*", "(", re.sub(r"\s*\)", ")", sql))).strip()


def compare():
    import stage3_analyse as A
    D = A.Data()
    pool_main = sorted(rid for rid, r in D.rules.items() if r["status"] == "evaluated"
                       and any(D.fire(rid, ds, "P1") for ds in A.DATASETS))
    fsets = {}

    def cuts_for(pool):
        out = {}
        for rid in pool:
            if rid not in fsets:
                fsets[rid] = A.rule_fieldsets(D.rules[rid]["path"])
            cut = D.p1[rid]["cut_f"]
            out[rid] = A.min_cuts(fsets[rid], int(cut)) if cut not in ("", "0") else []
        return out

    def run(pool):
        cuts = cuts_for(pool)
        res = A.compare(D, pool, "P2b", "P1", "paired")
        pred = A.prediction(D, pool, "P2b", "P1", "paired", cuts)
        pred["disagreements"] = A.summarise_disagreements(pred["disagreements"])
        return res, pred

    main_res, main_pred = run(pool_main)

    rules_b2 = {r["id"]: r for r in json.loads((B2 / "rules.json").read_text(encoding="utf-8"))}
    with open(B2 / "firings.pkl", "rb") as fh:
        firings_b2 = pickle.load(fh)
    main_rules = D.rules
    D.rules = {rid: (rules_b2.get(rid) or r) for rid, r in main_rules.items()}
    D.firings = firings_b2
    D._fire, D._nn, D.nn_guarded = {}, {}, 0
    pool_b2 = sorted(rid for rid in rules_b2 if any(D.fire(rid, ds, "P1") for ds in DATASETS))
    b2_res, b2_pred = run(pool_b2)

    # what differs in the queries apart from the COALESCE wrapper (the pipelines' share)
    qd = Counter()
    qd_rules = []
    for rid in sorted(set(main_res["_per_rule"]) | set(b2_res["_per_rule"])):
        for conv in ("primary", "audit"):
            a = main_rules[rid]["queries"].get(conv, {}).get("sql")
            b = rules_b2.get(rid, {}).get("queries", {}).get(conv, {}).get("sql")
            if a is None and b is None:
                continue
            k = "same apart from COALESCE" if a and b and norm(a) == norm(unwrap_coalesce(b)) else "different"
            qd[f"{conv}: {k}"] += 1
            if k == "different":
                qd_rules.append({"rule": rid, "path": main_rules[rid]["path"], "conversion": conv,
                                 "main": a, "backend2": b})

    def summary(res, pred):
        s = A.strip(res)
        s.pop("other_cases", None)
        return {"comparison": s, "prediction": pred}

    lost_m = set(main_res["_lost_rules"])
    lost_b = set(b2_res["_lost_rules"])
    out = {
        "versions_main": {"pySigma": "1.5.0", "pySigma-backend-sqlite": "1.2.4",
                          "pysigma-pipeline-sysmon": "2.0.0", "pysigma-pipeline-windows": "2.0.1"},
        "versions_backend2": json.loads((B2 / "run_info.json").read_text(encoding="utf-8"))["versions"],
        "main": summary(main_res, main_pred),
        "backend2": summary(b2_res, b2_pred),
        "pool_paired": {"main": len(main_res["_per_rule"]), "backend2": len(b2_res["_per_rule"]),
                        "only_main": sorted(main_rules[r]["path"] for r in set(main_res["_per_rule"]) - set(b2_res["_per_rule"])),
                        "only_backend2": sorted(main_rules[r]["path"] for r in set(b2_res["_per_rule"]) - set(main_res["_per_rule"]))},
        "rules_lost": {"only_main": sorted(main_rules[r]["path"] for r in lost_m - lost_b),
                       "only_backend2": sorted(main_rules[r]["path"] for r in lost_b - lost_m)},
        "per_rule_changes": [
            {"path": main_rules[r]["path"], "main": main_res["_per_rule"].get(r), "backend2": b2_res["_per_rule"].get(r)}
            for r in sorted(set(main_res["_per_rule"]) | set(b2_res["_per_rule"]))
            if main_res["_per_rule"].get(r) != b2_res["_per_rule"].get(r)],
        "query_diff": {"counts": dict(qd), "rules": qd_rules},
    }
    (RES / "stage3_backend2_p2b.json").write_text(
        json.dumps(out, ensure_ascii=False, indent=1, default=lambda o: sorted(o) if isinstance(o, (set, frozenset)) else str(o)),
        encoding="utf-8")
    for k in ("main", "backend2"):
        c, p = out[k]["comparison"], out[k]["prediction"]
        print(k, {x: c[x] for x in ("pool", "rules_lost", "firings_base", "firings_lost", "causes")},
              {x: p[x] for x in ("tp", "fp", "fn", "tn", "precision", "recall")})
    print("query_diff", dict(qd))
    return 0


# ------------------------------------------------------------------ attribute (any environment)
def wrap_not(sql: str) -> str:
    """`NOT x` -> `NOT COALESCE((x), 0)` in a backend-1.2.4 query, x a parenthesised group or
    one condition; the negation backend 2.x writes, on the 1.2.4 query and pipelines."""
    toks = [(m.start(), m.end(), m.group(0)) for m in
            re.finditer(r"'(?:[^']|'')*'|`[^`]*`|\bNOT\b|[()]|\s+|[^\s()'`]+", sql)]
    out, i = [], 0
    while i < len(toks):
        a, b, t = toks[i]
        if t.upper() != "NOT":
            out.append(t)
            i += 1
            continue
        j = i + 1
        while toks[j][2].isspace():
            j += 1
        if toks[j][2] == "(":
            depth, k = 0, j
            while True:
                depth += toks[k][2] == "("
                depth -= toks[k][2] == ")"
                k += 1
                if depth == 0:
                    break
        else:  # one condition: up to AND/OR or a closing parenthesis at this level
            k = j
            while k < len(toks) and toks[k][2].upper() not in ("AND", "OR", ")"):
                k += 1
            while toks[k - 1][2].isspace():
                k -= 1
        inner = wrap_not("".join(x[2] for x in toks[j:k]))
        out.append(f"NOT COALESCE(({inner}), 0)")
        i = k
    return "".join(out)


def attribute():
    """For every rule whose P1 -> P2b outcome differs between the runs: are its backend-2.x
    firings exactly those of its 1.2.4 query with the negations wrapped (backend semantics
    only), or not (the pipelines 3.x queries differ in effect)?"""
    d = json.loads((RES / "stage3_backend2_p2b.json").read_text(encoding="utf-8"))
    paths = {c["path"] for c in d["per_rule_changes"]}
    main = {r["path"]: r for r in json.loads((OUT / "rules.json").read_text(encoding="utf-8"))}
    with open(B2 / "firings.pkl", "rb") as fh:
        fb2 = pickle.load(fh)
    cons, tabs = {}, {}
    for ds in DATASETS:
        con = sqlite3.connect(f"file:{(OUT / f'{ds}.sqlite').as_posix()}?mode=ro", uri=True)
        con.create_function("REGEXP", 2, regexp, deterministic=True)
        cons[ds] = con
        names = {x[0] for x in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        tabs[ds] = {ch.lower(): {"main": t} | {ff: f"{ff}_{t}" for ff in FIELD_FILTERS if f"{ff}_{t}" in names}
                    for ch, t, _ in con.execute("SELECT channel, tbl, n FROM channels")}
    rows = []
    for p in sorted(paths):
        r = main[p]
        got = {}
        for conv, q in r["queries"].items():
            if "sql" not in q:
                continue
            sql = wrap_not(q["sql"])
            for ds in DATASETS:
                for ch in q["channels"]:
                    for kind, t in (tabs[ds].get(ch.lower()) or {}).items():
                        try:
                            ids = query_ro(cons[ds], t, sql, Counter())
                        except sqlite3.OperationalError as e:
                            got.setdefault("errors", []).append(str(e)[:80])
                            continue
                        if ids:
                            got.setdefault(conv, {}).setdefault(ds, {}).setdefault(kind, []).extend(ids)
        want = {c: {ds: {k: sorted(v) for k, v in x.items()} for ds, x in y.items()}
                for c, y in fb2.get(r["id"], {}).items()}
        have = {c: {ds: {k: sorted(v) for k, v in x.items()} for ds, x in y.items()}
                for c, y in got.items() if c != "errors"}
        rows.append({"path": p, "firings_equal": have == want, "errors": got.get("errors", []),
                     "wrapped_1.2.4_rows": sum(len(v) for y in have.values() for x in y.values() for v in x.values()),
                     "backend2_rows": sum(len(v) for y in want.values() for x in y.values() for v in x.values())})
    d["attribution"] = {"rules": rows, "explained_by_negation_only": sum(r["firings_equal"] for r in rows),
                        "not_explained": [r["path"] for r in rows if not r["firings_equal"]]}
    (RES / "stage3_backend2_p2b.json").write_text(
        json.dumps(d, ensure_ascii=False, indent=1), encoding="utf-8")
    print(len(rows), "rules;", d["attribution"]["explained_by_negation_only"], "explained by the negation alone")
    for r in rows:
        if not r["firings_equal"]:
            print("  not explained:", r["path"], r["wrapped_1.2.4_rows"], r["backend2_rows"], r["errors"][:1])
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    step = sys.argv[1] if len(sys.argv) > 1 else ""
    sys.exit(evaluate() if step == "evaluate" else compare() if step == "compare" else
             attribute() if step == "attribute" else
             print(__doc__) or 2)
