"""Stage 4: Paper 1's field-deletion test on the laboratory attack telemetry (D1-D3).

Four steps, two environments:

    .venv-telemetry-s4/Scripts/python.exe    paper1/telemetry/stage4_field_deletion.py base      # pySigma 2.0.3
    .venv-telemetry-s4ref/Scripts/python.exe paper1/telemetry/stage4_field_deletion.py predict   # pySigma 1.5.0
    .venv-telemetry-s4/Scripts/python.exe    paper1/telemetry/stage4_field_deletion.py evaluate  # pySigma 2.0.3
    .venv-telemetry-s4ref/Scripts/python.exe paper1/telemetry/stage4_field_deletion.py analyse   # any

base      Converts every Windows rule of core/results.csv with pySigma 2.0.3, pySigma-backend-sqlite
          2.1.1 and pipelines 3.0.0 (stage3_evaluate.convert_rules otherwise unchanged), runs it on
          the Stage 3 tables of D1-D3 read-only, and keeps the firings under P1 (Stage 2 membership,
          and the ffP1 copy of a Sysmon 3 row). The pool is every rule with a P1 firing; for each
          pool rule up to 20 firing events are drawn (seed SEED, round robin over the datasets) and
          its first firing event is kept. Each rule's Sigma fields are mapped to table columns by
          converting a one-field rule with the same log source and pipeline. Rules whose pool
          membership differs from Stage 3 are re-run with their Stage 3 (backend 1.2.4) query with
          the negations wrapped as 2.x writes them, to tell the negation from other differences.
          Writes data/external/stage4/{base.json, events.jsonl}.
predict   Paper 1's measures (core/minsupport on pySigma 1.5.0, checked against core/results.csv),
          the deletions and five predictions per deletion, plus what Paper 1's offline reference
          evaluator (paper1/field_deletion/siem_ablation.py: Lucene query, `offline_eval`) gives for
          the whole rule after the deletion. Writes telemetry/results/stage4_predictions.csv and,
          before anything is evaluated, its SHA-256 to data/external/stage4/predictions.sha256.
evaluate  Refuses to run unless the predictions file still has that digest. Evaluates every
          deletion on the 2.0.3 queries (one-row table, a deleted column is NULL), and checks each
          silenced deletion for mechanism B (stage3_analyse.absent_as_sigma). Writes
          telemetry/results/stage4_outcomes.csv.
analyse   Writes telemetry/results/stage4_summary.json.
"""
from __future__ import annotations

import csv
import hashlib
import itertools
import json
import pickle
import random
import re
import sqlite3
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import paths  # noqa: E402  (the folders, from the command line)
from stage3_evaluate import (AUDIT_CATS, CORPUS, DATASETS, EXT, FIELD_FILTERS, OUT, RES,  # noqa: E402
                             identifiers, no4688, regexp, rename)

S4 = EXT / "stage4"
SEED = 20261109
N_EVENTS = 20
CAP_CUTS = 50
CAP_PAIRS = 50
PREFIXES = ("SELECT * FROM logs WHERE ", "SELECT * FROM <TABLE_NAME> WHERE ")
PRED = RES / "stage4_predictions.csv"
OUTC = RES / "stage4_outcomes.csv"
SUMM = RES / "stage4_summary.json"
PROBE = "stage4probe"


def versions(pkgs):
    from importlib.metadata import version
    return {p: version(p) for p in pkgs} | {"python": sys.version.split()[0]}


def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def query_ro(con, table, cond):
    """stage3_backend2.query_ro: a column the table lacks is read as NULL."""
    missing = set()
    for _ in range(80):
        sql = cond if not missing else rename(cond, lambda f: "NULL" if f.lower() in missing else f)
        try:
            return [x[0] for x in con.execute(f"SELECT _rid FROM {table} WHERE {sql}")]
        except sqlite3.OperationalError as e:
            m = re.search(r"no such column: (.+)", str(e))
            if not m:
                raise
            missing.add(m.group(1).strip().strip("`\"").lower())
    raise RuntimeError("columns")


def strip_prefix(q):
    pre = next(p for p in PREFIXES if q.startswith(p))
    return q[len(pre):]


# ================================================================== base (pySigma 2.0.3)
def pipelines(category):
    from sigma.pipelines.sysmon import sysmon_pipeline
    from sigma.pipelines.windows import windows_audit_pipeline, windows_logsource_pipeline
    convs = [("primary", lambda: sysmon_pipeline() + windows_logsource_pipeline())]
    if category in AUDIT_CATS:
        convs.append(("audit", lambda: windows_audit_pipeline() + windows_logsource_pipeline()))
    return convs


def to_sql(text, pl, name, category, nf):
    from sigma.backends.sqlite import sqliteBackend
    from sigma.collection import SigmaCollection
    qs = sqliteBackend(processing_pipeline=pl).convert(SigmaCollection.from_yaml(text))
    conds = [strip_prefix(q) for q in qs]
    cond = " OR ".join(f"({c})" for c in conds) if len(conds) > 1 else conds[0]
    if name == "audit" and category == "process_creation":
        cond = rename(cond, lambda f: f"`__no4688_{f}`" if f in nf else f)
    return cond


def rule_fields_2x(text):
    from sigma.collection import SigmaCollection
    from sigma.rule import SigmaDetection, SigmaDetectionItem
    fs = set()

    def walk(x):
        if isinstance(x, SigmaDetection):
            for y in x.detection_items:
                walk(y)
        elif isinstance(x, SigmaDetectionItem) and x.field:
            fs.add(x.field)
    for d in SigmaCollection.from_yaml(text).rules[0].detection.detections.values():
        walk(d)
    return fs


def field_columns(logsource, field, pl_factory, name, category, nf, cache):
    """Columns the pipeline writes for `field` under this log source (one-field probe rule)."""
    key = (json.dumps(logsource, sort_keys=True), name, field)
    if key in cache:
        return cache[key]
    import yaml
    doc = {"title": "probe", "id": "00000000-0000-0000-0000-000000000000", "status": "test",
           "logsource": logsource, "detection": {"sel": {field: PROBE}, "condition": "sel"}}
    try:
        sql = to_sql(yaml.safe_dump(doc), pl_factory(), name, category, nf)
        cols = []
        toks = identifiers(sql)
        for a, b, n in toks:
            tail = sql[b:b + 40 + len(PROBE)]
            if re.match(rf"`?\s*(=|LIKE)\s*'%?{PROBE}%?'", tail, re.I):
                cols.append(n)
        res = sorted(set(cols)) or None
    except Exception as e:  # noqa: BLE001 - recorded
        res = None
        cache.setdefault("_errors", []).append(f"{name} {field}: {type(e).__name__}: {str(e)[:120]}")
    cache[key] = res
    return res


def wrap_not_q(sql):
    from stage3_backend2 import wrap_not
    return wrap_not(sql)


def base():
    import stage3_analyse as A
    t0 = time.time()
    nf = set(no4688())
    results = list(csv.DictReader(open(paths.CORE / "results.csv", encoding="utf-8")))
    rules = []
    for r in results:
        rec = {"path": r["path"], "id": r["id"], "category": r["logsource_category"], "queries": {}}
        if r["logsource_product"] != "windows":
            continue
        if r["error"]:
            rec["status"] = "Paper 1 parse error"
            rules.append(rec)
            continue
        text = (CORPUS / r["path"]).read_text(encoding="utf-8")
        for name, plf in pipelines(r["logsource_category"]):
            try:
                cond = to_sql(text, plf(), name, r["logsource_category"], nf)
            except Exception as e:  # noqa: BLE001 - recorded per rule
                rec["queries"][name] = {"error": f"{type(e).__name__}: {str(e)[:300]}"}
                continue
            rec["queries"][name] = {"sql": cond,
                                    "channels": sorted(set(re.findall(r"\bChannel='((?:[^']|'')*)'", cond)))}
        prim = rec["queries"].get("primary", {})
        rec["status"] = ("conversion error" if "error" in prim else
                         "log source not bound to a channel by the pipelines" if not prim.get("channels")
                         else "evaluated")
        rules.append(rec)
    print(f"converted {len(rules)} Windows rules in {time.time() - t0:.0f}s", Counter(r["status"] for r in rules),
          flush=True)

    cons, tabs, mem, ffrows = {}, {}, {}, {}
    for ds in DATASETS:
        con = sqlite3.connect(f"file:{(OUT / f'{ds}.sqlite').as_posix()}?mode=ro", uri=True)
        con.create_function("REGEXP", 2, regexp, deterministic=True)
        cons[ds] = con
        names = {x[0] for x in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        tabs[ds] = {ch.lower(): (ch, t, f"ffP1_{t}" if f"ffP1_{t}" in names else None)
                    for ch, t, _ in con.execute("SELECT channel, tbl, n FROM channels")}
        mem[ds] = A.load_membership(ds)["P1"]
        ffrows[ds] = set(A.load_ff_rows(ds)["ffP1"])
    print(f"tables and membership loaded, {time.time() - t0:.0f}s", flush=True)

    def p1_firings(queries):
        """{(ds, rid): set(conv)} under P1."""
        out = defaultdict(set)
        for conv, q in queries.items():
            if "sql" not in q:
                continue
            for ds in DATASETS:
                for ch in q["channels"]:
                    x = tabs[ds].get(ch.lower())
                    if not x:
                        continue
                    _, t, fft = x
                    main = query_ro(cons[ds], t, q["sql"])
                    ff = query_ro(cons[ds], fft, q["sql"]) if fft else []
                    for rid in {r for r in main if r not in ffrows[ds]} | set(ff):
                        if mem[ds][rid - 1] == 1:
                            out[(ds, rid)].add(conv)
        return out

    todo = [r for r in rules if r["status"] == "evaluated"]
    qkey = hashlib.sha256(json.dumps([(r["id"], r["queries"]) for r in todo], sort_keys=True).encode()).hexdigest()
    cache_p = S4 / "p1_firings.pkl"
    fires = None
    if cache_p.exists():
        with open(cache_p, "rb") as fh:
            k, v = pickle.load(fh)
        if k == qkey:
            fires = v
            print("P1 firings reused from", cache_p.name, "(same queries)", flush=True)
    if fires is None:
        fires = {}
        for i, r in enumerate(todo, 1):
            f = p1_firings(r["queries"])
            if f:
                fires[r["id"]] = f
            if i % 200 == 0:
                print(f"{i}/{len(todo)} rules, {time.time() - t0:.0f}s", flush=True)
        S4.mkdir(parents=True, exist_ok=True)
        with open(cache_p, "wb") as fh:
            pickle.dump((qkey, fires), fh)
    byid = {r["id"]: r for r in rules}
    pool = sorted(fires)

    # ---- pool against Stage 3
    s3_rules = {r["id"]: r for r in json.loads((OUT / "rules.json").read_text(encoding="utf-8"))}
    s3 = json.loads((RES / "stage3_operability.json").read_text(encoding="utf-8"))
    D = A.Data()
    s3_pool = sorted(rid for rid, r in D.rules.items() if r["status"] == "evaluated"
                     and any(D.fire(rid, ds, "P1") for ds in DATASETS))
    assert len(s3_pool) == s3["pool"]["size"], (len(s3_pool), s3["pool"]["size"])
    changes = []
    for rid in sorted(set(pool) ^ set(s3_pool)):
        r3, r4 = s3_rules.get(rid, {}), byid.get(rid, {})
        ch = {"id": rid, "path": (r4 or r3).get("path"), "in": "stage4 only" if rid in fires else "stage3 only",
              "status_stage3": r3.get("status"), "status_stage4": r4.get("status")}
        if r3.get("status") == "evaluated" and r4.get("status") == "evaluated":
            q3 = {c: {"sql": wrap_not_q(q["sql"]), "channels": q["channels"]}
                  for c, q in r3["queries"].items() if "sql" in q}
            ch["stage4_fires_under_P1"] = len(fires.get(rid, {}))
            try:
                w = p1_firings(q3)
                ch["stage3_query_negations_wrapped_fires_under_P1"] = len(w)
                ch["explained_by_negation_only"] = set(w) == set(fires.get(rid, {}))
            except sqlite3.OperationalError as e:
                ch["explained_by_negation_only"] = None
                ch["attribution_error"] = f"stage 3 query with negations wrapped: {e}"

        changes.append(ch)

    # ---- events: up to N_EVENTS per rule, round robin over datasets, and the first firing event
    sample, first = {}, {}
    for rid in pool:
        refs = sorted(fires[rid])
        first[rid] = refs[0]
        rng = random.Random(f"{SEED}:{rid}")
        per = {ds: [x for x in refs if x[0] == ds] for ds in DATASETS}
        for ds in per:
            rng.shuffle(per[ds])
        pick = []
        while len(pick) < N_EVENTS and any(per.values()):
            for ds in DATASETS:
                if per[ds] and len(pick) < N_EVENTS:
                    pick.append(per[ds].pop())
        sample[rid] = sorted(pick)
    need = {x for rid in pool for x in sample[rid] + [first[rid]]}
    events = {}
    for ds, rid in sorted(need):
        con = cons[ds]
        chs = [(ch, t, fft) for ch, t, fft in tabs[ds].values()]
        for ch, t, fft in chs:
            src = fft if (fft and rid in ffrows[ds]) else t
            cur = con.execute(f"SELECT * FROM {src} WHERE _rid=?", (rid,))
            row = cur.fetchone()
            if row is None:
                continue
            cols = [d[0] for d in cur.description]
            events[f"{ds}:{rid}"] = {"channel": ch, "table": src,
                                     "values": {c: v for c, v in zip(cols, row) if v is not None and c != "_rid"}}
            break
    # ---- fields -> columns
    import yaml
    cache = {}
    fmap = {}
    for rid in pool:
        r = byid[rid]
        text = (CORPUS / r["path"]).read_text(encoding="utf-8")
        ls = yaml.safe_load(text).get("logsource") or {}
        fields = sorted(rule_fields_2x(text))
        m = {}
        for name, plf in pipelines(r["category"]):
            if "sql" not in r["queries"].get(name, {}):
                continue
            m[name] = {f: field_columns(ls, f, plf, name, r["category"], nf, cache) for f in fields}
        fmap[rid] = m
    S4.mkdir(parents=True, exist_ok=True)
    with open(S4 / "events.jsonl", "w", encoding="utf-8") as fh:
        for k in sorted(events):
            fh.write(json.dumps({"ref": k, **events[k]}, ensure_ascii=False) + "\n")
    out = {"versions": versions(("pySigma", "pySigma-backend-sqlite", "pysigma-pipeline-sysmon",
                                 "pysigma-pipeline-windows", "pyparsing", "PyYAML")),
           "status": dict(Counter(r["status"] for r in rules)),
           "conversion_errors_stage4": {r["path"]: r["queries"]["primary"]["error"] for r in rules
                                        if r["status"] == "conversion error"},
           "pool": pool, "pool_size": len(pool), "stage3_pool_size": len(s3_pool), "pool_changes": changes,
           "rules": {rid: {"path": byid[rid]["path"], "category": byid[rid]["category"],
                           "queries": byid[rid]["queries"]} for rid in pool},
           "p1_firings": {rid: len(fires[rid]) for rid in pool},
           "p1_firings_by_dataset": {rid: dict(Counter(ds for ds, _ in fires[rid])) for rid in pool},
           "sample": {rid: [f"{ds}:{x}" for ds, x in sample[rid]] for rid in pool},
           "first": {rid: f"{first[rid][0]}:{first[rid][1]}" for rid in pool},
           "event_convs": {rid: {f"{ds}:{x}": sorted(fires[rid][(ds, x)])
                                 for ds, x in set(sample[rid]) | {first[rid]}} for rid in pool},
           "field_columns": fmap, "probe_errors": cache.get("_errors", []),
           "seed": SEED, "n_events": N_EVENTS, "seconds": round(time.time() - t0)}
    (S4 / "base.json").write_text(json.dumps(out, ensure_ascii=False, indent=0, default=sorted), encoding="utf-8")
    print(f"pool {len(pool)} (Stage 3: {len(s3_pool)}), changes {len(changes)}, events {len(events)}, "
          f"{time.time() - t0:.0f}s")
    return 0


# ================================================================== predict (pySigma 1.5.0)
def match_word_fixed(val, w):
    """siem_ablation._match_word with one defect repaired. The original decides whether a Lucene
    term has a wildcard with `(?<!\\\\)[*?]`, so a `*` that follows an escaped backslash is not
    taken as a wildcard: `c\\:\\\\windows\\\\system32\\\\*` (Sigma `|startswith: 'C:\\Windows\\System32\\'`)
    was compared as a literal and never matched. Here the term is tokenised first (the same
    tokens the original uses to build its pattern) and it has a wildcard if any token is a bare
    `*` or `?`. Paper 1's file is not changed."""
    if val is None:
        return False
    toks = re.findall(r"\\.|\*|\?|[^*?\\]+", w)
    if any(t in ("*", "?") for t in toks):
        pat = "".join(".*" if t == "*" else "." if t == "?" else re.escape(re.sub(r"\\(.)", r"\1", t))
                      for t in toks)
        return re.fullmatch(pat, val, re.S) is not None
    return val == re.sub(r"\\(.)", r"\1", w)


def predict():
    sys.dont_write_bytecode = True  # importing siem_ablation must not leave __pycache__ under paper1/
    sys.path.insert(0, str(paths.FIELD_DELETION))
    from luqum.parser import parser
    from sigma.backends.opensearch import OpensearchLuceneBackend
    from sigma.collection import SigmaCollection
    from sigma.conditions import ConditionFieldEqualsValueExpression, ConditionValueExpression
    from sigma.conversion.state import ConversionState
    from sigma.types import SigmaNull
    from minsupport import _atom_of, escape_atoms, minsets, positive_atoms
    import siem_ablation as SA
    from siem_ablation import fold, offline_eval
    import stage3_analyse as A
    SA._match_word = match_word_fixed  # see match_word_fixed; offline_eval looks it up at call time

    b = json.loads((S4 / "base.json").read_text(encoding="utf-8"))
    events = {}
    for line in open(S4 / "events.jsonl", encoding="utf-8"):
        e = json.loads(line)
        events[e["ref"]] = e
    p1 = {r["id"]: r for r in csv.DictReader(open(paths.CORE / "results.csv", encoding="utf-8"))}
    LB = OpensearchLuceneBackend()
    rows = []
    rule_info = {}
    for rid in b["pool"]:
        path = b["rules"][rid]["path"]
        text = (CORPUS / path).read_text(encoding="utf-8")
        rule = SigmaCollection.from_yaml(text).rules[0]
        root = rule.detection.parsed_condition[0].parse()
        ms = minsets(root)
        fsets = [frozenset(f for f, _ in s if f is not None) for s in ms]
        keyword_paths = any(any(f is None for f, _ in s) for s in ms)
        nec = set.intersection(*map(set, fsets)) if fsets else set()
        m = p1[rid]
        assert sorted(nec) == sorted(x for x in m["necessary_fields"].split("|") if x), rid
        cut = m["cut_f"]
        cuts = A.min_cuts(fsets, int(cut)) if cut not in ("", "0") else []
        pos_fields = {f for f, _ in positive_atoms(root) if f}
        esc = escape_atoms(root)
        esc_fields = {f for f, _ in esc if f}
        filter_only = esc_fields - pos_fields
        null_filter = {f for f, v in esc if f and v == "SigmaNull()"}
        all_fields = pos_fields | esc_fields
        possible = set().union(*fsets) if fsets else set()
        # per-atom Lucene queries (reference evaluator) and the whole rule's
        leaves = []

        def walk(n):
            if isinstance(n, (ConditionFieldEqualsValueExpression, ConditionValueExpression)):
                leaves.append(n)
                return
            for a in getattr(n, "args", []):
                walk(a)
        walk(root)
        atom_q = {}
        for lf in leaves:
            a = _atom_of(lf)
            if a not in atom_q:
                try:
                    atom_q[a] = parser.parse(fold(LB.convert_condition(lf, ConversionState())))
                except Exception:  # noqa: BLE001
                    atom_q[a] = None
        try:
            full_q = parser.parse(fold(LB.convert(SigmaCollection.from_yaml(text))[0]))
        except Exception:  # noqa: BLE001
            full_q = None
        rng = random.Random(f"{SEED}:{rid}:cuts")
        cut_list = sorted(sorted(c) for c in cuts)
        cuts_sampled = len(cut_list) > CAP_CUTS
        if cuts_sampled:
            cut_list = sorted(rng.sample(cut_list, CAP_CUTS))
        rule_info[rid] = {"path": path, "cut_f": cut, "min_s": m["min_s"], "necessary": sorted(nec),
                          "possible": sorted(possible), "positive_named": sorted(pos_fields),
                          "filter_only": sorted(filter_only), "null_filter": sorted(null_filter),
                          "n_min_cuts": len(cuts), "cuts_sampled": cuts_sampled,
                          "keyword_paths": keyword_paths, "atoms_unconverted": sum(v is None for v in atom_q.values()),
                          "full_query": full_q is not None}
        refs = sorted(set(b["sample"][rid]) | {b["first"][rid]})
        pairs_all = None
        for ref in refs:
            ev = events[ref]
            vals = {k.lower(): v for k, v in ev["values"].items()}
            convs = b["event_convs"][rid][ref]
            colmap = defaultdict(set)
            for conv in convs:
                for f, cols in b["field_columns"][rid].get(conv, {}).items():
                    for c in cols or []:
                        colmap[f].add(c)
            doc_val = {}
            for f in all_fields:
                v = next((vals[c.lower()] for c in sorted(colmap.get(f, ())) if c.lower() in vals), None)
                if v is not None:
                    doc_val[f] = v
            present = set(doc_val)
            absent = all_fields - present

            def doc_of(deleted):
                return {f.lower(): str(v).lower() for f, v in doc_val.items() if f not in deleted}
            d0 = doc_of(set())
            atom_true = {a: (offline_eval(q, d0) if q is not None else None) for a, q in atom_q.items()}
            sat = []
            ea_ok = not keyword_paths
            for s in ms:
                vals_s = [atom_true.get(a) for a in s]
                if any(v is None for v in vals_s):
                    ea_ok = False
                if all(v is True for v in vals_s):
                    sat.append(frozenset(f for f, _ in s if f))
            ref_base = offline_eval(full_q, d0) if full_q is not None else None
            deletions = []
            for f in sorted(present & pos_fields):
                deletions.append(("D-single", (f,)))
            for f in sorted(present & filter_only):
                deletions.append(("D-filter", (f,)))
            if cut not in ("", "0", "1"):
                for c in cut_list:
                    dd = tuple(sorted(set(c) & present))
                    if dd:
                        deletions.append(("D-cut", dd))
                if pairs_all is None:
                    allp = sorted(itertools.combinations(sorted(pos_fields), 2))
                    rp = random.Random(f"{SEED}:{rid}:pairs")
                    pairs_all = sorted(rp.sample(allp, CAP_PAIRS)) if len(allp) > CAP_PAIRS else allp
                    rule_info[rid]["pairs_sampled"] = len(allp) > CAP_PAIRS
                    rule_info[rid]["n_pairs"] = len(allp)
                for pr in pairs_all:
                    if set(pr) <= present:
                        deletions.append(("D-pair", pr))
            for dtype, dd in deletions:
                dset = set(dd)
                eff = dset | absent
                p_cut = any(set(c) <= eff and set(c) & dset for c in cuts)
                p_cut_rule = any(set(c) <= dset for c in cuts)
                p_nec = bool(dset & nec)
                p_npos = bool(dset & pos_fields)
                p_nany = bool(dset & all_fields)
                p_ea = (all(s & dset for s in sat) if sat else None) if ea_ok else None
                ref_after = offline_eval(full_q, doc_of(dset)) if full_q is not None else None
                rows.append({"rule_id": rid, "path": path, "event_ref": ref,
                             "in_sample": int(ref in b["sample"][rid]), "is_first": int(ref == b["first"][rid]),
                             "dataset": ref.split(":")[0], "channel": ev["channel"],
                             "logsource": m["logsource_category"] or "", "dtype": dtype,
                             "deleted": "|".join(dd), "cut_f": cut, "min_s": m["min_s"],
                             "necessary": "|".join(sorted(nec)),
                             "pred_cut": int(p_cut), "pred_cut_rule": int(p_cut_rule),
                             "pred_necessary": int(p_nec),
                             "pred_naive_positive": int(p_npos), "pred_naive_any": int(p_nany),
                             "pred_event_aware": "" if p_ea is None else int(p_ea),
                             "n_paths_satisfied": len(sat) if ea_ok else "",
                             "ref_fires_before": "" if ref_base is None else int(ref_base),
                             "ref_fires_after": "" if ref_after is None else int(ref_after),
                             "null_filter_hit": int(bool(dset & null_filter))})
    for i, r in enumerate(rows):
        r["pid"] = i
    cols = ["pid"] + [k for k in rows[0] if k != "pid"]
    with open(PRED, "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=cols, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    h = sha256(PRED)
    (S4 / "predictions.sha256").write_text(f"{h}  {PRED.name}  {time.strftime('%Y-%m-%dT%H:%M:%S')}\n",
                                           encoding="utf-8")
    (S4 / "rule_info.json").write_text(json.dumps(
        {"versions": versions(("pySigma", "pySigma-backend-opensearch", "luqum", "pyparsing", "PyYAML")),
         "rules": rule_info}, ensure_ascii=False, indent=0), encoding="utf-8")
    print(f"{len(rows)} deletions predicted; sha256 {h}")
    return 0


# ================================================================== evaluate (pySigma 2.0.3)
def absent_as_sigma_num(cond, fields):
    """stage3_analyse.absent_as_sigma, plus unquoted numeric comparisons (`EventID=4720`,
    `DestinationPort=9389`), which backend 2.1.1 writes for integer values: on an absent field
    they are false too."""
    import stage3_analyse as A
    out = cond
    for field in fields:
        f = re.escape(field)
        out = re.sub(rf"(?<![\w`])`?{f}`?\s*(?:=|<>|!=|<=|>=|<|>)\s*-?\d+(?:\.\d+)?(?![\w.])", "0", out, flags=re.I)
    return A.absent_as_sigma(out, fields)


def evaluate():
    rec = (S4 / "predictions.sha256").read_text(encoding="utf-8").split()[0]
    if sha256(PRED) != rec:
        sys.exit("stage4_predictions.csv differs from the digest written by `predict`; not evaluating")
    b = json.loads((S4 / "base.json").read_text(encoding="utf-8"))
    events = {}
    for line in open(S4 / "events.jsonl", encoding="utf-8"):
        e = json.loads(line)
        events[e["ref"]] = e
    t0 = time.time()
    con = sqlite3.connect(":memory:")
    con.create_function("REGEXP", 2, regexp, deterministic=True)

    def fires(ref, rid, deleted_cols):
        ev = events[ref]
        vals = {k: v for k, v in ev["values"].items() if k.lower() not in deleted_cols}
        names = list(vals)
        con.execute("DROP TABLE IF EXISTS logs")
        con.execute("CREATE TABLE logs (_rid INTEGER, " + ", ".join(f"`{n}` TEXT COLLATE NOCASE" for n in names) + ")")
        con.execute(f"INSERT INTO logs VALUES (1{',?' * len(names)})", [str(v) for v in vals.values()])
        out, sqls = False, []
        for conv in b["event_convs"][rid][ref]:
            q = b["rules"][rid]["queries"][conv]
            if ev["channel"].lower() not in {c.lower() for c in q["channels"]}:
                continue
            sqls.append(q["sql"])
            if query_ro(con, "logs", q["sql"]):
                out = True
        return out, sqls

    rows = []
    base_ok = {}
    mb, unhandled = 0, 0
    for p in csv.DictReader(open(PRED, encoding="utf-8")):
        rid, ref = p["rule_id"], p["event_ref"]
        if (rid, ref) not in base_ok:
            base_ok[(rid, ref)] = fires(ref, rid, set())[0]
        convs = b["event_convs"][rid][ref]
        cols = set()
        for f in p["deleted"].split("|"):
            for conv in convs:
                cols |= {c.lower() for c in (b["field_columns"][rid].get(conv, {}).get(f) or [])}
        after, sqls = fires(ref, rid, cols)
        mech_b = ""
        if not after:
            rew = [absent_as_sigma_num(s, sorted(cols)) for s in sqls]
            if any(x is None for x in rew):
                mech_b = "unhandled"
                unhandled += 1
            else:
                vals = {k: v for k, v in events[ref]["values"].items() if k.lower() not in cols}
                con.execute("DROP TABLE IF EXISTS logs")
                names = list(vals)
                con.execute("CREATE TABLE logs (_rid INTEGER, " + ", ".join(f"`{n}` TEXT COLLATE NOCASE" for n in names) + ")")
                con.execute(f"INSERT INTO logs VALUES (1{',?' * len(names)})", [str(v) for v in vals.values()])
                hit = any(query_ro(con, "logs", s) for s in rew)
                mech_b = int(hit)
                mb += hit
        rows.append({"pid": p["pid"], "fires_before": int(base_ok[(rid, ref)]), "fires_after": int(after),
                     "silenced": int(not after), "deleted_columns": "|".join(sorted(cols)), "mechanism_b": mech_b})
        if len(rows) % 20000 == 0:
            print(f"{len(rows)} deletions, {time.time() - t0:.0f}s", flush=True)
    with open(OUTC, "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]), lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    (S4 / "evaluate_info.json").write_text(json.dumps(
        {"versions": versions(("pySigma", "pySigma-backend-sqlite", "pysigma-pipeline-sysmon",
                               "pysigma-pipeline-windows", "pyparsing")),
         "deletions": len(rows), "baseline_not_firing": sum(1 for v in base_ok.values() if not v),
         "mechanism_b": mb, "mechanism_b_rewrite_unhandled": unhandled,
         "seconds": round(time.time() - t0)}, indent=1), encoding="utf-8")
    print(f"{len(rows)} deletions; baseline not firing {sum(1 for v in base_ok.values() if not v)}; "
          f"mechanism B {mb}; unhandled {unhandled}; {time.time() - t0:.0f}s")
    return 0


# ================================================================== analyse
PREDICTORS = ("pred_cut", "pred_cut_rule", "pred_necessary", "pred_naive_positive", "pred_naive_any", "pred_event_aware")


def fisher_two_sided(a, b, c, d):
    """Fisher's exact test, two-sided, for [[a, b], [c, d]]."""
    from math import comb
    r1, r2, c1, n = a + b, c + d, a + c, a + b + c + d

    def p(x):
        return comb(r1, x) * comb(r2, c1 - x) / comb(n, c1)
    p0 = p(a)
    lo, hi = max(0, c1 - r2), min(r1, c1)
    return sum(p(x) for x in range(lo, hi + 1) if p(x) <= p0 * (1 + 1e-9))


def matrix(rows, key, weight=None):
    cm = Counter()
    for r in rows:
        if r[key] == "":
            continue
        cm[(r[key] == "1", r["silenced"] == "1")] += weight(r) if weight else 1
    tp, fp, fn, tn = cm[(True, True)], cm[(True, False)], cm[(False, True)], cm[(False, False)]
    n = tp + fp + fn + tn
    rnd = (lambda x: round(x, 2)) if weight else (lambda x: x)
    return {"tp": rnd(tp), "fp": rnd(fp), "fn": rnd(fn), "tn": rnd(tn), "n": rnd(n),
            "precision": round(tp / (tp + fp), 4) if tp + fp else None,
            "recall": round(tp / (tp + fn), 4) if tp + fn else None,
            "accuracy": round((tp + tn) / n, 4) if n else None}


def rule_level(rows, key):
    """Per (rule, deleted set) within a deletion type, over the rule's events: predicted and
    observed as silenced-on-all / kept-on-all / mixed."""
    g = defaultdict(lambda: [set(), set()])
    for r in rows:
        if r[key] == "":
            continue
        g[(r["rule_id"], r["deleted"])][0].add(r[key] == "1")
        g[(r["rule_id"], r["deleted"])][1].add(r["silenced"] == "1")
    lab = lambda s: "silenced" if s == {True} else "kept" if s == {False} else "mixed"  # noqa: E731
    t = Counter((lab(p), lab(o)) for p, o in g.values())
    return {"units": len(g), "rules": len({k[0] for k in g}), "agree": sum(v for (p, o), v in t.items() if p == o),
            "table": {f"pred {p} / obs {o}": v for (p, o), v in sorted(t.items())}}


def block(rows):
    w = Counter(r["rule_id"] for r in rows)
    out = {"firings": len(rows), "rules": len(w)}
    for k in PREDICTORS:
        out[k] = {"firing": matrix(rows, k), "firing_rule_weighted": matrix(rows, k, lambda r: 1 / w[r["rule_id"]]),
                  "rule": rule_level(rows, k)}
    return out


def analyse():
    pred = {r["pid"]: r for r in csv.DictReader(open(PRED, encoding="utf-8"))}
    for o in csv.DictReader(open(OUTC, encoding="utf-8")):
        pred[o["pid"]].update(o)
    rows_all = list(pred.values())
    # a deletion counts only if the engine fired on the event before it
    excluded = [r for r in rows_all if r["fires_before"] != "1"]
    rows = [r for r in rows_all if r["fires_before"] == "1"]
    b = json.loads((S4 / "base.json").read_text(encoding="utf-8"))
    ri = json.loads((S4 / "rule_info.json").read_text(encoding="utf-8"))["rules"]
    ev = json.loads((S4 / "evaluate_info.json").read_text(encoding="utf-8"))

    def cutg(c):
        return "unbounded/0" if c in ("", "0") else c if c in ("1", "2") else ">=3"

    def analysis(sel):
        R = [r for r in rows if sel(r)]
        res = {"by_type": {t: block([r for r in R if r["dtype"] == t])
                           for t in ("D-single", "D-filter", "D-cut", "D-pair")}}
        single = [r for r in R if r["dtype"] == "D-single"]
        necs = [r for r in single if r["deleted"] in r["necessary"].split("|")]
        rs = defaultdict(set)
        for r in necs:
            rs[r["rule_id"]].add(r["silenced"])
        res["necessary_single"] = {"firings": len(necs), "silenced": sum(r["silenced"] == "1" for r in necs),
                                   "rules": len(rs), "rules_silenced_on_every_deletion": sum(v == {"1"} for v in rs.values())}
        flt = [r for r in R if r["dtype"] == "D-filter"]
        rf = defaultdict(set)
        for r in flt:
            rf[r["rule_id"]].add(r["fires_after"])
        res["filter_only_single"] = {
            "firings": len(flt), "still_firing": sum(r["fires_after"] == "1" for r in flt),
            "rules": len(rf), "rules_firing_after_every_deletion": sum(v == {"1"} for v in rf.values()),
            "exceptions": [{"path": r["path"], "event": r["event_ref"], "deleted": r["deleted"],
                            "null_filter": r["null_filter_hit"] == "1", "reference_fires_after": r["ref_fires_after"]}
                           for r in flt if r["fires_after"] == "0"]}
        c1 = defaultdict(set)
        for r in necs:
            if r["cut_f"] == "1" and r["min_s"] not in ("", "0", "1"):
                c1[r["rule_id"]].add(r["silenced"])
        res["cut1_mins2_necessary"] = {"rules": len(c1), "silenced_on_every_event": sum(v == {"1"} for v in c1.values())}
        surv = defaultdict(set)
        for r in single:
            surv[r["rule_id"]].add(r["silenced"])
        cut_of = {r["rule_id"]: r["cut_f"] for r in single}
        g2 = [rid for rid in surv if cut_of[rid] not in ("", "0", "1")]
        g1 = [rid for rid in surv if cut_of[rid] == "1"]
        a = sum(surv[x] == {"0"} for x in g2)
        c = sum(surv[x] == {"0"} for x in g1)
        res["single_deletion_survival"] = {
            "cut>=2": {"rules": len(g2), "kept_after_every_single": a},
            "cut=1": {"rules": len(g1), "kept_after_every_single": c},
            "fisher_two_sided_p": fisher_two_sided(a, len(g2) - a, c, len(g1) - c) if g1 and g2 else None}
        dc = [r for r in R if r["dtype"] == "D-cut"]
        rc = defaultdict(set)
        for r in dc:
            rc[r["rule_id"]].add(r["silenced"])
        res["d_cut"] = {"firings": len(dc), "silenced": sum(r["silenced"] == "1" for r in dc),
                        "rules": len(rc), "rules_silenced_on_every_cut_and_event": sum(v == {"1"} for v in rc.values())}
        return res

    main = analysis(lambda r: r["in_sample"] == "1")
    firsts = analysis(lambda r: r["is_first"] == "1")
    S = [r for r in rows if r["in_sample"] == "1"]
    bd = {}
    for name, key in (("dataset", lambda r: r["dataset"]), ("logsource", lambda r: r["logsource"]),
                      ("cut_f", lambda r: cutg(r["cut_f"]))):
        g = defaultdict(list)
        for r in S:
            g[key(r)].append(r)
        bd[name] = {k: {t: {"firings": len(x), "rules": len({r["rule_id"] for r in x}),
                            "silenced": sum(r["silenced"] == "1" for r in x),
                            "pred_cut": matrix(x, "pred_cut"), "pred_cut_rule": matrix(x, "pred_cut_rule")}
                        for t in ("D-single", "D-filter", "D-cut", "D-pair")
                        for x in [[r for r in v if r["dtype"] == t]] if x}
                    for k, v in sorted(g.items(), key=lambda kv: -len(kv[1]))}
    top = Counter(r["rule_id"] for r in S).most_common(10)

    # disagreements of the cut prediction, every case; reasons also for the rule-level variant
    def reason(r):
        eng_fires = r["fires_after"] == "1"
        if r["ref_fires_after"] != "" and (r["ref_fires_after"] == "1") != eng_fires:
            return "engine"
        if r["silenced"] == "1" and r["null_filter_hit"] == "1" and r["pred_event_aware"] == "0":
            return "null_filter"
        if r["pred_event_aware"] != "" and r["pred_event_aware"] == r["silenced"]:
            return "event_path"
        return "other"
    cut_rule_dis = Counter((reason(r), r["in_sample"]) for r in rows if r["pred_cut_rule"] != r["silenced"])
    dis = []
    for r in rows:
        if r["pred_cut"] == r["silenced"]:
            continue
        eng_fires = r["fires_after"] == "1"
        if r["ref_fires_after"] != "" and (r["ref_fires_after"] == "1") != eng_fires:
            why = "engine"
        elif r["silenced"] == "1" and r["null_filter_hit"] == "1" and r["pred_event_aware"] == "0":
            why = "null_filter"
        elif r["pred_event_aware"] != "" and r["pred_event_aware"] == r["silenced"]:
            why = "event_path"
        else:
            why = "other"
        dis.append({"reason": why, "path": r["path"], "event": r["event_ref"], "dtype": r["dtype"],
                    "deleted": r["deleted"], "cut_f": r["cut_f"], "necessary": r["necessary"],
                    "pred_cut": r["pred_cut"], "silenced": r["silenced"], "event_aware": r["pred_event_aware"],
                    "n_paths_satisfied": r["n_paths_satisfied"], "reference_fires_after": r["ref_fires_after"],
                    "null_filter_hit": r["null_filter_hit"], "in_sample": r["in_sample"], "is_first": r["is_first"]})
    by_rule = defaultdict(Counter)
    for d in dis:
        by_rule[(d["path"], d["cut_f"], d["necessary"], d["reason"], d["pred_cut"])][d["dtype"]] += 1
    ref_disagree_engine_before = sorted({(r["path"], r["event_ref"]) for r in rows if r["ref_fires_before"] == "0"})
    ref_disagree_engine_before = {"rule_events": len(ref_disagree_engine_before),
                                  "rules": sorted({p for p, _ in ref_disagree_engine_before}),
                                  "of_rule_events": len({(r["rule_id"], r["event_ref"]) for r in rows})}
    out = {
        "versions_evaluate": ev["versions"],
        "versions_base": b["versions"],
        "versions_predict": json.loads((S4 / "rule_info.json").read_text(encoding="utf-8"))["versions"],
        "pool": {"size": b["pool_size"], "stage3": b["stage3_pool_size"], "changes": b["pool_changes"],
                 "status": b["status"], "conversion_errors": b["conversion_errors_stage4"]},
        "events": {"rules_with_fewer_than_20": sum(1 for v in b["sample"].values() if len(v) < N_EVENTS),
                   "sampled_events": sum(len(v) for v in b["sample"].values()),
                   "distinct_events": len({x for v in b["sample"].values() for x in v} | set(b["first"].values())),
                   "sample_by_dataset": dict(Counter(x.split(":")[0] for v in b["sample"].values() for x in v)),
                   "first_by_dataset": dict(Counter(x.split(":")[0] for x in b["first"].values()))},
        "deletions": {"total_rows": len(rows), "sample_rows": len(S),
                      "first_rows": sum(r["is_first"] == "1" for r in rows),
                      "by_type_sample": dict(Counter(r["dtype"] for r in S)),
                      "rules_cuts_sampled": sorted(ri[x]["path"] for x in ri if ri[x].get("cuts_sampled")),
                      "rules_pairs_sampled": sorted(ri[x]["path"] for x in ri if ri[x].get("pairs_sampled")),
                      "rules_with_keyword_paths": sorted(ri[x]["path"] for x in ri if ri[x]["keyword_paths"]),
                      "rules_with_unconverted_atoms": sorted(ri[x]["path"] for x in ri if ri[x]["atoms_unconverted"]),
                      "rules_without_full_reference_query": sorted(ri[x]["path"] for x in ri if not ri[x]["full_query"])},
        "excluded_fires_before_0": {"rows": len(excluded), "rules": sorted({r["path"] for r in excluded})},
        "baseline": {"engine_not_firing_on_sampled_event": ev["baseline_not_firing"],
                     "reference_not_firing_before_deletion": ref_disagree_engine_before},
        "mechanism_b": {"count": ev["mechanism_b"], "rewrite_unhandled": ev["mechanism_b_rewrite_unhandled"]},
        "sample20": main, "first_event": firsts, "breakdowns": bd,
        "top10_rules_by_firings": [{"path": b["rules"][rid]["path"], "rows": n} for rid, n in top],
        "disagreements": {"count": len(dis), "by_reason": dict(Counter(d["reason"] for d in dis)),
                          "by_reason_sample": dict(Counter(d["reason"] for d in dis if d["in_sample"] == "1")),
                          "by_rule": [{"path": k[0], "cut_f": k[1], "necessary": k[2], "reason": k[3],
                                       "pred_cut": k[4], "rows_by_type": dict(v)}
                                      for k, v in sorted(by_rule.items())],
                          "cases": dis,
                          "pred_cut_rule_by_reason": dict(Counter(k[0] for k in cut_rule_dis.elements())),
                          "pred_cut_rule_by_reason_sample": dict(Counter(k[0] for k in cut_rule_dis.elements() if k[1] == "1"))},
    }
    SUMM.write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps({k: out[k] for k in ("excluded_fires_before_0", "baseline", "mechanism_b")}, ensure_ascii=False)[:3000])
    print("disagreements", out["disagreements"]["by_reason"])
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    step = sys.argv[1] if len(sys.argv) > 1 else ""
    fn = {"base": base, "predict": predict, "evaluate": evaluate, "analyse": analyse}.get(step)
    sys.exit(fn() if fn else print(__doc__) or 2)
