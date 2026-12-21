"""Stage 3, part 2: rule operability under the profiles, from the firings of stage3_evaluate.py.

Reads data/external/stage3/{rules.json, firings.pkl, rows_D*.pkl, D*.sqlite},
data/external/profiles/membership_D*.tsv (Stage 2), core/results.csv (Paper 1 measures).
Writes telemetry/results/stage3_operability.json, rule_operability.csv, lost_firings.csv
(see `write_lost`), and prints nothing that is not in the JSON.

    python paper1/telemetry/stage3_analyse.py
"""
from __future__ import annotations

import csv
import itertools
import json
import math
import pickle
import random
import re
import sqlite3
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import paths  # noqa: E402  (the folders, from the command line)
from stage3_evaluate import (DATASETS, EXT, FIELD_FILTERS, OUT, RES, SEC, SYSMON,  # noqa: E402
                             identifiers, no4688)

CORPUS = paths.CORPUS
COLS = ["P1", "P1u", "P1s", "P2", "P2b", "P3", "P3u", "P3s"]
PROFILE_FF = {"P1": "ffP1", "P1u": "ffP1", "P1s": "ffP1", "P2b": "ffP2b"}
# comparisons: (profile, baseline, scope)
COMPARISONS = [("P3", "P1", "all"), ("P2", "P1", "paired"), ("P2b", "P1", "paired"),
               ("P3", "P1", "paired"), ("P3u", "P1u", "all"), ("P1u", "P1", "all")]
SEED = 20261107
SAMPLE_N = 300
REDLINE = "malware/redline/"
NO4688 = set(no4688())
# a value no rule condition matches; see Data.null_negation (author's decision of 2026-11-09:
# firings lost only through SQL's NOT over NULL are `other`, not `field_unavailable`)
OTHER_NULL_NEGATION = "negation over an absent field: SQL NOT over NULL is NULL"
AUDIT_RENAME = {"Image": "NewProcessName", "ParentImage": "ParentProcessName",
                "LogonId": "SubjectLogonId"}


# ------------------------------------------------------------------ inputs
def load_membership(ds):
    cols = {c: bytearray() for c in COLS}
    with open(EXT / "profiles" / f"membership_{ds}.tsv", encoding="utf-8") as fh:
        hdr = fh.readline().rstrip("\n").split("\t")
        assert hdr == COLS, hdr
        for line in fh:
            for c, v in zip(COLS, line.rstrip("\n").split("\t")):
                cols[c].append(2 if v == "-" else int(v))
    return cols


def load_ff_rows(ds):
    """rid -> tuple of fields the filter removes from that row (only those present)."""
    con = sqlite3.connect(OUT / f"{ds}.sqlite")
    out = {}
    tabs = {ch: t for ch, t, _ in con.execute("SELECT channel, tbl, n FROM channels")}
    for ff, (ch, _eid, flds) in FIELD_FILTERS.items():
        t = tabs.get(ch)
        names = {x[0] for x in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if t is None or f"{ff}_{t}" not in names:
            out[ff] = {}
            continue
        cols = {r[1].lower(): r[1] for r in con.execute(f"PRAGMA table_info({t})")}
        have = [f for f in flds if f.lower() in cols]
        sel = ", ".join(f"m.`{f}` IS NOT NULL" for f in have)
        rows = {}
        for r in con.execute(f"SELECT m._rid, {sel} FROM {t} m JOIN {ff}_{t} f ON m._rid=f._rid"):
            rows[r[0]] = tuple(f for f, p in zip(have, r[1:]) if p)
        out[ff] = rows
    con.close()
    return out


def paper1_measures():
    return {r["id"]: r for r in csv.DictReader(open(paths.CORE / "results.csv",
                                                    encoding="utf-8"))}


def rule_fieldsets(path):
    """Paper 1's antichain M(r), projected on fields (core/minsupport.minsets)."""
    import yaml
    from minsupport import minsets
    from sigma.rule import SigmaRule
    doc = yaml.safe_load((CORPUS / path).read_text(encoding="utf-8"))
    rule = SigmaRule.from_dict(doc)
    sets = minsets(rule.detection.parsed_condition[0].parse())
    return [frozenset(f for f, _ in s if f is not None) for s in sets]


def min_cuts(fsets, cut):
    if not cut or any(not f for f in fsets):
        return []
    universe = sorted(set().union(*fsets))
    return [frozenset(c) for c in itertools.combinations(universe, cut)
            if all(set(c) & f for f in fsets)]


_LIT = r"'(?:[^']|'')*'"


def absent_as_sigma(cond, fields):
    """Rewrite `cond` so that every condition on `fields` takes the value Sigma gives it on an
    absent field: a value condition (`LIKE`, `=`, `REGEXP`) and `IS NOT NULL` become 0,
    `IS NULL` becomes 1. Returns None if a field is still named afterwards (a form not
    handled), so the caller does not guess."""
    out = cond
    for field in fields:
        f = re.escape(field)
        out = re.sub(rf"(?<![\w`])`?{f}`?\s+IS\s+NOT\s+NULL", "0", out, flags=re.I)
        out = re.sub(rf"(?<![\w`])`?{f}`?\s+IS\s+NULL", "1", out, flags=re.I)
        out = re.sub(rf"(?<![\w`])`?{f}`?(?:\s+LIKE\s+{_LIT}(?:\s+ESCAPE\s+'\\')?|\s+REGEXP\s+{_LIT}"
                     rf"|\s*=\s*{_LIT})", "0", out, flags=re.I)
        if any(n.lower() == field.lower() for _, _, n in identifiers(out)):
            return None
    return out


def predicted(cuts, d, prof):
    """Paper 1's prediction for one firing: the rule is silenced on the event if every field of
    some minimum cut is absent there under the profile and at least one of them is absent
    because of the profile. Absent = removed by the profile's field filter (`d`), plus, on the
    4688 rows of P2b, the 19 `no_4688_equivalent` fields, which no 4688 event carries (author's
    decision of 2026-11-09). The second condition keeps a cut made only of fields 4688 never has
    from counting: such a cut is absent under P1 as well, so the profile does not cause it."""
    d = set(d)
    absent = d | (NO4688 if PROFILE_FF.get(prof) == "ffP2b" else set())
    return any(c <= absent and c & d for c in (cuts or []))


# ------------------------------------------------------------------ helpers
def logsource(rule):
    return rule["category"] or f"service:{rule.get('service')}"


def cut_group(cut):
    return "1" if cut == "1" else ("0 / n.a." if cut in ("0", "") else ">=2")


def wilson(k, n, z=1.96):
    if n == 0:
        return (None, None)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (round(c - h, 4), round(c + h, 4))


def med(xs):
    return round(statistics.median(xs), 4) if xs else None


class Data:
    def __init__(self):
        self.rules = {r["id"]: r for r in json.loads((OUT / "rules.json").read_text(encoding="utf-8"))}
        with open(OUT / "firings.pkl", "rb") as fh:
            self.firings = pickle.load(fh)
        self.mem, self.ff, self.rows = {}, {}, {}
        for ds in DATASETS:
            self.mem[ds] = load_membership(ds)
            self.ff[ds] = load_ff_rows(ds)
            with open(OUT / f"rows_{ds}.pkl", "rb") as fh:
                self.rows[ds] = pickle.load(fh)
            assert len(self.rows[ds]["file"]) == len(self.mem[ds]["P1"]), ds
        self.p1 = paper1_measures()
        self._fire = {}
        self._nn, self._con = {}, {}
        self.nn_guarded = 0

    def removed(self, ds, profile, rid):
        ff = PROFILE_FF.get(profile)
        return self.ff[ds][ff].get(rid, ()) if ff else ()

    def fire(self, rid_rule, ds, profile):
        """Set of row ids the rule fires on under the profile (event and field filter)."""
        key = (rid_rule, ds, profile)
        if key in self._fire:
            return self._fire[key]
        f = self.firings.get(rid_rule, {})
        main, ffs = set(), defaultdict(set)
        for conv in f.values():
            for kind, ids in conv.get(ds, {}).items():
                (main if kind == "main" else ffs[kind]).update(ids)
        ff = PROFILE_FF.get(profile)
        if ff:
            affected = self.ff[ds][ff]
            s = {r for r in main if r not in affected} | ffs[ff]
        else:
            s = main
        m = self.mem[ds][profile]
        s = {r for r in s if m[r - 1] == 1}
        self._fire[key] = s
        return s

    def null_negation(self, rid_rule, ds, prof, r, fields):
        """True if the firing is lost only because SQL's NOT over NULL is NULL (mechanism B).

        The rule's query is evaluated again on the profile's copy of the row, with every
        condition on a removed field replaced by the value Sigma gives it on an absent field
        (`absent_as_sigma`): a value condition is false, so a filter over it is not matched
        and `not filter` is true. SQLite instead gives `NULL`, and `NOT NULL` is `NULL`. If
        the rewritten query selects the row, the loss comes from the evaluation path, not from
        the profile. A query with a condition form the rewrite does not handle is left as
        `field_unavailable` and counted in `null_negation_guarded`.
        """
        key = (rid_rule, ds, prof, r, tuple(sorted(fields)))
        if key in self._nn:
            return self._nn[key]
        from stage3_evaluate import query, regexp
        if ds not in self._con:
            c = sqlite3.connect(OUT / f"{ds}.sqlite")
            c.create_function("REGEXP", 2, regexp, deterministic=True)
            self._con[ds] = (c, list(c.execute("SELECT channel, tbl, n FROM channels")))
        con, chans = self._con[ds]
        ff = PROFILE_FF[prof]
        res = False
        for ch, t, _ in chans:
            if not con.execute(f"SELECT 1 FROM sqlite_master WHERE name='{ff}_{t}'").fetchone():
                continue
            if not con.execute(f"SELECT 1 FROM {ff}_{t} WHERE _rid=?", (r,)).fetchone():
                continue
            conds = [q["sql"] for q in self.rules[rid_rule]["queries"].values()
                     if "sql" in q and ch in q.get("channels", [])]
            rew = [absent_as_sigma(c, fields) for c in conds]
            if any(x is None for x in rew):
                self.nn_guarded += 1
                break
            schema = con.execute("SELECT sql FROM sqlite_master WHERE name=?", (f"{ff}_{t}",)).fetchone()[0]
            con.execute("DROP TABLE IF EXISTS temp.nn")
            con.execute(schema.replace(f"CREATE TABLE {ff}_{t} ", "CREATE TEMP TABLE nn ", 1))
            con.execute(f"INSERT INTO nn SELECT * FROM {ff}_{t} WHERE _rid=?", (r,))
            res = any(query(con, "nn", c, Counter()) for c in rew)
            break
        self._nn[key] = res
        return res

    def in_scope(self, ds, scope, rid):
        if scope == "all":
            return True
        return self.mem[ds]["P2"][rid - 1] != 2

    def is_redline(self, ds, rid):
        if ds != "D3":
            return False
        r = self.rows[ds]
        return REDLINE in r["files"][r["file"][rid - 1]]


# ------------------------------------------------------------------ comparison
def compare(D: Data, pool, prof, base, scope, datasets=DATASETS, row_filter=None, lost_out=None):
    """Rules lost, firings lost, causes, gains for `prof` against `base` within `scope`."""
    per_rule = {}
    causes = Counter()
    other_cases = []
    other_why = Counter()
    gains = Counter()
    for rid in pool:
        b_all, x_all, lost_n = 0, 0, 0
        gained = 0
        for ds in datasets:
            if scope == "paired" and ds == "D1":
                continue
            b = {r for r in D.fire(rid, ds, base) if D.in_scope(ds, scope, r)}
            x = {r for r in D.fire(rid, ds, prof) if D.in_scope(ds, scope, r)}
            if row_filter:
                b = {r for r in b if row_filter(ds, r)}
                x = {r for r in x if row_filter(ds, r)}
            b_all += len(b)
            x_all += len(x)
            gained += len(x - b)
            m = D.mem[ds][prof]
            for r in b - x:
                lost_n += 1
                if m[r - 1] != 1:
                    c = "event_not_collected"
                else:
                    d = set(D.removed(ds, prof, r)) - set(D.removed(ds, base, r))
                    c = "field_unavailable" if d else "other"
                    why = "no field removed"
                    if d and D.null_negation(rid, ds, prof, r, d):
                        c, why = "other", OTHER_NULL_NEGATION
                    if c == "other":
                        other_why[why] += 1
                    if c == "other" and len(other_cases) < 50:
                        other_cases.append({"rule": rid, "path": D.rules[rid]["path"],
                                            "event": f"{ds}:{r}", "reason": why,
                                            "removed_in_profile": D.removed(ds, prof, r),
                                            "removed_in_baseline": D.removed(ds, base, r)})
                causes[c] += 1
                if lost_out is not None:
                    lost_out.append((rid, f"{ds}:{r}", prof, c, d if c == "field_unavailable" else set()))
        if b_all:
            per_rule[rid] = {"base": b_all, "prof": x_all, "lost": lost_n, "gained": gained}
        if gained:
            gains[rid] = gained
    n = len(per_rule)
    lost_rules = [r for r, v in per_rule.items() if v["prof"] == 0]
    shares = [v["lost"] / v["base"] for v in per_rule.values()]
    tot_b = sum(v["base"] for v in per_rule.values())
    tot_l = sum(v["lost"] for v in per_rule.values())
    return {
        "profile": prof, "baseline": base, "scope": scope,
        "pool": n,
        "rules_lost": len(lost_rules),
        "rules_lost_share": round(len(lost_rules) / n, 4) if n else None,
        "rules_lost_ci95": wilson(len(lost_rules), n),
        "firings_base": tot_b, "firings_lost": tot_l,
        "firings_lost_pooled": round(tot_l / tot_b, 4) if tot_b else None,
        "firings_lost_median_per_rule": med(shares),
        "firings_lost_mean_per_rule": round(sum(shares) / n, 4) if n else None,
        "causes": dict(causes),
        "other_cases": other_cases,
        "other_by_reason": dict(other_why),
        "rules_with_gains": len(gains), "firings_gained": sum(gains.values()),
        "_per_rule": per_rule, "_lost_rules": lost_rules,
    }


def strip(d):
    return {k: v for k, v in d.items() if not k.startswith("_")}


def breakdown(D, res, key):
    """Group a comparison's per-rule outcome by key(rule id)."""
    g = defaultdict(lambda: {"pool": 0, "lost": 0, "shares": []})
    for rid, v in res["_per_rule"].items():
        k = key(rid)
        g[k]["pool"] += 1
        g[k]["lost"] += v["prof"] == 0
        g[k]["shares"].append(v["lost"] / v["base"])
    return {k: {"pool": x["pool"], "rules_lost": x["lost"],
                "rules_lost_share": round(x["lost"] / x["pool"], 4),
                "firings_lost_median_per_rule": med(x["shares"])}
            for k, x in sorted(g.items(), key=lambda kv: -kv[1]["pool"])}


# ------------------------------------------------------------------ prediction
def prediction(D, pool, prof, base, scope, cuts):
    """Predict field_unavailable from Paper 1's measures and compare with what happened."""
    cm = Counter()
    disagree = []
    universe_rules = set()
    excluded = Counter()
    for rid in pool:
        mc = cuts.get(rid)
        for ds in DATASETS:
            if scope == "paired" and ds == "D1":
                continue
            b = {r for r in D.fire(rid, ds, base) if D.in_scope(ds, scope, r)}
            x = D.fire(rid, ds, prof)
            m = D.mem[ds][prof]
            for r in b:
                if m[r - 1] != 1:
                    continue
                d = set(D.removed(ds, prof, r)) - set(D.removed(ds, base, r))
                if not d:
                    continue
                pred = predicted(mc, d, prof)
                obs = r not in x
                if obs and D.null_negation(rid, ds, prof, r, d):
                    # cause `other` (mechanism B): not a field_unavailable outcome; kept out of
                    # the matrix and counted on its own
                    excluded[(pred, rid)] += 1
                    continue
                universe_rules.add(rid)
                cm[(pred, obs)] += 1
                if pred != obs:
                    disagree.append({"rule": rid, "path": D.rules[rid]["path"], "event": f"{ds}:{r}",
                                     "fields_removed": sorted(d), "predicted": pred,
                                     "observed_silenced": obs,
                                     "cut_f": D.p1[rid]["cut_f"],
                                     "necessary_fields": D.p1[rid]["necessary_fields"]})
    tp, fp = cm[(True, True)], cm[(True, False)]
    fn, tn = cm[(False, True)], cm[(False, False)]
    return {"profile": prof, "baseline": base, "scope": scope,
            "universe_firings": tp + fp + fn + tn, "universe_rules": len(universe_rules),
            "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": round(tp / (tp + fp), 4) if tp + fp else None,
            "recall": round(tp / (tp + fn), 4) if tp + fn else None,
            "excluded_other_null_negation": {
                "firings": sum(excluded.values()),
                "predicted_silenced": sum(v for (p, _), v in excluded.items() if p),
                "rules": {D.rules[rid]["path"]: v for (_, rid), v in sorted(excluded.items(),
                                                                            key=lambda kv: kv[0][1])}},
            "disagreements": disagree}


def summarise_disagreements(ds_list):
    """One line per (rule, fields removed, predicted, observed), with the events counted."""
    g = defaultdict(list)
    for d in ds_list:
        g[(d["rule"], d["path"], tuple(d["fields_removed"]), d["predicted"], d["observed_silenced"],
           d["cut_f"], d["necessary_fields"])].append(d["event"])
    return [{"rule": k[0], "path": k[1], "fields_removed": list(k[2]), "predicted": k[3],
             "observed_silenced": k[4], "cut_f": k[5], "necessary_fields": k[6],
             "events": len(v), "example_events": v[:3]} for k, v in g.items()]


# ------------------------------------------------------------------ fields P1 -> P2
def field_presence(D, fields, scope="paired"):
    """field -> set of profiles under which some in-scope row has it non-null."""
    out = defaultdict(set)
    for ds in DATASETS:
        if scope == "paired" and ds == "D1":
            continue
        con = sqlite3.connect(OUT / f"{ds}.sqlite")
        tabs = [t for _, t, _ in con.execute("SELECT channel, tbl, n FROM channels")]
        m = D.mem[ds]
        for t in tabs:
            rids = [r for (r,) in con.execute(f"SELECT _rid FROM {t}")]
            members = {p: {r for r in rids if m["P2"][r - 1] != 2 and m[p][r - 1] == 1}
                       for p in ("P1", "P2", "P2b")}
            have = {r[1].lower(): r[1] for r in con.execute(f"PRAGMA table_info({t})")}
            for f in fields:
                col = have.get(f.lower())
                if not col:
                    continue
                todo = [p for p in ("P1", "P2", "P2b") if p not in out[f] and members[p]]
                if not todo:
                    continue
                for (rid,) in con.execute(f"SELECT _rid FROM {t} WHERE `{col}` IS NOT NULL"):
                    for p in list(todo):
                        if rid in members[p] and f not in D.removed(ds, p, rid):
                            out[f].add(p)
                            todo.remove(p)
                    if not todo:
                        break
        con.close()
    return out


def top_fields(D, res, fsets_of, presence, prof):
    cnt = Counter()
    unexplained = 0
    for rid in res["_lost_rules"]:
        rule = D.rules[rid]
        audit = rule["category"] in ("process_creation",)

        def unavailable(f):
            ok = prof in presence.get(f, set())
            if audit and f in AUDIT_RENAME:
                ok = ok or prof in presence.get(AUDIT_RENAME[f], set())
            return not ok
        fs = fsets_of.get(rid) or []
        cut = D.p1[rid]["cut_f"]
        hit = set()
        for c in min_cuts(fs, int(cut)) if cut not in ("", "0") else []:
            if all(unavailable(f) for f in c):
                hit |= set(c)
        if hit:
            for f in hit:
                cnt[f] += 1
        else:
            unexplained += 1
    return {"top15": cnt.most_common(15), "lost_rules": len(res["_lost_rules"]),
            "lost_rules_without_an_unavailable_minimum_cut": unexplained}


# ------------------------------------------------------------------ 4688
def classify_4688(D, res, fsets_of):
    """Why a process_creation rule lost under P2b does not come back through 4688."""
    nf = set(no4688())
    out = Counter()
    rows = []
    con = {ds: sqlite3.connect(OUT / f"{ds}.sqlite") for ds in ("D2", "D3")}
    present = {}
    for ds, c in con.items():
        t = next(t for ch, t, _ in c.execute("SELECT channel, tbl, n FROM channels") if ch == SEC)
        cols = [r[1] for r in c.execute(f"PRAGMA table_info({t})")]
        present[ds] = {col.lower() for col in cols
                       if c.execute(f"SELECT 1 FROM {t} WHERE EventID='4688' AND `{col}` IS NOT NULL "
                                    f"LIMIT 1").fetchone()}
    for rid in res["_lost_rules"]:
        rule = D.rules[rid]
        if rule["category"] != "process_creation":
            continue
        fs = fsets_of.get(rid) or []
        if fs and all(f & nf for f in fs):
            k = "no_4688_equivalent"
        elif fs and all(f & (nf | {"CommandLine"}) for f in fs):
            k = "field_unavailable: CommandLine (with or without a no_4688_equivalent field)"
        else:
            q = rule["queries"].get("audit", {})
            if "sql" not in q:
                k = "audit query not converted"
            else:
                idents = {n for _, _, n in identifiers(q["sql"])} - {"Channel", "EventID"}
                missing = sorted(i for i in idents
                                 if not any(i.lower() in present[ds] for ds in present))
                k = ("query references a field no 4688 event has (only in a filter or an "
                     "alternative branch)" if missing else "no 4688 event satisfies the rule")
                rows.append({"rule": rid, "path": rule["path"], "class": k,
                             "fields_absent_from_4688": missing})
        out[k] += 1
    for c in con.values():
        c.close()
    return {"classes": dict(out), "rows": rows}


# ------------------------------------------------------------------ source_field_missing
def source_field_missing(D, pool_all):
    """Sysmon 12/13/14 rows of D2 without EventType: would a rule fire if the source had it?"""
    con = sqlite3.connect(OUT / "D2.sqlite")
    from stage3_evaluate import query, regexp
    con.create_function("REGEXP", 2, regexp, deterministic=True)
    t = next(t for ch, t, _ in con.execute("SELECT channel, tbl, n FROM channels") if ch == SYSMON)
    schema = con.execute("SELECT sql FROM sqlite_master WHERE name=?", (t,)).fetchone()[0]
    con.execute("DROP TABLE IF EXISTS sfm")
    con.execute(schema.replace(f"CREATE TABLE {t} ", "CREATE TEMP TABLE sfm ", 1))
    con.execute(f"INSERT INTO sfm SELECT * FROM {t} WHERE EventID IN ('12','13','14') "
                f"AND EventType IS NULL")
    n = con.execute("SELECT count(*) FROM sfm").fetchone()[0]
    by_eid = dict(con.execute("SELECT EventID, count(*) FROM sfm GROUP BY EventID").fetchall())
    fills = {"13": ["SetValue"], "14": ["RenameKey"], "12": ["CreateKey", "DeleteKey"]}
    res = []
    added = Counter()
    for rid, rule in D.rules.items():
        q = rule["queries"].get("primary", {})
        if "sql" not in q or SYSMON not in q.get("channels", []):
            continue
        if "EventType" not in {i for _, _, i in identifiers(q["sql"])}:
            continue
        hits = defaultdict(set)
        for eid, vals in fills.items():
            for v in vals:
                con.execute("UPDATE sfm SET EventType=? WHERE EventID=?", (v, eid))
                for r in query(con, "sfm", q["sql"], added):
                    hits[v].add(r)
            con.execute("UPDATE sfm SET EventType=NULL WHERE EventID=?", (eid,))
        allhits = set().union(*hits.values()) if hits else set()
        if allhits:
            sure = set().union(*(hits[v] for v in ("SetValue", "RenameKey") if v in hits))
            p1 = {r for r in allhits if D.mem["D2"]["P1"][r - 1] == 1}
            res.append({"rule": rid, "path": rule["path"], "in_pool": rid in pool_all,
                        "events": len(allhits), "events_certain": len(sure),
                        "events_only_if_12_is": {v: len(hits[v]) for v in ("CreateKey", "DeleteKey")
                                                 if hits.get(v)},
                        "events_kept_by_P1": len(p1)})
    con.close()
    return {"rows_without_EventType": n, "by_event_id": by_eid,
            "rules_referencing_EventType_on_sysmon": sum(
                1 for r in D.rules.values()
                if "sql" in r["queries"].get("primary", {}) and SYSMON in r["queries"]["primary"]["channels"]
                and "EventType" in {i for _, _, i in identifiers(r["queries"]["primary"]["sql"])}),
            "rules_that_would_fire": res}


# ------------------------------------------------------------------ sample
def stratified_sample(D, pool):
    strata = defaultdict(list)
    for rid in sorted(pool):
        strata[(logsource(D.rules[rid]), cut_group(D.p1[rid]["cut_f"]))].append(rid)
    total = len(pool)
    quota = {k: SAMPLE_N * len(v) / total for k, v in strata.items()}
    alloc = {k: int(q) for k, q in quota.items()}
    rest = SAMPLE_N - sum(alloc.values())
    for k in sorted(quota, key=lambda k: (-(quota[k] - alloc[k]), k))[:rest]:
        alloc[k] += 1
    rng = random.Random(SEED)
    sample = []
    for k in sorted(strata):
        sample += rng.sample(strata[k], alloc[k])
    return sorted(sample), {f"{a} | cut {b}": [len(strata[(a, b)]), alloc[(a, b)]]
                            for (a, b) in sorted(strata)}


# ------------------------------------------------------------------ outputs
def write_rule_csv(D, pool, fire_counts):
    p = RES / "rule_operability.csv"
    with open(p, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["rule_id", "path", "logsource", "min_s", "cut_f", "necessary_fields",
                    "fires_P1", "fires_P2", "fires_P2b", "fires_P3",
                    "events_P1", "events_P1_paired", "events_P2", "events_P2b", "events_P3",
                    "fired_via"])
        for rid in sorted(pool, key=lambda r: D.rules[r]["path"]):
            r, m, c = D.rules[rid], D.p1[rid], fire_counts[rid]
            via = sorted(k for k, v in D.firings.get(rid, {}).items() if v)
            w.writerow([rid, r["path"], logsource(r), m["min_s"], m["cut_f"], m["necessary_fields"],
                        int(c["P1"] > 0), int(c["P2"] > 0), int(c["P2b"] > 0), int(c["P3"] > 0),
                        c["P1"], c["P1_paired"], c["P2"], c["P2b"], c["P3"], "|".join(via)])
    return p


def write_lost(rows, pred_rows):
    """All lost firings, plus predicted-silenced firings that were not lost (observed=0)."""
    p = RES / "lost_firings.csv"
    n = 0
    with open(p, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["rule_id", "event_ref", "profile", "cause", "predicted", "observed"])
        for rid, ev, prof, cause, pred in rows:
            w.writerow([rid, ev, prof, cause, "" if pred is None else int(pred), 1])
            n += 1
        for rid, ev, prof in pred_rows:
            w.writerow([rid, ev, prof, "", 1, 0])
            n += 1
    return p, n


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    D = Data()
    out = {"seed": SEED}
    status = Counter(r["status"] for r in D.rules.values())
    out["rules"] = {"corpus": len(D.rules), "status": dict(status),
                    "unbound_by_logsource": dict(Counter(
                        logsource(r) for r in D.rules.values()
                        if r["status"] == "log source not bound to a channel by the pipelines")),
                    "audit_conversion": dict(Counter(
                        ("error: " + r["queries"]["audit"]["error"][:90]) if "error" in r["queries"]["audit"]
                        else "converted" for r in D.rules.values() if "audit" in r["queries"])),
                    "eval_errors": {rid: r["eval_errors"] for rid, r in D.rules.items()
                                    if r.get("eval_errors")}}
    evaluated = [rid for rid, r in D.rules.items() if r["status"] == "evaluated"]
    pool = sorted(rid for rid in evaluated if any(D.fire(rid, ds, "P1") for ds in DATASETS))
    out["pool"] = {"size": len(pool),
                   "by_dataset": {ds: sum(1 for rid in pool if D.fire(rid, ds, "P1"))
                                  for ds in DATASETS},
                   "fired_without_profile_but_not_under_P1": sum(
                       1 for rid in evaluated if rid not in set(pool) and D.firings.get(rid)),
                   "by_logsource": dict(Counter(logsource(D.rules[r]) for r in pool).most_common()),
                   "by_cut": dict(Counter(cut_group(D.p1[r]["cut_f"]) for r in pool))}

    # Paper 1 measures for the pool: fieldsets (antichain) and minimum cuts
    fsets_of, cuts = {}, {}
    for rid in pool:
        fs = rule_fieldsets(D.rules[rid]["path"])
        fsets_of[rid] = fs
        nec = set.intersection(*map(set, fs)) if fs else set()
        assert sorted(nec) == sorted(x for x in D.p1[rid]["necessary_fields"].split("|") if x), rid
        cut = D.p1[rid]["cut_f"]
        cuts[rid] = min_cuts(fs, int(cut)) if cut not in ("", "0") else []

    lost_rows = []
    comps = {}
    for prof, base, scope in COMPARISONS:
        keep = lost_rows if (prof, base) in (("P2", "P1"), ("P2b", "P1"), ("P3", "P1")) \
            and not (prof == "P3" and scope == "paired") else None
        res = compare(D, pool, prof, base, scope, lost_out=keep)
        comps[f"{prof} vs {base}, {scope}"] = res
    out["comparisons"] = {k: strip(v) for k, v in comps.items()}

    # breakdowns
    bd = {}
    for k in ("P3 vs P1, all", "P2 vs P1, paired", "P2b vs P1, paired"):
        res = comps[k]
        bd[k] = {"by_logsource": breakdown(D, res, lambda r: logsource(D.rules[r])),
                 "by_cut": breakdown(D, res, lambda r: cut_group(D.p1[r]["cut_f"]))}
    for prof, base, scope in (("P3", "P1", "all"), ("P2", "P1", "paired"), ("P2b", "P1", "paired")):
        for ds in DATASETS:
            if scope == "paired" and ds == "D1":
                continue
            bd.setdefault(f"{prof} vs {base}, {scope}", {}).setdefault("by_dataset", {})[ds] = \
                strip(compare(D, pool, prof, base, scope, datasets=(ds,)))
        bd[f"{prof} vs {base}, {scope}"]["by_dataset"]["D3 without RedLine"] = strip(compare(
            D, pool, prof, base, scope, datasets=("D3",),
            row_filter=lambda ds, r: not D.is_redline(ds, r)))
    out["breakdowns"] = bd

    # prediction check
    preds = {}
    pred_rows = []
    for prof, base, scope in (("P2b", "P1", "paired"), ("P2", "P1", "paired"), ("P3", "P1", "all"),
                              ("P3u", "P1u", "all")):
        p = prediction(D, pool, prof, base, scope, cuts)
        p["disagreements"] = summarise_disagreements(p["disagreements"])
        preds[f"{prof} vs {base}, {scope}"] = p
    out["prediction"] = preds
    # predicted flag on lost rows; predicted-but-fired rows for the CSV
    lost_idx = {}
    final_lost = []
    for rid, ev, prof, cause, d in lost_rows:
        pred = (predicted(cuts.get(rid), d, prof) if cause == "field_unavailable" else None)
        final_lost.append((rid, ev, prof, cause, pred))
        lost_idx[(rid, ev, prof)] = 1
    # rows predicted silenced that still fired (false positives), for the CSV
    for rid in pool:
        for ds in ("D2", "D3"):
            for r in D.fire(rid, ds, "P1"):
                if not D.in_scope(ds, "paired", r) or D.mem[ds]["P2b"][r - 1] != 1:
                    continue
                d = set(D.removed(ds, "P2b", r)) - set(D.removed(ds, "P1", r))
                if d and predicted(cuts.get(rid), d, "P2b") and r in D.fire(rid, ds, "P2b"):
                    pred_rows.append((rid, f"{ds}:{r}", "P2b"))

    # fields P1 -> P2 / P2b
    lost_any = set(comps["P2 vs P1, paired"]["_lost_rules"]) | set(comps["P2b vs P1, paired"]["_lost_rules"])
    flds = set()
    for rid in lost_any:
        for f in fsets_of[rid]:
            flds |= f
    flds |= set(AUDIT_RENAME.values())
    presence = field_presence(D, sorted(flds))
    out["top_fields"] = {p: top_fields(D, comps[f"{p} vs P1, paired"], fsets_of, presence, p)
                         for p in ("P2", "P2b")}
    out["process_creation_P2b"] = classify_4688(D, comps["P2b vs P1, paired"], fsets_of)
    out["process_creation_P2"] = dict(Counter(
        "event_not_collected (no Sysmon, no 4688)" for rid in comps["P2 vs P1, paired"]["_lost_rules"]
        if D.rules[rid]["category"] == "process_creation"))

    # LogonId: mapped, different meaning
    logon = [rid for rid in pool if "audit" in D.firings.get(rid, {})
             and "SubjectLogonId" in {i for _, _, i in identifiers(
                 D.rules[rid]["queries"]["audit"].get("sql", ""))}]
    out["mapped_different_meaning_LogonId"] = {"pool_rules_firing_via_4688_with_SubjectLogonId": logon}
    out["source_field_missing"] = source_field_missing(D, set(pool))

    # sample of 300
    if len(pool) > SAMPLE_N:
        sample, alloc = stratified_sample(D, pool)
        sres = {}
        for prof, base, scope in (("P3", "P1", "all"), ("P2", "P1", "paired"), ("P2b", "P1", "paired")):
            full = comps[f"{prof} vs {base}, {scope}"]
            s = compare(D, sample, prof, base, scope)
            sres[f"{prof} vs {base}, {scope}"] = {
                "full": {k: full[k] for k in ("pool", "rules_lost", "rules_lost_share",
                                              "firings_lost_median_per_rule", "firings_lost_pooled")},
                "sample": {k: s[k] for k in ("pool", "rules_lost", "rules_lost_share", "rules_lost_ci95",
                                             "firings_lost_median_per_rule", "firings_lost_pooled")},
                "full_share_inside_sample_ci95": (s["rules_lost_ci95"][0] <= full["rules_lost_share"]
                                                  <= s["rules_lost_ci95"][1]) if s["pool"] else None}
        out["sample"] = {"n": len(sample), "seed": SEED, "strata": alloc, "results": sres,
                         "rule_ids": sample}

    # per-rule CSV
    counts = {}
    for rid in pool:
        c = Counter()
        for ds in DATASETS:
            c["P1"] += len(D.fire(rid, ds, "P1"))
            c["P3"] += len(D.fire(rid, ds, "P3"))
            c["P1_paired"] += sum(1 for r in D.fire(rid, ds, "P1") if D.in_scope(ds, "paired", r)) \
                if ds != "D1" else 0
            c["P2"] += len(D.fire(rid, ds, "P2")) if ds != "D1" else 0
            c["P2b"] += len(D.fire(rid, ds, "P2b")) if ds != "D1" else 0
        counts[rid] = c
    out["rule_csv"] = str(Path(paths.label(write_rule_csv(D, pool, counts))))
    out["null_negation_guarded"] = D.nn_guarded
    lp, ln = write_lost(final_lost, pred_rows)
    out["lost_firings_file"] = {"path": str(Path(paths.label(lp))), "rows": ln}
    (RES / "stage3_operability.json").write_text(
        json.dumps(out, ensure_ascii=False, indent=1, default=lambda o: sorted(o)
                   if isinstance(o, (set, frozenset)) else str(o)), encoding="utf-8")
    print(json.dumps({k: out["comparisons"][k] | {"other_cases": len(out["comparisons"][k]["other_cases"])}
                      for k in out["comparisons"]}, indent=1, default=str)[:6000])
    return 0


if __name__ == "__main__":
    sys.exit(main())
