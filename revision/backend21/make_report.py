"""Write README.md, p2b_decomposition.csv and rules_changed.csv from the released files alone: data/ here and, for 1.2.4,
paper1/telemetry/results/stage3b_outcomes.csv. Standard library only.

    python revision/backend21/make_report.py
"""
import csv
import json
from collections import Counter
from math import sqrt
from pathlib import Path

B = Path(__file__).resolve().parent
DATA = B / "data"
RELEASED = B.parents[1] / "paper1" / "telemetry" / "results"  # the published run, backend 1.2.4
csv.field_size_limit(10 ** 9)
c = json.loads((DATA / "compare.json").read_text(encoding="utf-8"))
info = json.loads((DATA / "run_info.json").read_text(encoding="utf-8"))
ind = json.loads((DATA / "independent_count.json").read_text(encoding="utf-8"))
v = c["views"]
I4, I2, A4, A2, F2 = (v[k] for k in ("i 1.2.4", "i 2.1.1", "ii published 498, 1.2.4", "ii still firing under 2.1.1", "iii 2.1.1"))
o4, o2 = c["other"]["124"], c["other"]["211"]
MECH = ("field absent only", "field absent and event not collected", "event not collected only", "NULL semantics")

CAUSE = {  # causes other than the wrapping of NOT, read off the two query texts
    "image_load_side_load_vcruntime140.yml": "backend: `Signed=true` unquoted in 1.2.4, `(Signed='true' OR Signed=1)` in 2.1.1",
    "net_connection_win_adws_unusual_connection.yml": "backend: `Initiated=true` unquoted in 1.2.4",
    "win_appxpackaging_server_full_trust_package_installation.yml": "backend: `HasFullTrust=true` unquoted in 1.2.4",
    "driver_load_win_vuln_drivers.yml": "backend: 1.2.4 query exceeds SQLite's expression depth, never evaluated",
    "proc_creation_win_susp_emoji_usage_in_cli_3.yml": "backend: 1.2.4 query exceeds SQLite's expression depth, never evaluated",
    "proc_creation_win_regsvr32_flags_anomaly.yml": "backend: 1.2.4 writes the negated OR group without parentheses, so `NOT` covers only its first term",
    "registry_delete_removal_com_hijacking_registry_key.yml": "**pipeline**: Sysmon pipeline 3.0.0 adds `EventType='DeleteKey' OR EventType='DeleteValue'`",
    "net_connection_win_office_outbound_non_local_ip.yml": "backend: wrapping of `NOT`; IPv6 ranges are also written differently, with no effect on the count",
    "net_connection_win_rundll32_net_connections.yml": "backend: wrapping of `NOT`; IPv6 ranges are also written differently, with no effect on the count",
}


def cause(p, x):
    n = p.rsplit("/", 1)[1]
    k = [x["cause"][q] for q in ("primary", "audit") if q in x["cause"]]
    if all(isinstance(t, str) for t in k):
        assert set(k) <= {"only the wrapping of NOT", "identical text"}, (n, k)
        assert n not in CAUSE, n
        return "backend: wrapping of `NOT` only"
    return CAUSE[n]


def pc(f):
    a, b = map(int, f.split("/"))
    return f"{f} = {a / b:.3f}"


def wil(f):
    k, n = map(int, f.split("/"))
    p, z = k / n, 1.96
    d = 1 + z * z / n
    m, h = (p + z * z / (2 * n)) / d, z * sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return f"{100 * p:.1f}% ({100 * (m - h):.1f}-{100 * (m + h):.1f})"


def diff(a, b):
    if "/" in str(a):
        x, y = (int(s.split("/")[0]) / int(s.split("/")[1]) for s in (a, b))
        return "0" if a == b else f"{y - x:+.3f}" if abs(y - x) >= 0.0005 else "<0.001"
    return "0" if a == b else f"{b - a:+,}"


def cell(x):
    return pc(x) if "/" in str(x) else f"{x:,}"


def table(keys, a, b, h1="1.2.4 (published)", h2="2.1.1 (this run)"):
    r = [f"| Quantity | {h1} | {h2} | difference |", "|---|---:|---:|---:|"]
    return "\n".join(r + [f"| {lab} | {cell(a[k])} | {cell(b[k])} | {diff(a[k], b[k])} |" for k, lab in keys])


P2B = [("rules", "rules"), ("P1 firings", "P1 firings"), ("P2b rules lost", "rules lost under P2b"), ("P2b firings lost", "firings lost under P2b"),
       ("P2b recall E0", "recall at E0"), ("P2b recall E1", "recall at E1"), ("P2b recall E1F", "recall at E1+F"),
       ("P2b corrected E1 to E1+F", "predictions corrected, E1 to E1+F"), ("P2b new errors", "new errors")] + \
      [(f"P2b mechanism: {m}", f"lost rules: {m}") for m in MECH]
PP = [("P2 rules lost", "rules lost under P2"), ("P3 rules lost", "rules lost under P3")]
CR = [P2B[0], P2B[1], *PP, *P2B[2:]]
ch = c["changed"]
for p, x in ch.items():
    x["why"] = cause(p, x)
short = lambda p: p.rsplit("/", 1)[1]  # noqa: E731

# ---- files
with open(B / "p2b_decomposition.csv", "w", encoding="utf-8", newline="") as fh:
    w = csv.writer(fh, quoting=csv.QUOTE_ALL)
    w.writerow(["view", "backend", "mechanism", "rules_lost", "corrected_by_E1F"])
    for name, be, d in (("comparable subset", "1.2.4", I4), ("comparable subset", "2.1.1", I2), ("published 498", "1.2.4", A4),
                        ("published 498, firing under P1", "2.1.1", A2), ("full paired sample", "2.1.1", F2)):
        for m in MECH:
            w.writerow([name, be, m, d[f"P2b mechanism: {m}"], d[f"P2b corrected, {m}"]])
with open(B / "rules_changed.csv", "w", encoding="utf-8", newline="") as fh:
    w = csv.writer(fh, quoting=csv.QUOTE_ALL)
    w.writerow(["rule", "P1_firings_1.2.4", "P1_firings_2.1.1", "gained", "lost", "P1_paired_1.2.4", "P1_paired_2.1.1", "paired_gained", "paired_lost",
                *(f"{k.replace(' ', '_')}_{b}" for k in ("P2 paired", "P2b paired", "P3 paired", "P3 all") for b in ("1.2.4", "2.1.1")), "cause"])
    out = {}
    for be, tag in (("1.2.4", "124"), ("2.1.1", "211")):
        for r in csv.DictReader(open((RELEASED if tag == "124" else DATA / "analysis_211") / "stage3b_outcomes.csv", encoding="utf-8")):
            out[r["path"], f"{r['profile']} {r['scope']}", be] = r["observed"]
    for p, x in ch.items():
        w.writerow([p, *x["P1 firings"], x["gained"], x["lost"], *x["P1 firings paired"], x["paired gained"], x["paired lost"],
                    *(out.get((p, k, b), "not in pool") for k in ("P2 paired", "P2b paired", "P3 paired", "P3 all") for b in ("1.2.4", "2.1.1")),
                    x["why"].replace("*", "")])

# ---- rule tables
base = "\n".join(f"| `{short(p)}` | {x['P1 firings paired'][0]} | {x['P1 firings paired'][1]} | +{x['paired gained']} / -{x['paired lost']} | {x['why']} |"
                 for p, x in ch.items() if x["P1 firings paired"][0] and (x["paired gained"] or x["paired lost"]))
n_base = base.count("\n") + 1
assert n_base == 498 - c["sizes"]["comparable subset"], n_base
only2 = "\n".join(f"| `{short(p)}` | {x['P1 firings'][1]} | {x['P1 firings paired'][1]} | {x['why']} |" for p, x in ch.items() if not x["P1 firings"][0])


def st(x):
    s = {k: f"{a} -> {b}" for k, (a, b) in x["status"].items()}
    return "; ".join(f"{k}: {t}" for k, t in s.items())


status = "\n".join(f"| `{short(p)}` | {st(x)} | {x['why']} |" for p, x in ch.items() if x["status"])
why = Counter("wrapping of NOT" if "wrapping" in x["why"] else "pipeline" if "pipeline" in x["why"] else "other backend cause" for x in ch.values())
why_st = Counter("wrapping of NOT" if "wrapping" in x["why"] else "pipeline" if "pipeline" in x["why"] else "other backend cause"
                 for x in ch.values() if x["status"])
pool2, f2 = c["pool"]["211"]
noprof = c["rules firing without a profile"]
chk = [("P1 rules", pool2, ind["all"]["P1 rules"]), ("P1 firings", f2, ind["all"]["P1 firings"]),
       ("P3 rules lost, full pool", o2["P3 all"]["rules_lost"], ind["all"]["P3 rules lost"]),
       ("P3 firings lost, full pool", o2["P3 all"]["firings_lost"], ind["all"]["P3 firings lost"]),
       ("P1 rules, paired", F2["rules"], ind["paired"]["P1 rules"]), ("P1 firings, paired", F2["P1 firings"], ind["paired"]["P1 firings"])]
for p in ("P2", "P2b", "P3"):
    chk += [(f"{p} rules lost, paired", int(F2[f"{p} rules lost"].split("/")[0]), ind["paired"][f"{p} rules lost"]),
            (f"{p} firings lost, paired", F2[f"{p} firings lost"], ind["paired"][f"{p} firings lost"])]
assert all(a == b for _, a, b in chk), chk
pa, pb = o4["P3 all"], o2["P3 all"]
qa, qb = o4["P3 paired"], o2["P3 paired"]
fr = lambda d: f"{d['rules_lost']}/{d['pool']}"  # noqa: E731
rec = lambda d: f"{d['measures']['E1']['tp']}/{d['rules_lost']}"  # noqa: E731
rows3 = "\n".join(f"| {n} | {a} | {b} | {d} |" for n, a, b, d in (
    ("rules in the pool", pa["pool"], pb["pool"], f"{pb['pool'] - pa['pool']:+}"),
    ("rules lost under P3", pc(fr(pa)), pc(fr(pb)), diff(fr(pa), fr(pb))),
    ("share lost, 95% Wilson interval", wil(fr(pa)), wil(fr(pb)), ""),
    ("firings lost", f"{pa['firings_lost']:,}", f"{pb['firings_lost']:,}", f"{pb['firings_lost'] - pa['firings_lost']:+}"),
    ("recall at E0 and E1", pc(rec(pa)), pc(rec(pb)), diff(rec(pa), rec(pb))),
    ("misses at E1, all partial collection", pa["causes E1"]["FN partial_collection"], pb["causes E1"]["FN partial_collection"], "0"),
    ("paired sample: rules lost", pc(fr(qa)), pc(fr(qb)), diff(fr(qa), fr(qb))),
    ("paired sample: misses at E1, all partial collection", qa["causes E1"]["FN partial_collection"], qb["causes E1"]["FN partial_collection"], "+1"),
    ("rules / firings gained under P3", f"{pa['rules_with_gains']} / {pa['firings_gained']:,}", f"{pb['rules_with_gains']} / {pb['firings_gained']:,}", "-1 / -14")))
figs = []
for p in ("P2", "P2b", "P3"):
    a = o4["P2b causes of lost firings"] if p == "P2b" else {"event_not_collected": A4[f"{p} firings lost"]}
    b = o2["P2b causes of lost firings"] if p == "P2b" else qb["causes"] if p == "P3" else {"event_not_collected": F2["P2 firings lost"]}
    for k, lab in (("event_not_collected", "event not collected"), ("field_unavailable", "field absent"), ("other", "neither (not in the figure's shares)")):
        if a.get(k) or b.get(k):
            figs.append(f"| 7a | {p}: lost firings, {lab} | {a.get(k, 0):,} | {b.get(k, 0):,} | {b.get(k, 0) - a.get(k, 0):+,} |")
for p in ("P2", "P2b", "P3"):
    for e in ("E0", "E1", "E1F")[:3 if p == "P2b" else 2]:
        k = f"{p} recall {e}"
        figs.append(f"| 7b | {p}: recall at {e.replace('E1F', 'E1+F')} | {pc(A4[k])} | {pc(F2[k])} | {diff(A4[k], F2[k])} |")
for p in ("P2", "P2b", "P3"):
    k = f"{p} rules lost"
    figs.append(f"| text | {p}: rules lost, 95% Wilson | {A4[k]}: {wil(A4[k])} | {F2[k]}: {wil(F2[k])} | {diff(A4[k], F2[k])} |")
ver = info["versions"]
sz = c["sizes"]
T = f"""# The collection-profile results under the 2.x stack, by a real run

A check made during the revision of computers-4790162. The published profile results (Sections 3.6 and 3.7) were computed with SQLite backend 1.2.4, the field
deletion of Section 3.5 with 2.1.1. Here the profile experiment is run again on the 2.x stack.

**Comparable subset: {sz['comparable subset']} of 498 rules (97.0%).** The other {n_base} are too few to weaken the check much, but they are exactly the
rules whose P1 baseline the backend changes, so their effect shows only in views (ii) and (iii).

## Verdict of item 0: unchanged

On the {sz['comparable subset']} rules every quantity of the criterion has the same counts under both versions once the two rules of the NULL-semantics
group are set aside, and with them the only differences come from those two rules. 200 predictions are corrected in both versions.
**New errors: 0** in all three views. The readings of the criterion were written before the run (`CRITERION.md`).

{table(CR, I4, I2, "1.2.4, same 483 rules", "2.1.1 (this run)")}

Without the two NULL-semantics rules (481 rules) the two columns are identical: recall at E1 {pc(v['i without NULL group 2.1.1']['P2b recall E1'])}, at E1+F
{pc(v['i without NULL group 2.1.1']['P2b recall E1F'])}, lost {v['i without NULL group 2.1.1']['P2 rules lost']} (P2), {v['i without NULL group 2.1.1']['P2b rules lost']} (P2b), {v['i without NULL group 2.1.1']['P3 rules lost']} (P3). The stricter reading of "identical P1 firings"
(all of D1-D3, not only the paired runs) leaves {sz['strict subset']} rules and the same verdict.

**The check is against the whole 2.x stack** (pySigma, backend and both pipelines), not against the translation of `NOT` alone.

## What changes a statement of the paper

1. **Section 3.7, "All the lost firings under ... P3 (3498) are explained by the event not being collected" does not hold word for word under
   2.1.1.** In the full paired sample {qb['causes']['event_not_collected']:,} of {qb['firings_lost']:,} lost firings have that cause and **{qb['causes']['other']} do not** (6 of {pb['firings_lost']:,} in the full pool). All belong to
   `net_connection_win_office_outbound_non_local_ip.yml`. P1 removes the host names of Sysmon event 3 (`DnsLookup=False`) and P3 keeps
   them. With a null-safe `NOT` the rule fires under P1 because its filter cannot see the host name; under P3 the filter sees it and
   excludes the event. Checked on the rows (`check_office_hostnames.py`; the event numbers are its arguments): all six events go to `*.deploy.static.akamaitechnologies.com`, port 443,
   and the query returns them without the host name and returns none with it. The rule itself is kept under P3, so no rule count is affected.
2. **The "NULL semantics" group disappears** (2 rules, 18 firings). Both rules are **kept** under P2b, not lost by another mechanism:
   `proc_creation_win_powershell_susp_child_processes.yml` (fires on 17 of its 39 paired events) and `proc_creation_win_rundll32_parent_explorer.yml`
   (1 of 1).
3. No other conclusion changes. P2b loses {pc(F2['P2b rules lost'])} of the rules instead of {pc(A4['P2b rules lost'])}, P3 {pc(fr(pb))} of the full pool instead of {pc(fr(pa))}.
   Section 4.4 says no recomputation was made for P3; item 2 is that recomputation. Its "28 rules, 23 of them only through NULL
   handling, 87.1 to 86.2%" is confirmed for P2b.

## 1. Full pool under P1

| Quantity | 1.2.4 (published) | Hand-wrapped estimate | 2.1.1 (this run) | difference, 2.1.1 - 1.2.4 |
|---|---:|---:|---:|---:|
| rules that fire | 905 | 915 | {pool2} | +{pool2 - 905} |
| firings | 42,711 | 43,794 | {f2:,} | +{f2 - 42711:,} |
| rules firing only under this version | 0 | | 14 | |
| rules firing without any profile | 954 | | {noprof} | +{noprof - 954} |
| of these, silent under P1 | 49 = 0.051 | | {noprof - pool2} = {(noprof - pool2) / noprof:.3f} | {noprof - pool2 - 49:+} |

No rule fires only under 1.2.4. The 14 that fire only under 2.1.1:

| Rule | P1 firings | on paired runs | Cause |
|---|---:|---:|---|
{only2}

**Against the hand-wrapped estimate.** All 10 named rules are confirmed, and all 25 affected rules (10 missing, 15 partly) have
exactly the estimated number of firings. The estimate differs from the real run in seven rules, none of them through NULL:
four enter (`win_appxpackaging_server_full_trust_package_installation` 5, `driver_load_win_vuln_drivers` 4,
`net_connection_win_adws_unusual_connection` 51, `proc_creation_win_susp_emoji_usage_in_cli_3` 1; +61) and three have two firings fewer each
(`image_load_side_load_vcruntime140`, `proc_creation_win_regsvr32_flags_anomaly`, `registry_delete_removal_com_hijacking_registry_key`; -6). Together +55 = 43,849 - 43,794.

The pool and every P1 firing equal those of the field-deletion experiment (Stage 4, 919 rules) as sets.

## 2. P3 on the full pool

| Quantity | 1.2.4 (published) | 2.1.1 (this run) | difference |
|---|---:|---:|---:|
{rows3}

Four rules are lost in addition, all new to the pool: `image_load_dll_dbghelp_dbgcore_susp_load`, `image_load_dll_vss_ps_susp_load`,
`image_load_wsman_provider_image_load`, `proc_access_win_lsass_uncommon_access_flag`. No published loss is reversed. The published "20 misses" are those of the
paired sample; the full pool has 60 in both versions. Every miss is partial collection in both. **The conclusion of Section 3.7 on P3 does not
change**, apart from the wording in point 1 above.

## 3. P2b on the paired sample

### View (iii): the full paired sample

{table(P2B, A4, F2)}

Exact McNemar test, E1 against E1+F: 205 / 0 discordant rules in both versions, p = 3.9 x 10^-62. E0 against E1: 9 / 0, p = 0.0039, in both.
The 205 are not the same rules: `proc_creation_win_regsvr32_flags_anomaly` left and `proc_creation_win_susp_emoji_usage_in_cli_3` entered. The split also moves: 7 / 122 / 76 under 1.2.4 and 7 / 124 / 74 under 2.1.1 (field absent only / both / event only).
Misses at E1+F: 32 under 1.2.4 and {o2['P2b mcnemar (pipeline)']['discordant'] and 437 - 411} under 2.1.1. The six that went are the six rules Supplementary S9 attributes to NULL semantics; all six are now
kept. No new miss appears. The 26 left: 18 value mismatches, 5 field absent, 3 older EventIDs. One rule moves between the first two
groups (`proc_creation_win_rundll32_uncommon_dll_extension`).

**507 equals the hand-wrapped figure by coincidence.** The estimate was 498 + 9. The real run is 498 - 2 + 11: the same nine enter, and also
`net_connection_win_adws_unusual_connection` (Boolean) and `proc_creation_win_susp_emoji_usage_in_cli_3` (expression depth), while
`image_load_side_load_vcruntime140` (Boolean) and `proc_creation_win_regsvr32_flags_anomaly` (parentheses) no longer fire on the paired runs.

### View (ii): the 498 published rules under 2.1.1

Two of the 498 do not fire under P1 with 2.1.1 (the last two named above), so a loss relative to P1 is undefined for them. The 2.1.1 column covers the other 496.

{table(CR, A4, A2)}

McNemar, E1 against E1+F: 205 / 0 against 204 / 0 (p = 7.8 x 10^-62); the missing one is `proc_creation_win_regsvr32_flags_anomaly`. Six rules change from lost to kept under P2b.

### Decomposition by mechanism, all views

| Lost rules under P2b | (i) 1.2.4 | (i) 2.1.1 | (ii) 1.2.4 | (ii) 2.1.1 | (iii) 2.1.1 |
|---|---:|---:|---:|---:|---:|
""" + "\n".join(f"| {m} | " + " | ".join(str(d[f'P2b mechanism: {m}']) for d in (I4, I2, A4, A2, F2)) + " |" for m in MECH) + f"""
| total | """ + " | ".join(d["P2b rules lost"] for d in (I4, I2, A4, A2, F2)) + f""" |

The decomposition is taken from `loss_mechanism` in
`stage3b_outcomes.csv`, the source of the published table in Supplementary S9. `p2b_decomposition.csv` carries the backend in every row.

### The {n_base} of the 498 rules outside the comparable subset

| Rule | P1 paired, 1.2.4 | P1 paired, 2.1.1 | gained / lost | Cause |
|---|---:|---:|---:|---|
{base}

## 4. Figure 7 and the headline numbers

Paired sample: 498 rules under 1.2.4, 507 under 2.1.1.

| Panel | Quantity | 1.2.4 (published) | 2.1.1 (this run) | difference |
|---|---|---:|---:|---:|
""" + "\n".join(figs) + f"""

False positives are 0 at every level, for every profile, in both versions.

## 5. Independent check of the counts

`independent_count.py` imports none of the project's code and counts from the raw query results (`raw_firings_211.csv`, not released). All {len(chk)} quantities are equal:

| Quantity | pipeline | independent |
|---|---:|---:|
""" + "\n".join(f"| {n} | {a:,} | {b:,} |" for n, a, b in chk) + f"""

**Control of the analysis.** The same analysis script, given the stored 1.2.4 firings, reproduces `stage3b_profile_types.csv`, `stage3b_rule_types.csv`,
`stage3b_predictions.csv` and `stage3b_outcomes.csv` of the release byte for byte (line endings aside). The differences above therefore come from the firings.

## Rules whose status differs between the backends

Status is membership in the pool and, per profile, lost or kept. {sum(why_st.values())} rules: {why_st['wrapping of NOT']} through the wrapping of `NOT`, {why_st['other backend cause']} through another property of backend 1.2.4,
{why_st['pipeline']} through the pipelines. Counting every rule with any changed firing, {sum(why.values())}: {why['wrapping of NOT']}, {why['other backend cause']} and {why['pipeline']}. The pipeline one changes firings but not status. Field names and the
renaming on 4688 differ in none of them. All {sum(why.values())} are in `rules_changed.csv`.

| Rule | Status, 1.2.4 -> 2.1.1 | Cause |
|---|---|---|
{status}

The newer pipelines also bind five more rules to a channel (`win_iis_logging_etw_disabled`, `win_iis_logging_http_disabled`, `win_iis_module_added`,
`win_iis_module_removed`, `win_ldap_recon`): 2824 rules evaluated instead of 2819. None of them fires under P1. The 19 conversion errors are the same rules.
L(r) and P(r), derived from the 2.x pipelines, are identical for all 905 rules.

## Versions and method

- Corpus `da9bb07d642a2826e89702445d32c795209ec108`.
- 2.1.1 run: Python {ver['python']}, pySigma {ver['pySigma']}, pySigma-backend-sqlite {ver['pySigma-backend-sqlite']}, pysigma-pipeline-sysmon
  {ver['pysigma-pipeline-sysmon']}, pysigma-pipeline-windows {ver['pysigma-pipeline-windows']}, pyparsing 3.3.3, SQLite {info['sqlite']}. Query errors: {len(info['eval_errors'])}.
- Published run: pySigma 1.5.0, backend 1.2.4, pipelines sysmon 2.0.0 and windows 2.0.1, the same Python and SQLite.
- Analysis: the environment of Stages 1-3 in `paper1/telemetry/README.md` (pySigma 1.5.0), because minimal paths and cuts are Paper 1's measures. The queries, firings, L(r) and 4688 field names are
  from the 2.x stack. Version fields inside `data/analysis_211/stage3b_summary.json` name this analysis environment, not the run.
- Predictions were written and hashed before outcomes were read, as in Stage 3b.
- The earlier recount (`paper1/telemetry/stage3_backend2.py`) was not reused: it lacks D1 and the rules 1.2.4 could not evaluate.

## Files

| File | What it is |
|---|---|
| `CRITERION.md` | the criterion and its readings, written before the run |
| `run_211.py`, `analyse.py`, `independent_count.py`, `compare.py`, `check_office_hostnames.py` | the run, in this order; they need the datasets (`paper1/telemetry/README.md`) |
| `make_report.py` | writes this file and the two tables below; needs only released files |
| `p2b_decomposition.csv`, `rules_changed.csv` | the decomposition by mechanism; the 34 rules whose firings differ |
| `data/run_info.json` | versions and status of the run |
| `data/analysis_211/` | the per-rule results in the format of `paper1/telemetry/results/` |
| `data/compare.json`, `data/independent_count.json` | the comparison of the two versions; the independent count |

**Not released**, because it holds text derived from every Windows rule: `rules_211.json`, the 2.1.1 queries. `run_211.py` writes it to `--results`;
`analyse.py` and `compare.py` read it there, `check_office_hostnames.py` in `data/`. These three scripts are included for reading: they also need the
processed telemetry, which is available on request.

**Not released**, because they name individual events: `raw_firings_211.csv`, `p1_firings.csv` and `comparison.json`. `stage3b_profile_types.csv` is byte-identical to the
one in `paper1/telemetry/results/`, and so are the four tables of the 1.2.4 control, so they are not repeated here.
"""
(B / "README.md").write_text(T, encoding="utf-8", newline="\n")
