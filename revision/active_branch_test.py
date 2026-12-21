"""Test of the active-branch hypothesis for the cut|F| >= 2 rules.

Hypothesis (author, 18 December 2026). With cut|F| >= 2 no single field defeats
every path of the rule, but on a given event only the paths that event satisfies
matter. If the satisfied paths share a field, deleting it silences the rule. A
SigmaHQ regression event is written for its rule and often satisfies several
branches; an event from a real attack usually satisfies one. That would explain
why fewer cut|F| >= 2 rules survive every single deletion on the telemetry
(25 of 64 on the first event) than on the regression events (13 of 18).

What is computed, per cut|F| >= 2 rule and firing event:
  n_sat       number of minimal paths (core/minsupport.minsets) whose atoms all
              hold on the event
  robust      1 if the satisfied paths share no field, i.e. no single deletion
              can silence the rule on this event (event-level cut >= 2)
  survived    1 if the rule in fact fired after every single positive-field
              deletion on this event
Regression side: recomputed here from the SigmaHQ regression events of the
pinned corpus, with the reference evaluator of paper1/field_deletion (offline
Lucene evaluation of each atom), against the outcomes logged in Table S2.
Telemetry side: read from paper1/telemetry/results/stage4_predictions.csv
(n_paths_satisfied, pred_event_aware) and stage4_outcomes.csv. Those two files
hold one row per rule-event-deletion test and are not released
(paper1/telemetry/README.md), so in this repository the script cannot run as a
whole; regression_rows() needs only the corpus checkout and Table S2.

Writes revision/active_branch_test.csv (one row per rule and event, with the
telemetry event references; not released, for the same reason) and
revision/active_branch_test.json (summary; released). The environment is that of stage4
predict (pySigma 1.5.0, luqum; paper1/telemetry/results/stage4_pip_freeze_s4ref.txt):

  python revision/active_branch_test.py
"""
import csv, glob, json, math, os, random, sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / 'corpus' / 'sigma-corpus'
sys.dont_write_bytecode = True
sys.path[:0] = [str(ROOT / 'core'), str(ROOT / 'paper1' / 'field_deletion')]

from luqum.parser import parser  # noqa: E402
from sigma.backends.opensearch import OpensearchLuceneBackend  # noqa: E402
from sigma.collection import SigmaCollection  # noqa: E402
from sigma.conditions import ConditionFieldEqualsValueExpression, ConditionValueExpression  # noqa: E402
from sigma.conversion.state import ConversionState  # noqa: E402
from minsupport import _atom_of, minsets  # noqa: E402
from siem_ablation import flat, fold, load_json_events, offline_eval  # noqa: E402

OUT_CSV = ROOT / 'revision' / 'active_branch_test.csv'
OUT_JSON = ROOT / 'revision' / 'active_branch_test.json'
SEED, B = 20261218, 10000


def read(p):
    with open(p, encoding='utf-8', newline='') as fh:
        return list(csv.DictReader(fh))


# ------------------------------------------------------------------ regression side
def regression_rows():
    s2 = read(ROOT / 'paper1' / 'field_deletion' / 'Table_S2_field_deletion_per_variant.csv')
    rules = {}
    for x in s2:
        if x['cut_f'] != '1':
            rules.setdefault(x['rule_id'], x['rule'])
    LB = OpensearchLuceneBackend()
    out = []
    for rid, path in sorted(rules.items()):
        text = (CORPUS / path).read_text(encoding='utf-8')
        root = SigmaCollection.from_yaml(text).rules[0].detection.parsed_condition[0].parse()
        ms = minsets(root)
        leaves = []

        def walk(n):
            if isinstance(n, (ConditionFieldEqualsValueExpression, ConditionValueExpression)):
                leaves.append(n)
                return
            for a in getattr(n, 'args', []):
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
        ea_ok = all(f is not None for s in ms for f, _ in s) and all(q is not None for q in atom_q.values())
        js = glob.glob(str(CORPUS / 'regression_data' / '**' / f'{rid}.json'), recursive=True)
        events = [flat(o) for o in load_json_events(js[0])]
        by_ev = defaultdict(list)
        for x in s2:
            if x['rule_id'] == rid:
                by_ev[int(x['event'])].append(x)
        firing = sorted(e for e, xs in by_ev.items()
                        if any(x['variant'] == 'orig' and x['fires_elasticsearch'] == 'True' for x in xs))
        for e in firing:
            ev = {k.lower(): v for k, v in events[e].items()}
            doc = {k: (None if v is None else str(v).lower()) for k, v in ev.items()}
            truth = {a: (offline_eval(q, doc) if q is not None else None) for a, q in atom_q.items()}
            sat = [frozenset(f for f, _ in s) for s in ms if all(truth.get(a) is True for a in s)]
            singles = [x for x in by_ev[e] if x['n_dropped'] == '1' and x['field_role'] in ('necessary', 'positive')]
            survived = int(all(x['fires_elasticsearch'] == 'True' for x in singles))
            # deletions of a positive field present in the event: every field of a satisfied path
            robust = (int(not frozenset.intersection(*sat)) if sat else '') if ea_ok else ''
            out.append({'source': 'regression', 'rule_id': rid, 'path': path, 'event': str(e),
                        'is_first': int(e == firing[0]), 'cut_f': by_ev[e][0]['cut_f'],
                        'n_paths': len(ms), 'n_sat': len(sat) if ea_ok else '',
                        'robust': robust, 'survived': survived, 'n_single': len(singles)})
    return out


# ------------------------------------------------------------------ telemetry side
def telemetry_rows():
    pred = read(ROOT / 'paper1' / 'telemetry' / 'results' / 'stage4_predictions.csv')
    outc = {r['pid']: r for r in read(ROOT / 'paper1' / 'telemetry' / 'results' / 'stage4_outcomes.csv')}
    g = defaultdict(list)
    for p in pred:
        if p['cut_f'] in ('', '0', '1') or p['dtype'] != 'D-single':
            continue
        g[(p['rule_id'], p['event_ref'])].append(p)
    out = []
    for (rid, ref), ps in sorted(g.items()):
        ea = [p['pred_event_aware'] for p in ps]
        ok = all(v != '' for v in ea)
        if not all(outc[p['pid']]['fires_before'] == '1' for p in ps):
            continue
        out.append({'source': 'telemetry', 'rule_id': rid, 'path': ps[0]['path'], 'event': ref,
                    'is_first': int(ps[0]['is_first']), 'cut_f': ps[0]['cut_f'], 'n_paths': '',
                    'n_sat': ps[0]['n_paths_satisfied'] if ok else '',
                    'robust': int(not any(v == '1' for v in ea)) if ok else '',
                    'survived': int(all(outc[p['pid']]['silenced'] == '0' for p in ps)),
                    'n_single': len(ps)})
    return out


# ------------------------------------------------------------------ statistics
def fisher_two_sided(a, b, c, d):
    n1, n2, k = a + b, c + d, a + c
    lp = lambda x: (math.lgamma(n1 + 1) - math.lgamma(x + 1) - math.lgamma(n1 - x + 1)
                    + math.lgamma(n2 + 1) - math.lgamma(k - x + 1) - math.lgamma(n2 - k + x + 1)
                    - math.lgamma(n1 + n2 + 1) + math.lgamma(k + 1) + math.lgamma(n1 + n2 - k + 1))
    p0 = lp(a)
    return min(1.0, sum(math.exp(lp(x)) for x in range(max(0, k - n2), min(n1, k) + 1)
                        if lp(x) <= p0 + 1e-9))


def share(rows, key):
    v = [int(r[key]) for r in rows if r[key] != '']
    return sum(v), len(v)


def rule_means(rows, key):
    g = defaultdict(list)
    for r in rows:
        if r[key] != '':
            g[r['rule_id']].append(int(r[key]))
    return {k: sum(v) / len(v) for k, v in g.items()}


def boot_diff(a_rows, b_rows, key, rng):
    """Difference of event-weighted shares (a - b), rules resampled within each source."""
    def per_rule(rows):
        g = defaultdict(lambda: [0, 0])
        for r in rows:
            if r[key] != '':
                g[r['rule_id']][0] += int(r[key])
                g[r['rule_id']][1] += 1
        return list(g.values())
    A, Bv = per_rule(a_rows), per_rule(b_rows)
    d = []
    for _ in range(B):
        sa = [A[rng.randrange(len(A))] for _ in A]
        sb = [Bv[rng.randrange(len(Bv))] for _ in Bv]
        d.append(sum(x[0] for x in sa) / sum(x[1] for x in sa) - sum(x[0] for x in sb) / sum(x[1] for x in sb))
    d.sort()
    return d[int(0.025 * B)], d[int(0.975 * B) - 1]


def sign_test(diffs):
    pos, neg = sum(d > 0 for d in diffs), sum(d < 0 for d in diffs)
    n = pos + neg
    if n == 0:
        return pos, neg, 1.0
    t = sum(math.comb(n, i) for i in range(0, min(pos, neg) + 1)) / 2 ** n
    return pos, neg, min(1.0, 2 * t)


def main():
    reg, tel = regression_rows(), telemetry_rows()
    rows = reg + tel
    cols = list(rows[0])
    with open(OUT_CSV, 'w', encoding='utf-8', newline='') as fh:
        w = csv.DictWriter(fh, fieldnames=cols, lineterminator='\n', quoting=csv.QUOTE_ALL)
        w.writeheader()
        w.writerows(rows)
    rng = random.Random(SEED)
    S = {}
    for name, sel in (('first_event', lambda r: r['is_first'] == 1), ('all_events', lambda r: True)):
        R = [r for r in reg if sel(r)]
        T = [r for r in tel if sel(r)]
        blk = {}
        for src, X in (('regression', R), ('telemetry', T)):
            nsat = Counter(int(r['n_sat']) for r in X if r['n_sat'] != '')
            agree = Counter((r['robust'], r['survived']) for r in X if r['robust'] != '')
            blk[src] = {'rules': len({r['rule_id'] for r in X}), 'events': len(X),
                        'robust': share(X, 'robust'), 'survived': share(X, 'survived'),
                        'n_sat_ge2': (sum(v for k, v in nsat.items() if k >= 2), sum(nsat.values())),
                        'n_sat_distribution': dict(sorted(nsat.items())),
                        'robust_vs_survived': {f'robust={a},survived={b}': n for (a, b), n in sorted(agree.items())}}
        for key in ('robust', 'survived'):
            a, n1 = blk['regression'][key]
            c, n2 = blk['telemetry'][key]
            blk[f'fisher_{key}'] = fisher_two_sided(a, n1 - a, c, n2 - c)
            blk[f'boot_diff_{key}'] = boot_diff(R, T, key, rng)
        S[name] = blk
    # the same rules on both sources: does the event, not the rule, make the difference?
    shared = sorted({r['rule_id'] for r in reg} & {r['rule_id'] for r in tel})
    pr = {}
    for key in ('robust', 'survived'):
        mr = rule_means([r for r in reg if r['rule_id'] in shared], key)
        mt = rule_means([r for r in tel if r['rule_id'] in shared], key)
        both = [k for k in shared if k in mr and k in mt]
        pos, neg, p = sign_test([mr[k] - mt[k] for k in both])
        pr[key] = {'rules': len(both), 'regression_higher': pos, 'telemetry_higher': neg,
                   'ties': len(both) - pos - neg, 'sign_test_p': p,
                   'per_rule': {k: [round(mr[k], 3), round(mt[k], 3)] for k in both}}
    S['shared_rules'] = pr
    S['seed'], S['boot'] = SEED, B
    OUT_JSON.write_text(json.dumps(S, indent=1), encoding='utf-8')
    print(json.dumps(S, indent=1))


if __name__ == '__main__':
    sys.exit(main())
