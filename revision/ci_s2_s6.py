"""Clopper-Pearson intervals and a rule-level cluster bootstrap for the
proportions of Sections 3.4 and 3.5 that rest on Tables S2 and S6.

Reads only Table S2 (paper1/field_deletion/Table_S2_field_deletion_per_variant.csv)
and Table S6 (paper1/telemetry/results/Table_S6_field_deletion_per_rule.csv); writes
revision/ci_s2_s6.csv. Needs numpy, which matplotlib of core/requirements.txt brings.
Every count is first recomputed from the tables and asserted equal to the number
printed in the manuscript.

For each proportion three intervals are given (95%, two-sided):
  cp_variant   Clopper-Pearson over variants (test combinations), as if they
               were independent. They are not: variants of one rule share its
               logic, so this interval is too narrow.
  boot_rule    percentile cluster bootstrap: rules resampled with replacement,
               the proportion recomputed as sum(k)/sum(n) over the drawn rules.
               When every variant has the same outcome, every resample does
               too and the interval collapses to a point; that says nothing
               about uncertainty, hence the next column.
  cp_rule      Clopper-Pearson over rules, for the proportion of rules whose
               variants all have the outcome (k_rules of n_rules). The rule is
               the unit of independence here, so this is the bound to quote
               for the 100% results.
For results that are already one value per rule (first event, every event)
cp_variant and cp_rule coincide. design_effect is the cluster-robust variance
of sum(k)/sum(n) over the binomial one; it is left empty at 0% and 100%.

Usage: python revision/ci_s2_s6.py [--boot 10000] [--seed 20261218]
"""
import argparse, csv, math, os, sys
from collections import defaultdict

import numpy as np

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
S2 = os.path.join(ROOT, 'paper1', 'field_deletion', 'Table_S2_field_deletion_per_variant.csv')
S6 = os.path.join(ROOT, 'paper1', 'telemetry', 'results', 'Table_S6_field_deletion_per_rule.csv')
OUT = os.path.join(ROOT, 'revision', 'ci_s2_s6.csv')
ALPHA = 0.05


def binom_tail_ge(k, n, p):
    """P(X >= k) for X ~ Bin(n, p), summed in log space."""
    if k <= 0:
        return 1.0
    if p <= 0.0:
        return 0.0
    if p >= 1.0:
        return 1.0
    lp, lq = math.log(p), math.log1p(-p)
    terms = [math.lgamma(n + 1) - math.lgamma(i + 1) - math.lgamma(n - i + 1) + i * lp + (n - i) * lq
             for i in range(k, n + 1)]
    m = max(terms)
    return min(1.0, math.exp(m) * sum(math.exp(t - m) for t in terms))


def clopper_pearson(k, n, alpha=ALPHA):
    """Exact two-sided interval: lower solves P(X>=k|p)=alpha/2, upper solves
    P(X<=k|p)=alpha/2; closed forms at k=0 and k=n."""
    if k == 0:
        lo = 0.0
    elif k == n:
        lo = (alpha / 2) ** (1 / n)
    else:
        lo = _bisect(lambda p: binom_tail_ge(k, n, p) - alpha / 2)
    if k == n:
        hi = 1.0
    elif k == 0:
        hi = 1 - (alpha / 2) ** (1 / n)
    else:
        hi = _bisect(lambda p: (1 - binom_tail_ge(k + 1, n, p)) - alpha / 2, decreasing=True)
    return lo, hi


def _bisect(f, decreasing=False):
    a, b = 0.0, 1.0
    for _ in range(200):
        m = (a + b) / 2
        v = f(m)
        if (v < 0) != decreasing:
            a = m
        else:
            b = m
    return (a + b) / 2


def cluster_boot(k, n, B, rng, alpha=ALPHA):
    k, n = np.asarray(k, float), np.asarray(n, float)
    idx = rng.integers(0, len(k), size=(B, len(k)))
    est = k[idx].sum(1) / n[idx].sum(1)
    lo, hi = np.quantile(est, [alpha / 2, 1 - alpha / 2])
    return float(lo), float(hi)


def read(path):
    with open(path, encoding='utf-8', newline='') as fh:
        return list(csv.DictReader(fh))


def s2_measures():
    rows = read(S2)
    out = []
    # 3.4: deleting a necessary field on a firing event, single-field variants.
    per = defaultdict(lambda: [0, 0])
    for x in rows:
        if x['field_role'] == 'necessary' and x['original_event_fires_es'] == 'True':
            per[x['rule']][0] += x['fires_elasticsearch'] == 'False'
            per[x['rule']][1] += 1
    out.append(('S2', '3.4', 'necessary-field deletion silenced the rule (variants)', per, (257, 257, 183)))
    # 3.4 / Figure 6: first firing event of each rule.
    first = {}
    for x in rows:
        if x['variant'] == 'orig' and x['fires_elasticsearch'] == 'True':
            e = int(x['event'])
            first[x['rule']] = min(first.get(x['rule'], e), e)
    c1, c2 = {}, {}
    for rule, e in first.items():
        sing = [x for x in rows if x['rule'] == rule and int(x['event']) == e and x['n_dropped'] == '1'
                and x['field_role'] in ('necessary', 'positive')]
        silenced = any(x['fires_elasticsearch'] == 'False' for x in sing)
        if sing[0]['cut_f'] == '1':
            c1[rule] = [int(silenced), 1]
        else:
            c2[rule] = [int(not silenced), 1]
    out.append(('S2', '3.4', 'cut|F| = 1, first event: rule silenced by a single deletion', c1, (183, 183, 183)))
    out.append(('S2', '3.4', 'cut|F| >= 2, first event: rule fires after every single deletion', c2, (13, 18, 18)))
    return out


def s6_measures():
    rows = read(S6)
    I = lambda x, c: int(x[c])
    c1 = [x for x in rows if x['cut_F'] == '1']
    c2 = [x for x in rows if x['cut_F'] not in ('1', 'n/a')]
    pick = lambda rs, kc, nc, flip=False: {x['rule']: [(I(x, nc) - I(x, kc)) if flip else I(x, kc), I(x, nc)]
                                          for x in rs if I(x, nc) > 0}
    yes = lambda rs, col: {x['rule']: [int(x[col] == 'yes'), 1] for x in rs}
    return [
        ('S6', '3.5', 'cut|F| = 1: necessary-field deletion silenced the rule (combinations)',
         pick(c1, 'necessary_field_silenced', 'necessary_field_deletions'), (8876, 8876, 853)),
        ('S6', '3.5', 'cut|F| >= 2: whole-cut deletion silenced the rule (combinations)',
         pick(c2, 'whole_cut_silenced', 'whole_cut_deletions'), (577, 577, 64)),
        ('S6', '3.5', 'cut|F| >= 2: rule fires after every single deletion, all events',
         yes(c2, 'fires_after_every_single_deletion'), (17, 64, 64)),
        ('S6', '3.5', 'cut|F| = 1: rule fires after every single deletion, all events',
         yes(c1, 'fires_after_every_single_deletion'), (0, 853, 853)),
        ('S6', '3.4', 'cut|F| >= 2: rule fires after every single deletion, first event',
         yes(c2, 'fires_after_every_single_deletion_first_event'), (25, 64, 64)),
        ('S6', '3.5', 'filter-only deletion: rule still fires (combinations)',
         pick(rows, 'filter_only_silenced', 'filter_only_deletions', flip=True), (2266, 2650, 212)),
    ]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--boot', type=int, default=10000)
    ap.add_argument('--seed', type=int, default=20261218)
    a = ap.parse_args()
    rng = np.random.default_rng(a.seed)
    head = ['table', 'section', 'measure', 'k', 'n', 'rules', 'estimate',
            'cp_variant_lo', 'cp_variant_hi', 'boot_rule_lo', 'boot_rule_hi',
            'rules_all', 'cp_rule_lo', 'cp_rule_hi', 'design_effect']
    res = []
    for table, sec, name, per, expect in s2_measures() + s6_measures():
        ks = [v[0] for v in per.values()]
        ns = [v[1] for v in per.values()]
        k, n, m = sum(ks), sum(ns), len(per)
        assert (k, n, m) == expect, (name, (k, n, m), expect)
        p = k / n
        cv = clopper_pearson(k, n)
        cb = cluster_boot(ks, ns, a.boot, rng)
        # proportion of rules on which every variant has the outcome
        r_all = sum(1 for ki, ni in zip(ks, ns) if ki == ni)
        cr = clopper_pearson(r_all, m)
        # design effect: cluster-robust variance of the ratio over binomial variance
        if 0 < p < 1:
            kk, nn = np.array(ks, float), np.array(ns, float)
            nbar = nn.mean()
            v_clu = ((kk - p * nn) ** 2).sum() / (m * (m - 1) * nbar ** 2)
            deff = v_clu / (p * (1 - p) / n)
        else:
            deff = float('nan')
        res.append([table, sec, name, k, n, m, p, *cv, *cb, r_all, *cr, deff])
    with open(OUT, 'w', encoding='utf-8', newline='') as fh:
        w = csv.writer(fh, lineterminator='\n', quoting=csv.QUOTE_ALL)
        w.writerow(head)
        for r in res:
            w.writerow(['' if isinstance(v, float) and v != v else f'{v:.4f}' if isinstance(v, float) else v for v in r])
    f = lambda v: 'n/a' if v != v else f'{100 * v:.1f}'
    print(f'boot={a.boot} seed={a.seed}; percentages, 95% intervals')
    for r in res:
        print(f'{r[0]} {r[2]}: {r[3]}/{r[4]} = {f(r[6])}%  CP-variant [{f(r[7])}, {f(r[8])}]  '
              f'boot-rule [{f(r[9])}, {f(r[10])}]  CP-rule {r[11]}/{r[5]} [{f(r[12])}, {f(r[13])}]  '
              f'deff {"n/a" if r[14] != r[14] else f"{r[14]:.1f}"}')
    print('wrote', os.path.relpath(OUT, ROOT))


if __name__ == '__main__':
    sys.exit(main())
