"""Implication check for Paper 1 (computers-4790162), Section 3.1 and Table S4.

Positive predicates on one field in an implication relation.

    python revision/implic.py . revision/implic.json

Needs core/requirements.txt and the corpus checkout at corpus/sigma-corpus. The first argument is the root of this
repository, the second the file to write (one entry per rule: the pairs, and min|S| and cut|F| before and after the
reduction). The counts are printed twice: first as the paper gives them, without the rule excluded from the measurement
(proc_creation_win_susp_service_tamper.yml), then with that rule, which is how the output file holds them.
"""
import sys, re, csv, json
from pathlib import Path
ROOT = Path(sys.argv[1]); sys.path.insert(0, str(ROOT / "core"))
import yaml
from sigma.rule import SigmaRule
from sigma.conditions import ConditionNOT, ConditionFieldEqualsValueExpression, ConditionValueExpression, ConditionIdentifier
from sigma.types import SigmaString, SpecialChars, SigmaCasedString
from minsupport import minsets, _atom_of, cut_fields, AntichainOverflow
from pins import INCLUDED_DIRS

def pos_nodes(n, neg=False, out=None):
    out = [] if out is None else out
    if isinstance(n, (ConditionFieldEqualsValueExpression, ConditionValueExpression)):
        if not neg: out.append(n)
        return out
    if isinstance(n, ConditionNOT):
        for a in n.args: pos_nodes(a, not neg, out)
        return out
    for a in getattr(n, "args", []) or []: pos_nodes(a, neg, out)
    return out

def pat(v):
    if type(v) is not SigmaString: return None   # cased, numbers, re, cidr, expansions: exact only
    a, b = [], []
    for p in v.s:
        if isinstance(p, str): a.append(p.lower()); b.append(re.escape(p.lower()))
        elif p == SpecialChars.WILDCARD_MULTI: a.append("\x00"); b.append(r"[\s\S]*")
        elif p == SpecialChars.WILDCARD_SINGLE: a.append("\x01"); b.append(r"[^\x00\x01]")
        else: return None
    return "".join(a), re.compile("".join(b))

def implies(pa, pb):  # sound sufficient test: L(a) ⊆ L(b)
    return pb[1].fullmatch(pa[0]) is not None

def show(x): return f"{x[0]}={x[1]}"

root = ROOT / "corpus" / "sigma-corpus"
rules = []; total = 0
for sub in INCLUDED_DIRS:
    for p in sorted((root / sub).rglob("*.yml")):
        for doc in yaml.safe_load_all(p.read_text(encoding="utf-8")):
            if not isinstance(doc, dict) or "detection" not in doc or "correlation" in doc: continue
            total += 1
            if total % 500 == 0: print('..', total, flush=True)
            try:
                r = SigmaRule.from_dict(doc)
                if r.errors: continue
                parsed = r.detection.parsed_condition[0].parse()
            except Exception: continue
            nodes = pos_nodes(parsed)
            byatom = {}
            for n in nodes:
                if isinstance(n, ConditionFieldEqualsValueExpression):
                    byatom.setdefault(_atom_of(n), n.value)
            pairs = []
            byfield = {}
            for k, v in byatom.items():
                pv = pat(v)
                if pv: byfield.setdefault(k[0], []).append((k, pv))
            for f, L in byfield.items():
                for i, (x, px) in enumerate(L):
                    for j, (y, py) in enumerate(L):
                        if i == j or not implies(px, py): continue
                        eq = implies(py, px)
                        if eq and j < i: continue
                        pairs.append((x, y, eq))
            if not pairs: continue
            rel = p.relative_to(root).as_posix()
            try: M = minsets(parsed)
            except AntichainOverflow: M = None
            co = sep = 0
            if M is not None:
                for x, y, _ in pairs:
                    if any(x in S and y in S for S in M): co += 1
                    elif any(x in S for S in M) and any(y in S for S in M): sep += 1
            # semantic reduction of M(r) under the detected implications
            red = None
            if M is not None and len(M) <= 300:
                imp = {(x, y) for x, y, _ in pairs} | {(y, x) for x, y, e in pairs if e}
                def red_path(S):
                    S = set(S)
                    for x, y in sorted(imp):
                        if x in S and y in S and x != y and ((y, x) not in imp or str(y) > str(x)):
                            S.discard(y)
                    return frozenset(S)
                R = list({red_path(S) for S in M})
                def stronger(P, Q):  # P implies Q
                    return all(any(p == q or (p, q) in imp for p in P) for q in Q)
                keep = [P for P in R if not any(Q != P and stronger(P, Q) and (not stronger(Q, P) or sorted(map(str,Q)) < sorted(map(str,P))) for Q in R)]
                red = (min(len(S) for S in keep), cut_fields(keep), min(len(S) for S in M), cut_fields(M))
            rules.append(dict(rule=rel, pairs=[(show(x), show(y), e) for x, y, e in pairs], co=co, sep=sep, red=red))

EXCLUDED = "proc_creation_win_susp_service_tamper.yml"  # no M(r): above the bound on path sets, so not among the 3756
def counts(title, rules):
    strict = [r for r in rules if any(not e for _, _, e in r["pairs"])]
    done = [r for r in rules if r["red"]]
    strict_done = [r for r in strict if r["red"]]
    moved = [r for r in done if r["red"][0] != r["red"][2]]
    print(title)
    print(f"  rules with a one-way implication:          {len(strict)}; reduction computed for {len(strict_done)}")
    print(f"  with rules of only equivalent predicates:  {len(rules)}; reduction computed for {len(done)}, not computed for {len(rules) - len(done)}")
    print(f"  the reduction lowers min|S| in:            {len(moved)}")
    print(f"  the reduction changes cut|F| in:           {sum(r['red'][1] != r['red'][3] for r in done)}")
counts("\nAs in the paper (Section 3.1, Supplementary S4), without the excluded rule:",
       [r for r in rules if not r["rule"].endswith(EXCLUDED)])
counts("\nWith the excluded rule, as in the output file:", rules)
json.dump(rules, open(sys.argv[2], "w", encoding="utf-8"), ensure_ascii=False, indent=1)
