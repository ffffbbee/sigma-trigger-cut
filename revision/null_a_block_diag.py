"""Two diagnostics for NULL A over blocks (A_block_permuted, paper1/null_model.py).

Population: the 2 234 rules whose positive atoms sit on two or more fields. The draws are the
released ones: both arms are redrawn on their own streams, SEED + crc32(arm_id), over every
rule in the order null_model.py visits them, and every replicate's share must equal the one in
paper1/null_model_per_replicate.csv.

1. Share of single-field OR nodes, in the corpus and in both arms. Two readings: raw (an OR
   node of two or more children, all atoms -- a node with a nested OR child drops out, which
   moves the denominator), and after merging nested ORs (associativity; an OR node counted
   when it has two or more atom children, over those children).
2. Rules whose verdict cannot move under the block permutation: every distinct arrangement of
   units (an atom by field, a block by field and length) is enumerated where there are at most
   20 000 of them; the rest are classified from the 100 draws. And the gap to the corpus,
   split by whether a rule's verdict was the same in all 100 draws.

Usage:  python null_a_block_diag.py [--corpus <checkout>]   -> null_a_block_diag.txt beside this script
"""
import argparse, sys, csv, random, zlib, itertools, math, builtins
from collections import Counter
from pathlib import Path
import yaml
HERE = Path(__file__).resolve().parent
P1 = HERE.parent / "paper1"; sys.path.insert(0, str(P1))
import null_model as nm
from sigma.rule import SigmaRule

_out = []
def print(*a, **k):                                  # noqa: A001 -- echo and keep
    s = " ".join(str(x) for x in a); _out.append(s); builtins.print(s, flush=True)

_ap = argparse.ArgumentParser()
_ap.add_argument("--corpus", type=Path, default=HERE.parent / "corpus" / "sigma-corpus",
                 help="SigmaHQ checkout at da9bb07d642a2826e89702445d32c795209ec108")
root = _ap.parse_args().corpus
trees = []
for sub in nm.INCLUDED_DIRS:                       # same load as null_model.main()
    for p in sorted((root / sub).rglob("*.yml")):
        for doc in yaml.safe_load_all(p.read_text(encoding="utf-8")):
            if not isinstance(doc, dict) or "detection" not in doc or "correlation" in doc:
                continue
            try:
                r = SigmaRule.from_dict(doc)
                if r.errors: continue
                t = nm.to_tree(r.detection.parsed_condition[0].parse()); nm.cut_of(t)
            except Exception:
                continue
            trees.append((p.relative_to(root).as_posix(), t))
pops = [nm.population_of(t) for _, t in trees]
MULTI = "two or more fields"
R = 100

def isatom(c): return c is not nm.TRUE and c != nm.TRUE and c[0] == "atom"
def flat(t):
    """Merge nested nodes of the same kind (associativity); semantics unchanged."""
    if t is nm.TRUE or t == nm.TRUE or t[0] == "atom": return t
    kids = []
    for c in (flat(c) for c in t[1]):
        if c is not nm.TRUE and c != nm.TRUE and c[0] == t[0]: kids.extend(c[1])
        else: kids.append(c)
    return (t[0], kids)
def or_stats(t, flatten):
    """raw: OR nodes, >=2 children, all atoms -> (single-field?, ...).
       flat: after merging nested ORs, OR nodes with >=2 atom children, atom children only."""
    t = flat(t) if flatten else t
    out = []
    def walk(n):
        if n is nm.TRUE or n == nm.TRUE or n[0] == "atom": return
        if n[0] == "or":
            at = [c for c in n[1] if isatom(c)]
            if flatten and len(at) >= 2:
                out.append(len({c[1][0] for c in at}) == 1)
            if not flatten and len(n[1]) > 1 and len(at) == len(n[1]):
                out.append(len({c[1][0] for c in at}) == 1)
        for c in n[1]: walk(c)
    walk(t); return out

def draw(kind, t, rng):
    if kind == "placement":
        perm = nm.leaves(t)[:]; rng.shuffle(perm); return nm.relabel(t, iter(perm))
    bt = nm.blockify(t); perm = nm.units(bt); rng.shuffle(perm); return nm.place(bt, iter(perm))

# released per-replicate shares, to prove these are the released draws
rel = {}
for r in csv.DictReader(open(P1 / "null_model_per_replicate.csv", encoding="utf-8")):
    if r["population"] == MULTI and r["arm_id"] in ("A_placement_permuted", "A_block_permuted"):
        rel[(r["arm_id"], int(r["replicate"]))] = float(r["share"])

idx = [i for i, q in enumerate(pops) if q == MULTI]
obs = {i: nm.is_cut_one(trees[i][1]) for i in idx}
res = {}
for arm_id, kind in (("A_placement_permuted", "placement"), ("A_block_permuted", "block")):
    rng = random.Random(nm.SEED + zlib.crc32(arm_id.encode()))
    hits = Counter(); orr = {False: [0, 0], True: [0, 0]}; ok = 0
    for rep in range(R):
        h = 0
        for i, (_, t) in enumerate(trees):
            if not nm.leaves(t): continue
            alt = draw(kind, t, rng)
            if pops[i] != MULTI: continue
            c = nm.is_cut_one(alt); hits[i] += c; h += c
            for f in (False, True):
                s = or_stats(alt, f); orr[f][0] += sum(s); orr[f][1] += len(s)
        ok += round(100 * h / len(idx), 2) == rel[(arm_id, rep + 1)]
    res[arm_id] = hits
    print(f"{arm_id}: replicates matching the released file {ok}/{R}")
    for f in (False, True):
        print(f"   single-field OR share, {'flattened' if f else 'raw'}: "
              f"{100*orr[f][0]/orr[f][1]:.1f}%  ({orr[f][0]/R:.0f} of {orr[f][1]/R:.0f} per draw)")
for f in (False, True):
    s = [x for i in idx for x in or_stats(trees[i][1], f)]
    print(f"corpus single-field OR share, {'flattened' if f else 'raw'}: {100*sum(s)/len(s):.1f}% ({sum(s)} of {len(s)})")

# exact invariance under block permutation: enumerate distinct arrangements of unit classes
def unit_key(u):
    return ("a", u[1][0]) if u[0] == "atom" else ("b", u[1][1][0][1][0], len(u[1][1]))
def exact(t, cap=20000):
    bt = nm.blockify(t); us = nm.units(bt)
    keys = [unit_key(u) for u in us]
    cnt = Counter(keys)
    n = math.factorial(len(keys))
    for v in cnt.values(): n //= math.factorial(v)
    if n > cap: return None
    rep = {k: next(u for u in us if unit_key(u) == k) for k in cnt}
    outs = set()
    for arr in set(itertools.permutations(keys)) if len(keys) <= 9 else msperm(keys):
        outs.add(nm.is_cut_one(nm.place(bt, iter(rep[k] for k in arr))))
        if len(outs) == 2: return "variable"
    return "always 1" if outs == {True} else "always 0"
def msperm(keys):
    cnt = Counter(keys); ks = list(cnt); out = []
    def rec(acc):
        if len(acc) == len(keys): yield tuple(acc); return
        for k in ks:
            if cnt[k]:
                cnt[k] -= 1; acc.append(k); yield from rec(acc); acc.pop(); cnt[k] += 1
    return rec([])

print()
for arm_id in res:
    hits = res[arm_id]
    a1 = [i for i in idx if hits[i] == R]; a0 = [i for i in idx if hits[i] == 0]
    var = [i for i in idx if 0 < hits[i] < R]
    print(f"{arm_id}: always cut=1 in all {R} draws {len(a1)}, never {len(a0)}, mixed {len(var)}")
    for name, grp in (("always", a1), ("never", a0), ("mixed", var)):
        o = sum(obs[i] for i in grp); m = sum(hits[i] for i in grp) / R
        print(f"   {name:<7} n={len(grp):>5}  observed cut=1 {o:>5}  null mean {m:8.2f}  gap {o-m:8.2f} rules")
    tot = sum(obs[i] for i in idx) - sum(hits[i] for i in idx) / R
    print(f"   gap in rules {tot:.2f} = {100*tot/len(idx):.2f} pp")
    if var:
        o = sum(obs[i] for i in var); m = sum(hits[i] for i in var) / R
        print(f"   on the mixed rules only: observed {100*o/len(var):.2f}% vs null {100*m/len(var):.2f}%")

cls = Counter(); agree = Counter()
hb = res["A_block_permuted"]
for i in idx:
    e = exact(trees[i][1]); e = e or "too many to enumerate"; cls[e] += 1
    emp = "always 1" if hb[i] == R else "always 0" if hb[i] == 0 else "variable"
    agree[(e, emp)] += 1
print("\nexact classification under block permutation (2 234 multi-field rules):")
for k, v in cls.most_common(): print(f"   {k:<24} {v}")
print("exact x empirical (100 released draws):")
for k, v in sorted(agree.items()): print(f"   {k}: {v}")

(HERE / "null_a_block_diag.txt").write_text("\n".join(_out) + "\n", encoding="utf-8")
