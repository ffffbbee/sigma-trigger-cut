"""Independent oracle for the minimum attribute cut under explicit absence semantics.

Shares nothing with core/ but the YAML loader (PyYAML). It parses the condition string
itself, expands the detection items and their modifiers itself, pushes negations down to
the atoms (De Morgan), and decides by brute-force evaluation which field sets kill the rule.

Reference semantics (README.md):
  - `exists: false` is true exactly when the field is absent; `exists: true` when present;
  - `null` is true when the field is absent or null (pySigma's reading);
  - every other predicate (plain value, '', '*', contains, startswith, endswith, re, cidr,
    windash, base64/base64offset, wide/utf16*, expand, fieldref, neq, gt/gte/lt/lte) is
    false on an absent field. `A|fieldref: B` reads two fields and is false if either is
    absent.

Each atom gets, after negations are pushed down, a polarity (+ or -) and an absence
behaviour, "killed" (false once its field is deleted) or "kept" (true once its field is
deleted). A deleted field is absent from every event; a field not deleted is unconstrained.

The cut is a property of the positive part, as in Section 2 of the paper: negative literals
(exclusion filters) are held true, the case most favourable to detection, and so are positive
atoms whose fields are not deleted. A field set D kills the rule when the condition is false
under that assignment with every positive atom on a field in D set to its absence value.
cut|F| is the least |D| that kills; the family is every D of that size that kills.

Undefined, with a reason:
  no_positive    the condition has no positive literal, or the paths that survive the
                 deletion of every field consist of negative literals only;
  keyword_path   every path surviving the deletion of every field contains a keyword atom;
  absence_path   otherwise: a surviving path rests on atoms that are true when the field is
                 absent (null, exists: false);
  budget         more than BUDGET subsets would have to be evaluated.
Suppression fields: fields of negative literals that are false when the field is absent
(`not F: null`, `not F|exists: false`): deleting such a field blocks the rule through the
filter. They are reported, not put in the cut.

min|S|: least number of distinct positive atoms whose truth satisfies the condition with
every other positive atom false and every negative literal true (as in the paper's D2).

    python revision/semantics/oracle.py RULE.yml [RULE.yml ...]
"""
from __future__ import annotations

import fnmatch
import itertools
import json
import re
import sys
from dataclasses import dataclass, field as dfield

import yaml

BUDGET = 2_000_000          # subsets evaluated per rule before giving up ("budget")
MINSETS_CAP = 20_000        # antichain size beyond which min|S| is not computed
ABSENCE_KINDS = {"null", "exists_false"}


# ------------------------------------------------------------------ atoms and formulas
@dataclass(frozen=True)
class Atom:
    fields: tuple            # () for a keyword atom; (A,) or (A, B) for fieldref
    kind: str                # value | null | exists_true | exists_false | keyword
    key: str                 # identity: modifiers and value

    def true_when_absent(self) -> bool:
        return self.kind in ABSENCE_KINDS


@dataclass(frozen=True)
class Lit:
    atom: Atom
    pos: bool


@dataclass(frozen=True)
class Op:
    op: str                  # and | or | not
    args: tuple = dfield(default_factory=tuple)


TRUE, FALSE = Op("and", ()), Op("or", ())


# ------------------------------------------------------------------ detection items
WINDASH = ["-", "/", "–", "—", "―"]


def _values(v):
    return v if isinstance(v, list) else [v]


def _item(fieldspec, value) -> Op | Lit:
    parts = str(fieldspec).split("|") if fieldspec is not None else [""]
    fname, mods = parts[0], [m.lower() for m in parts[1:]]
    vals = _values(value)
    is_all = "all" in mods
    vmods = [m for m in mods if m != "all"]
    atoms = []
    for v in vals:
        variants = _expand(v, vmods)
        atoms.append(_or([Lit(_atom(fname, vmods, x), True) for x in variants]))
    if not atoms:
        return FALSE
    return _and(atoms) if is_all else _or(atoms)


def _expand(v, mods):
    """Value-level expansions that turn one value into alternatives on the same field."""
    out = [v]
    if "windash" in mods and isinstance(v, str):
        out = sorted({v.replace("-", d) for d in WINDASH} | {v})
    if "base64offset" in mods:
        out = [f"{x}#off{i}" for x in out for i in range(3)]
    return out


def _atom(fname, mods, v) -> Atom:
    key = "|".join(mods) + "=" + json.dumps(v, default=str, ensure_ascii=False)
    if fname == "":
        return Atom((), "keyword", key)
    if "exists" in mods:
        return Atom((fname,), "exists_true" if v is True or str(v).lower() == "true" else "exists_false", key)
    if "fieldref" in mods:
        return Atom((fname, str(v)), "value", key)
    if v is None:
        return Atom((fname,), "null", key)
    return Atom((fname,), "value", key)


def _identifier(defn) -> Op | Lit:
    if isinstance(defn, dict):
        return _and([_item(k, v) for k, v in defn.items()])
    if isinstance(defn, list):
        if all(isinstance(x, dict) for x in defn):
            return _or([_identifier(x) for x in defn])
        return _or([_item(None, x) if not isinstance(x, dict) else _identifier(x) for x in defn])
    return _item(None, defn)


def _and(xs):
    xs = list(xs)
    return xs[0] if len(xs) == 1 else Op("and", tuple(xs))


def _or(xs):
    xs = list(xs)
    return xs[0] if len(xs) == 1 else Op("or", tuple(xs))


# ------------------------------------------------------------------ condition parser
TOK = re.compile(r"\s*(\(|\)|[^\s()]+)")


def parse_condition(cond: str, idents: dict):
    toks = TOK.findall(cond)
    pos = 0

    def peek():
        return toks[pos].lower() if pos < len(toks) else None

    def take():
        nonlocal pos
        pos += 1
        return toks[pos - 1]

    def p_or():
        xs = [p_and()]
        while peek() == "or":
            take()
            xs.append(p_and())
        return _or(xs)

    def p_and():
        xs = [p_not()]
        while peek() == "and":
            take()
            xs.append(p_not())
        return _and(xs)

    def p_not():
        if peek() == "not":
            take()
            return Op("not", (p_not(),))
        return p_atom()

    def p_atom():
        t = take()
        tl = t.lower()
        if t == "(":
            x = p_or()
            assert take() == ")", cond
            return x
        if tl in ("1", "all", "any") and peek() == "of":
            take()
            pat = take()
            names = ([n for n in idents if not n.startswith("_")] if pat.lower() == "them"
                     else [n for n in idents if fnmatch.fnmatchcase(n, pat)])
            assert names, (cond, pat)
            xs = [_identifier(idents[n]) for n in sorted(names)]
            return _and(xs) if tl == "all" else _or(xs)
        assert t in idents, (cond, t)
        return _identifier(idents[t])

    x = p_or()
    assert pos == len(toks), cond
    return x


# ------------------------------------------------------------------ negation normal form
def nnf(x, neg=False):
    if isinstance(x, Lit):
        return Lit(x.atom, x.pos != neg)
    if x.op == "not":
        return nnf(x.args[0], not neg)
    op = x.op if not neg else ("or" if x.op == "and" else "and")
    return Op(op, tuple(nnf(a, neg) for a in x.args))


def literals(x):
    if isinstance(x, Lit):
        yield x
    else:
        for a in x.args:
            yield from literals(a)


# ------------------------------------------------------------------ evaluation
def holds(x, val) -> bool:
    if isinstance(x, Lit):
        return val(x)
    if x.op == "and":
        return all(holds(a, val) for a in x.args)
    return any(holds(a, val) for a in x.args)


def survives(x, dead: frozenset, keyword=True, absence=True, negative=True) -> bool:
    """Can the rule still fire when every field in `dead` is absent? Negative literals and
    positive atoms on live fields are held true; positive atoms on dead fields take their
    absence value. The three switches force classes of literal false (used for reasons)."""
    def val(l: Lit):
        a = l.atom
        if not l.pos:
            return negative
        if a.kind == "keyword":
            return keyword
        if a.true_when_absent():
            return absence
        return not any(f in dead for f in a.fields)
    return holds(x, val)


def minsets(x):
    """Antichain of minimal sets of positive atoms that satisfy x (negative literals true)."""
    if isinstance(x, Lit):
        return [frozenset([x.atom])] if x.pos else [frozenset()]
    if x.op == "or":
        acc = [s for a in x.args for s in minsets(a)]
    else:
        acc = [frozenset()]
        for a in x.args:
            acc = [p | q for p in acc for q in minsets(a)]
    acc = set(acc)
    if len(acc) > MINSETS_CAP:
        raise OverflowError(len(acc))
    return [s for s in acc if not any(t < s for t in acc)]


# ------------------------------------------------------------------ the measure
def analyse_formula(x) -> dict:
    f = nnf(x)
    lits = list(literals(f))
    pos = [l for l in lits if l.pos]
    universe = sorted({fn for l in pos if l.atom.kind != "keyword" and not l.atom.true_when_absent()
                       for fn in l.atom.fields})
    suppression = sorted({fn for l in lits if not l.pos and l.atom.true_when_absent() for fn in l.atom.fields})
    absence_pos = sorted({fn for l in pos if l.atom.true_when_absent() for fn in l.atom.fields})
    try:
        ms = minsets(f)
    except OverflowError:
        ms = None
    out = {"min_s": min(len(s) for s in ms) if ms else None,
           "suppression_fields": suppression, "positive_absence_fields": absence_pos,
           "positive_fields": sorted({fn for l in pos for fn in l.atom.fields}),
           "negative_fields": sorted({fn for l in lits if not l.pos for fn in l.atom.fields})}
    every = frozenset(universe)
    if not pos:
        return {**out, "cut": None, "family": None, "reason": "no_positive", "necessary": []}
    if survives(f, every):
        if not survives(f, every, keyword=False):
            reason = "keyword_path"
        elif not survives(f, every, absence=False):
            reason = "absence_path"
        else:
            reason = "no_positive"
        return {**out, "cut": None, "family": None, "reason": reason, "necessary": []}
    evaluated = 0
    for k in range(1, len(universe) + 1):
        fam = []
        for combo in itertools.combinations(universe, k):
            evaluated += 1
            if evaluated > BUDGET:
                return {**out, "cut": None, "family": None, "reason": "budget", "necessary": []}
            if not survives(f, frozenset(combo)):
                fam.append(list(combo))
        if fam:
            nec = sorted(c[0] for c in fam) if k == 1 else []
            return {**out, "cut": k, "family": fam, "reason": None, "necessary": nec}
    raise AssertionError("deleting every field kills the rule, so some k must")


def analyse_rule(doc: dict) -> dict:
    det = doc["detection"]
    idents = {k: v for k, v in det.items() if k not in ("condition", "timeframe")}
    cond = det["condition"]
    if isinstance(cond, list):
        cond = cond[0]
    return analyse_formula(parse_condition(cond, idents))


def load_rule(path) -> dict:
    docs = [d for d in yaml.safe_load_all(open(path, encoding="utf-8")) if isinstance(d, dict)]
    return next(d for d in docs if "detection" in d)


if __name__ == "__main__":
    for p in sys.argv[1:]:
        print(p, json.dumps(analyse_rule(load_rule(p)), ensure_ascii=False))
