"""Filter-entry cost for the resistant population (cut|F| >= 2).

cut|F| is a transversal over M(r), the antichain of POSITIVE minimal satisfying sets, so it
prices one suppression route only: falsifying the positive requirement. A rule of the form
`selection and not filter` has a second route the measure does not see -- making the filter
true. This script prices that second route on the same footing (distinct attributes) and
reports min(cut|F|, filter-entry cost) for every rule where the second route exists.

State model. The rule is firing, so every positive atom is true and every escape atom is
false. The adversary turns a set T of escape atoms true and nothing else. We want the
antichain of minimal such T that make the condition evaluate false.

  atom a, positive occurrence : value True  regardless of T   -> T():[set()]  F(): []
  atom a, escape occurrence   : value (a in T)                -> T():[{a}]    F(): [set()]
  NOT x   : T(NOT x) = F(x)                 F(NOT x) = T(x)
  AND xs  : T = product of T(x_i)           F = union of F(x_i)
  OR  xs  : T = union of T(x_i)             F = product of F(x_i)

F(root) is the suppression antichain. filter_cut = min over its sets of the number of
distinct fields; a set carried by fieldless (keyword) atoms is reported separately, since
injecting a substring is not an attribute edit and the paper declines to score it as one.
"""
from __future__ import annotations

import csv
import itertools
import sys
from pathlib import Path

import yaml
from sigma.rule import SigmaRule
from sigma.conditions import (
    ConditionAND, ConditionOR, ConditionNOT, ConditionIdentifier,
    ConditionFieldEqualsValueExpression, ConditionValueExpression,
)

from minsupport import _atom_of, _minimalise, minsets, cut_fields, escape_atoms, positive_atoms
from pins import INCLUDED_DIRS, CUT_MAX_FIELDS

CAP = 20_000  # same antichain cap as the primary measurement


class Overflow(Exception):
    pass


def _cap(sets):
    out = _minimalise(sets)
    if len(out) > CAP:
        raise Overflow(f"{len(out)} sets")
    return out


def suppression_sets(node, negated: bool, pos_atoms: set, want_false: bool):
    """Antichain of minimal escape-atom sets T making `node` evaluate to (not want_false)."""
    if isinstance(node, (ConditionFieldEqualsValueExpression, ConditionValueExpression)):
        atom = _atom_of(node)
        # An atom occurring positively is true because the rule fires; an atom occurring
        # only under negation is false until the adversary sets it. An atom occurring both
        # ways is true (it is in the event), and is counted below as a collision.
        is_true_now = (not negated) or (atom in pos_atoms)
        if is_true_now:
            return [] if want_false else [frozenset()]
        return [frozenset()] if want_false else [frozenset({atom})]

    if isinstance(node, ConditionIdentifier):
        return [] if want_false else [frozenset()]

    if isinstance(node, ConditionNOT):
        args = list(getattr(node, "args", []))
        inner = args[0] if len(args) == 1 else ConditionAND(args)
        return suppression_sets(inner, not negated, pos_atoms, not want_false)

    args = list(getattr(node, "args", []))
    if not args:
        return [] if want_false else [frozenset()]

    kind = "and" if isinstance(node, ConditionAND) else "or"
    # De Morgan under an odd number of NOTs.
    if negated:
        kind = "or" if kind == "and" else "and"

    disjunctive = (kind == "or") ^ want_false  # union when the node's role is a disjunction
    if disjunctive:
        acc = []
        for a in args:
            acc.extend(suppression_sets(a, negated, pos_atoms, want_false))
        return _cap(acc)
    acc = [frozenset()]
    for a in args:
        child = suppression_sets(a, negated, pos_atoms, want_false)
        if not child:
            return []
        acc = _cap(x | y for x in acc for y in child)
    return acc


def field_cost(sets):
    """(min distinct fields, keyword_only_reachable). None if no suppression set exists."""
    if not sets:
        return None, False
    kw = any(all(f is None for f, _ in s) and s for s in sets)
    costs = [len({f for f, _ in s if f is not None}) for s in sets if any(f is not None for f, _ in s)]
    return (min(costs) if costs else None), kw


def main(root: Path, out_path: Path):
    rows = []
    for sub in INCLUDED_DIRS:
        for p in sorted((root / sub).rglob("*.yml")):
            rel = p.relative_to(root).as_posix()
            try:
                docs = [d for d in yaml.safe_load_all(p.read_text(encoding="utf-8")) if isinstance(d, dict)]
            except Exception as exc:
                rows.append(dict(path=rel, error=f"yaml: {exc}")); continue
            for doc in docs:
                if "detection" not in doc or "correlation" in doc:
                    continue
                rec = dict(path=rel, rule_id=doc.get("id"), error="")
                try:
                    rule = SigmaRule.from_dict(doc)
                    if rule.errors:
                        rec["error"] = "; ".join(type(e).__name__ for e in rule.errors)
                        rows.append(rec); continue
                    parsed = rule.detection.parsed_condition[0].parse()
                    sets = minsets(parsed)
                    rec["cut_f"] = cut_fields(sets)
                    esc = escape_atoms(parsed)
                    pos = positive_atoms(parsed)
                    rec["escape_set"] = len(esc)
                    rec["collisions"] = len(esc & pos)
                    if esc:
                        sup = suppression_sets(parsed, False, pos, want_false=True)
                        c, kw = field_cost(sup)
                        rec["n_suppression_sets"] = len(sup)
                        rec["filter_cut"] = c
                        rec["filter_keyword_only"] = kw
                except Overflow as exc:
                    rec["error"] = f"Overflow: {exc}"
                except Exception as exc:
                    rec["error"] = f"{type(exc).__name__}: {exc}"
                rows.append(rec)
    cols = ["path", "rule_id", "cut_f", "escape_set", "collisions",
            "n_suppression_sets", "filter_cut", "filter_keyword_only", "error"]
    with open(out_path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    print(f"{len(rows)} rows -> {out_path}")


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
