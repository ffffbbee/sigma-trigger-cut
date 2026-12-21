"""
Minimal detection-critical event set (min|S|) for Sigma detection conditions.

Implements the operational definitions frozen in definitions.md:
  D1  atom = one (field, value) constraint, NOT a selection block
  D2  negated subtrees contribute zero atoms; they are measured as escape_set
  D3  min|S| computed exactly via bottom-up antichains of minimal satisfying sets
  D5  condition shape classification for stratification

Parsing is delegated to pysigma; this module only adds the min|S| layer on top of
the parse tree, so that conformance to the Sigma specification is not re-implemented.
"""

from __future__ import annotations

import fnmatch
import itertools
import re
from dataclasses import dataclass, field as dc_field
from pathlib import Path
from typing import Any, Iterable

import yaml
from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionIdentifier,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.modifiers import modifier_mapping
from sigma.rule import SigmaRule
from sigma.types import SigmaCasedString, SigmaExpansion, SigmaNull, SigmaTimestampPart

# Cap on the antichain cardinality at any single node (D3 termination guard).
# Rules that hit it are reported, never silently approximated. Stated in pins.py with
# every other value that bounds a result.
from pins import ANTICHAIN_CAP  # noqa: E402


class AntichainOverflow(Exception):
    """Raised when a node's antichain exceeds ANTICHAIN_CAP."""


Atom = tuple[str | None, str]  # (field, canonical value); field=None for keywords


# --------------------------------------------------------------------------
# D3: exact minimal satisfying sets
# --------------------------------------------------------------------------

def _sort_key(s: frozenset[Atom]) -> tuple:
    """Total, hash-independent order on atom sets.

    Iterating a `set` of frozensets follows string hashing, which is randomised per
    process (PYTHONHASHSEED). Ordering only by cardinality therefore leaves ties
    broken differently on every run, so `min()` reports a different -- though equally
    minimal -- carrying set each time. |S| stays stable but the FIELDS attributed to
    it do not, which makes the field-concentration metric irreproducible. Sorting by
    the canonicalised atoms as well pins the choice.
    """
    return (len(s), tuple(sorted((f or "", v) for f, v in s)))


def _minimalise(sets: Iterable[frozenset[Atom]]) -> list[frozenset[Atom]]:
    """Keep only the subset-minimal members of an antichain, in deterministic order."""
    uniq = sorted(set(sets), key=_sort_key)
    out: list[frozenset[Atom]] = []
    for s in uniq:
        if not any(m <= s for m in out):
            out.append(s)
    if len(out) > ANTICHAIN_CAP:
        raise AntichainOverflow(f"antichain of {len(out)} sets exceeds cap")
    return out


def _atom_of(node: Any) -> Atom:
    if isinstance(node, ConditionFieldEqualsValueExpression):
        return (str(node.field), _canon(node.value))
    return (None, _canon(node.value))


def _canon(value: Any) -> str:
    """Deterministic rendering of a pysigma value, wildcards preserved.

    Two constraints are one atom exactly when they have one field and one rendering, so the
    rendering has to say everything that decides what the constraint matches. pySigma's own
    `repr` does that for every value type but three, and for those it is replaced here:

      * a case-sensitive string (`|cased`) is a subclass of the plain string and inherits a
        `repr` that prints the parent's name, so `F|cased: x` and `F: x` rendered alike and
        were one atom, although one matches `X` and the other does not;
      * a part of a timestamp (`|minute`, `|hour`, `|day`, `|week`, `|month`, `|year`)
        prints its number and not which part it is, so `F|hour: 5` and `F|day: 5` were one
        atom;
      * a null has no `repr` of its own and prints the address of the object, so every null
        was a different atom from every other, the same `F: null` written twice included,
        and the rendering was not deterministic at all.

    An expansion (`|windash`, `|base64offset`) holds values of the first kind, so it is
    rendered through this function and not through its own `repr`, in the same format.

    None of the three is met in the pinned corpus in a way that moves a measure: `|cased`
    and the timestamp parts do not occur, and no rule constrains one field to null twice
    (revision/modifier_audit.py). What is deliberately left as pySigma has it: strings that
    differ only in case are different atoms, and so are a number and the same digits as a
    string, although Sigma matches both pairs alike by default. core/test_modifiers.py pins
    each of these, the repairs and the decisions.
    """
    if isinstance(value, SigmaNull):
        return "SigmaNull()"
    if isinstance(value, SigmaCasedString):
        return f"SigmaCasedString({value.s})"
    if isinstance(value, SigmaTimestampPart):
        return f"SigmaTimestampPart({value.timestamp_part.name}, number={value.number})"
    if isinstance(value, SigmaExpansion):
        return f"SigmaExpansion(values=[{', '.join(_canon(v) for v in value.values)}])"
    return repr(value)


def minsets(node: Any) -> list[frozenset[Atom]]:
    """Antichain of minimal positive-atom sets that satisfy `node` (D3)."""
    if isinstance(node, (ConditionFieldEqualsValueExpression, ConditionValueExpression)):
        return [frozenset({_atom_of(node)})]

    if isinstance(node, ConditionNOT):
        return [frozenset()]  # D2

    if isinstance(node, ConditionIdentifier):
        # Unresolved identifier: pysigma normally inlines these. Treat defensively
        # as an opaque single atom so the rule is still counted, and flag it.
        return [frozenset({(None, f"<unresolved:{node.identifier}>")})]

    args = list(getattr(node, "args", []))
    if not args:
        return [frozenset()]

    if isinstance(node, ConditionOR):
        acc: list[frozenset[Atom]] = []
        for a in args:
            acc.extend(minsets(a))
        return _minimalise(acc)

    if isinstance(node, ConditionAND):
        acc = [frozenset()]
        for a in args:
            child = minsets(a)
            acc = _minimalise(x | y for x in acc for y in child)
        return acc

    raise TypeError(f"unhandled condition node: {type(node).__name__}")


from pins import CUT_EXACT_MAX_FIELDS, CUT_MAX_FIELDS  # exact up to the first; see pins.py


def cut_fields(minimal: list[frozenset[Atom]], max_k: int = CUT_MAX_FIELDS,
               exact_up_to: int = CUT_EXACT_MAX_FIELDS) -> int | None:
    """cut|F|: least number of distinct fields whose falsification defeats every minimal set.

    Evasion must falsify EVERY minimal satisfying set, not merely the cheapest one, so the
    quantity is a minimum transversal over the fields of those sets — not min|S|, and not
    the count of necessary fields. Note the direction: a necessary field lies in every
    minimal set, so each one is independently sufficient to defeat the rule. More necessary
    fields therefore mean MORE single-attribute chokepoints, not more obstacles; resistance
    comes from having none, i.e. from minimal sets carried by disjoint attributes.

    IMPORTANT: `minimal` must be the FULL antichain of subset-minimal satisfying sets, not
    only those of minimum cardinality. Evasion has to kill every way the rule can fire; a
    transversal computed over the cheapest sets alone leaves the more expensive paths alive
    and understates the cut (i.e. overstates fragility). This was an actual defect, caught
    by verify_cutf.py, which reported cut = 1 where two attributes are genuinely required.

    Returns 0 when some minimal set is carried entirely by fieldless atoms (keywords), for
    which no field exists to falsify.

    The search is exhaustive, and so exact, whenever the sets bind at most `exact_up_to`
    distinct fields: sizes are tried in increasing order up to the whole universe, which is
    itself a transversal, so a number is always returned. Only above that universe does the
    search stop at `max_k` attributes and return None for a rule needing more.
    """
    fsets = [frozenset(f for f, _ in s if f is not None) for s in minimal]
    if not fsets or any(len(f) == 0 for f in fsets):
        return 0
    universe = sorted(set().union(*fsets))
    limit = len(universe) if len(universe) <= exact_up_to else min(len(universe), max_k)
    for k in range(1, limit + 1):
        for combo in itertools.combinations(universe, k):
            c = set(combo)
            if all(c & f for f in fsets):
                return k
    return None


def escape_atoms(node: Any, negated: bool = False) -> set[Atom]:
    """Distinct atoms occurring under an odd number of NOT nodes (D2)."""
    if isinstance(node, (ConditionFieldEqualsValueExpression, ConditionValueExpression)):
        return {_atom_of(node)} if negated else set()
    if isinstance(node, ConditionIdentifier):
        return set()
    flip = negated ^ isinstance(node, ConditionNOT)
    out: set[Atom] = set()
    for a in getattr(node, "args", []):
        out |= escape_atoms(a, flip)
    return out


def positive_atoms(node: Any, negated: bool = False) -> set[Atom]:
    """Distinct atoms reachable through an even number of NOT nodes."""
    if isinstance(node, (ConditionFieldEqualsValueExpression, ConditionValueExpression)):
        return set() if negated else {_atom_of(node)}
    if isinstance(node, ConditionIdentifier):
        return set()
    flip = negated ^ isinstance(node, ConditionNOT)
    out: set[Atom] = set()
    for a in getattr(node, "args", []):
        out |= positive_atoms(a, flip)
    return out


# pySigma registers each modifier class under the keyword that names it in YAML. Reporting
# the class name instead (`SigmaContainsModifier` for `|contains`) means every consumer has
# to translate, and one that forgets gets zero matches rather than an error -- which is what
# happened when the §3.2 census was first cross-checked.
_MODIFIER_NAME = {cls.__name__: name for name, cls in modifier_mapping.items()}


def _collect_item_modifiers(detection: Any, out: dict[Atom, tuple[str, ...]]) -> None:
    for item in getattr(detection, "detection_items", []) or []:
        if hasattr(item, "detection_items"):  # nested SigmaDetection (list of maps)
            _collect_item_modifiers(item, out)
            continue
        mods = tuple(_MODIFIER_NAME.get(m.__name__, m.__name__)
                     for m in (getattr(item, "modifiers", None) or ()))
        field = str(item.field) if getattr(item, "field", None) is not None else None
        values = getattr(item, "value", None) or []
        if not isinstance(values, (list, tuple)):
            values = [values]
        for v in values:
            out[(field, _canon(v))] = mods


def atom_modifiers(rule: SigmaRule) -> dict[Atom, tuple[str, ...]]:
    """Map each atom to the modifier names applied to it (metric 5).

    Modifiers are read from the rule's detection items, NOT from the condition
    parse tree. The parse tree cannot supply them: for a list-valued field the
    parent chain runs atom -> ConditionOR -> SigmaDetection -> ConditionIdentifier,
    skipping SigmaDetectionItem, which is where `modifiers` lives. Walking parents
    therefore returns empty for every list-valued field -- i.e. for most of the
    corpus -- and silently understates modifier usage.
    """
    out: dict[Atom, tuple[str, ...]] = {}
    for det in rule.detection.detections.values():
        _collect_item_modifiers(det, out)
    return out


# --------------------------------------------------------------------------
# D5: condition shape
# --------------------------------------------------------------------------

_TOKENS = {"and", "or", "not", "of", "them", "all", "1", "|"}
_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_*]*")
_NOF_RE = re.compile(r"^\s*(all|\d+)\s+of\s+([A-Za-z_][A-Za-z0-9_*]*|them)\s*$", re.I)


def referenced_identifiers(condition: str, detection_keys: Iterable[str]) -> set[str]:
    """Names in `detection` actually referenced by `condition` (for collapse ratio)."""
    keys = [k for k in detection_keys if k != "condition"]
    refs: set[str] = set()
    for tok in _IDENT_RE.findall(condition):
        low = tok.lower()
        if low in _TOKENS:
            continue
        if low == "them":
            refs.update(keys)
        elif "*" in tok or "?" in tok:
            refs.update(k for k in keys if fnmatch.fnmatchcase(k, tok))
        elif tok in keys:
            refs.add(tok)
    if re.search(r"\bof\s+them\b", condition, re.I):
        refs.update(keys)
    return refs


def _split_top(condition: str, op: str) -> list[str]:
    """Split on a top-level `op`, respecting parentheses. Returns [condition] if absent."""
    s = " ".join(condition.split())
    parts, depth, cur, i = [], 0, [], 0
    pat = f" {op} "
    while i < len(s):
        ch = s[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if depth == 0 and s[i:i + len(pat)].lower() == pat:
            parts.append("".join(cur))
            cur = []
            i += len(pat)
            continue
        cur.append(ch)
        i += 1
    parts.append("".join(cur))
    return [p.strip() for p in parts if p.strip()]


def _strip_parens(t: str) -> str:
    t = t.strip()
    while t.startswith("(") and t.endswith(")"):
        depth = 0
        for i, ch in enumerate(t):
            depth += (ch == "(") - (ch == ")")
            if depth == 0 and i < len(t) - 1:
                return t
        t = t[1:-1].strip()
    return t


def _split_top_level(condition: str) -> tuple[int, int]:
    """Count positive vs negated terms at the top level of an AND-chain."""
    if _split_top(condition, "or")[1:]:
        return 0, 0  # top-level OR: not an AND-chain
    pos = neg = 0
    for term in _split_top(condition, "and"):
        body = _strip_parens(term)
        if re.match(r"^not\s+", body, re.I):
            neg += 1
        else:
            pos += 1
    return pos, neg


def condition_shape(condition: str, n_pos: int, n_neg: int) -> str:
    """Classify the condition into one of the D5 shapes.

    Classification is structural, on the top-level AND/OR skeleton with parentheses
    respected -- not on substring matching. This matters: the dominant SigmaHQ idiom
    is `selection and not 1 of filter_*`, whose ` of ` must not divert it into
    `nested`.
    """
    c = _strip_parens(" ".join(condition.split()))

    quant = _NOF_RE.match(c)
    if quant:
        head = quant.group(1).lower()
        return {"all": "all of S*", "1": "1 of S*"}.get(head, "N of S*")

    if len(_split_top(c, "or")) > 1:
        return "top-level or"

    terms = _split_top(c, "and")

    # A conjunct that is itself a compound expression (a parenthesised disjunction, a
    # quantifier, anything but a bare identifier or `not <identifier>`) makes the whole
    # condition nested. Without this check `selection and ( a or b )` was counted as two
    # positive identifier terms and mislabelled `S1..Sn`.
    def _simple(t: str) -> bool:
        b = _strip_parens(t)
        b = re.sub(r"^not\s+", "", b, flags=re.I).strip()
        b = _strip_parens(b)
        if _NOF_RE.match(b):
            return True
        return bool(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_*]*", b))

    if len(terms) > 1 and not all(_simple(t) for t in terms):
        return "nested"

    if len(terms) == 1:
        body = _strip_parens(terms[0])
        if re.match(r"^not\s+", body, re.I):
            return "not F only"
        return "S"

    if n_pos == 1 and n_neg >= 1:
        return "S and not F"
    if n_pos >= 2 and n_neg == 0:
        return "S1..Sn"
    if n_pos >= 2 and n_neg >= 1:
        return "S1..Sn and not F"
    if n_pos == 0 and n_neg >= 1:
        return "not F only"
    return "nested"


# --------------------------------------------------------------------------
# Rule-level analysis
# --------------------------------------------------------------------------

@dataclass
class RuleResult:
    path: str
    rule_id: str | None
    title: str
    logsource_category: str | None
    logsource_product: str | None
    condition: str
    shape: str
    n_identifiers: int
    n_pos_terms: int
    n_neg_terms: int
    min_s: int | None
    # |M*|: sets of minimum cardinality. |M| (n_antichain): the whole subset-minimal
    # antichain. Different collections; the distinction is load-bearing, see analyse_yaml_doc.
    n_minsets: int | None
    n_positive_atoms: int
    escape_set: int
    n_antichain: int | None = None
    # Modifiers on the carrying atoms, over the full antichain M(r) -- the collection
    # cut|F| ranges over, not a single minimal set (D3a). Keys are the YAML keywords.
    modifiers: dict[str, int] = dc_field(default_factory=dict)
    # Every atom the rule binds, negated ones included: the construct census of §3.2.
    modifiers_all: dict[str, int] = dc_field(default_factory=dict)
    # Canonical representative of one minimal set. Traceability only -- never
    # aggregated into a published metric (D3a): 63.9% of rules have several equally
    # minimal sets, so any single representative is a choice, not a measurement.
    min_fields: list[str] = dc_field(default_factory=list)
    # D3a: computed over the whole antichain, invariant under ordering.
    necessary_fields: list[str] = dc_field(default_factory=list)
    possible_fields: list[str] = dc_field(default_factory=list)
    # cut|F|: least number of attributes whose falsification defeats EVERY satisfying
    # path. Computed over the full antichain, not the min-cardinality subset. None if
    # the transversal search budget was exceeded.
    cut_f: int | None = None
    is_correlation: bool = False
    error: str | None = None


def analyse_yaml_doc(doc: dict, path: str) -> RuleResult | None:
    """Analyse one YAML document. Returns None for non-rule documents."""
    if not isinstance(doc, dict):
        return None

    if "correlation" in doc:
        return RuleResult(
            path=path, rule_id=doc.get("id"), title=doc.get("title", ""),
            logsource_category=None, logsource_product=None,
            condition="", shape="correlation", n_identifiers=0,
            n_pos_terms=0, n_neg_terms=0, min_s=None, n_minsets=None,
            n_positive_atoms=0, escape_set=0, is_correlation=True,
        )

    if "detection" not in doc:
        return None

    detection = doc.get("detection") or {}
    condition = detection.get("condition", "")
    if isinstance(condition, list):
        condition = " or ".join(f"({c})" for c in condition)
    ls = doc.get("logsource") or {}

    base = RuleResult(
        path=path, rule_id=doc.get("id"), title=doc.get("title", ""),
        logsource_category=ls.get("category"), logsource_product=ls.get("product"),
        condition=condition, shape="", n_identifiers=0,
        n_pos_terms=0, n_neg_terms=0, min_s=None, n_minsets=None,
        n_positive_atoms=0, escape_set=0,
    )

    pos, neg = _split_top_level(condition)
    base.n_pos_terms, base.n_neg_terms = pos, neg
    base.n_identifiers = len(referenced_identifiers(condition, detection.keys()))
    base.shape = condition_shape(condition, pos, neg)

    try:
        rule = SigmaRule.from_dict(doc)
        if rule.errors:
            base.error = "; ".join(type(e).__name__ for e in rule.errors)
            return base
        parsed = rule.detection.parsed_condition[0].parse()
    except Exception as exc:  # noqa: BLE001 - reported, not swallowed
        base.error = f"{type(exc).__name__}: {exc}"
        return base

    try:
        sets = minsets(parsed)
    except AntichainOverflow as exc:
        base.error = f"AntichainOverflow: {exc}"
        return base
    except Exception as exc:  # noqa: BLE001
        base.error = f"{type(exc).__name__}: {exc}"
        return base

    best = min(sets, key=_sort_key)  # deterministic across runs, see _sort_key
    mods = atom_modifiers(rule)

    # Two different questions, and they were conflated: this counted modifiers over `best`,
    # a single canonical minimal set, which D3a forbids aggregating -- 63.9 % of rules have
    # several equally minimal sets, so any figure taken over one representative is a choice
    # rather than a measurement.
    #
    # `modifiers` is now what its callers already called it: modifiers on the CARRYING
    # atoms, quantified over the full antichain M(r), the same collection cut|F| and the
    # necessary/possible fields range over.
    carrying = set().union(*sets) if sets else set()
    mod_counts: dict[str, int] = {}
    for atom in carrying:
        for m in mods.get(atom, ()):
            mod_counts[m] = mod_counts.get(m, 0) + 1

    # `modifiers_all` is the construct census of §3.2: every atom the rule binds, including
    # those under negation, since a filter written with `|contains` uses the construct just
    # as a selection does. Sourced from the same parser as the measurement, so the paper
    # holds one notion of "what modifiers this rule has" rather than two.
    mod_all: dict[str, int] = {}
    for names in mods.values():
        for m in names:
            mod_all[m] = mod_all.get(m, 0) + 1

    # D3a: field carriage over the FULL subset-minimal antichain -- the same collection
    # cut_fields() ranges over. Restricting it to the minimum-CARDINALITY subset (as an
    # earlier version did) breaks the equivalence "necessary field exists <=> cut|F| = 1":
    # a field can lie in every cheapest set yet be absent from a costlier satisfying path
    # that survives its falsification. That produced 28 spurious counterexamples; over the
    # full antichain the equivalence holds with zero exceptions on the corpus, and is
    # asserted per-rule below.
    minimal = [s for s in sets if len(s) == len(best)]
    fields_per_set = [{f for f, _ in s if f is not None} for s in sets]
    necessary = set.intersection(*fields_per_set) if fields_per_set else set()
    possible = set.union(*fields_per_set) if fields_per_set else set()

    base.min_s = len(best)
    base.n_minsets = len(minimal)
    base.n_antichain = len(sets)
    base.n_positive_atoms = len(positive_atoms(parsed))
    base.escape_set = len(escape_atoms(parsed))
    base.modifiers = mod_counts
    base.modifiers_all = mod_all
    base.min_fields = sorted(f for f, _ in best if f is not None)
    base.necessary_fields = sorted(necessary)
    base.possible_fields = sorted(possible)
    base.cut_f = cut_fields(sets)   # FULL antichain -- see cut_fields docstring

    # Theorem (§3.6): over the full antichain, a necessary field exists iff cut|F| = 1.
    # Both directions are immediate -- a field in every set is a 1-transversal, and a
    # 1-transversal field is in every set -- so any violation means the two quantities have
    # drifted onto different collections again. Checked on every rule, not sampled.
    if base.cut_f is not None:
        assert bool(necessary) == (base.cut_f == 1), (
            f"necessary/cut disagreement in {path}: necessary={sorted(necessary)} "
            f"cut|F|={base.cut_f}"
        )
    return base


def iter_rule_files(root: Path, subdirs: Iterable[str]) -> Iterable[Path]:
    for sub in subdirs:
        yield from sorted((root / sub).rglob("*.yml"))


def analyse_corpus(root: Path, subdirs: Iterable[str]) -> list[RuleResult]:
    results: list[RuleResult] = []
    for p in iter_rule_files(root, subdirs):
        rel = str(p.relative_to(root)).replace("\\", "/")
        try:
            docs = list(yaml.safe_load_all(p.read_text(encoding="utf-8")))
        except Exception as exc:  # noqa: BLE001
            results.append(RuleResult(
                path=rel, rule_id=None, title="", logsource_category=None,
                logsource_product=None, condition="", shape="", n_identifiers=0,
                n_pos_terms=0, n_neg_terms=0, min_s=None, n_minsets=None,
                n_positive_atoms=0, escape_set=0,
                error=f"YAMLError: {type(exc).__name__}",
            ))
            continue
        for doc in docs:
            r = analyse_yaml_doc(doc, rel)
            if r is not None:
                results.append(r)
    return results
