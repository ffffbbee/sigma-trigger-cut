"""Metamorphic testing of min|S| and cut|F| against `metamorphic_preregistration.md`.

Seven registered operators, each applying one structural edit to a clean corpus rule and
predicting an exact value (O3: a direction, with the value recorded), plus three supplements
written after the first run and labelled as such in the report: O6b, O8 and O8b. Mutation is
composition over the parsed document -- a fresh selector is added to the detection block and
the whole existing condition is wrapped in parentheses before the new term is joined to it,
except in O8 and O8b, which rename one key of an existing selector -- so the edit is safe
for every condition shape. Nothing pattern-matches inside a condition to rewrite it.

Reporting follows the registration: pool size beside N, every deviation named individually,
no averaging.

Usage:  python metamorphic.py [--corpus ../sigma-corpus] [--out metamorphic_results.md]
Exit code 1 if any registered prediction fails.
"""

from __future__ import annotations

import argparse
import copy
import csv
import io
import json
import random
from collections import Counter
import sys
from pathlib import Path

import yaml

from minsupport import _NOF_RE, _strip_parens, analyse_yaml_doc, iter_rule_files

SUBDIRS = ("rules", "rules-emerging-threats", "rules-threat-hunting")
from pins import SEED, SIGMAHQ_COMMIT, METAMORPHIC_N_PER_OPERATOR as N_PER_OP

# Field names that cannot collide with anything in the corpus.
PA, PB, PC, PD = ("MetamorphicProbeA", "MetamorphicProbeB",
                  "MetamorphicProbeC", "MetamorphicProbeD")
PVAL = "metamorphic-probe-value"


# ---------------------------------------------------------------- composition helpers

def _condition(det: dict) -> str:
    c = det.get("condition", "")
    return " or ".join(f"({x})" for x in c) if isinstance(c, list) else c


def compose(doc: dict, selectors: dict, joiner: str, term: str) -> dict:
    """Add selectors and join `term` to the whole existing condition.

    Wrapping the original condition entire is what makes this safe for any shape: no part
    of it is inspected or rewritten, so a negation nested inside a disjunction is no harder
    than `selection and not filter`.
    """
    d = copy.deepcopy(doc)
    det = d["detection"]
    for k, v in selectors.items():
        assert k not in det, f"selector name {k} already present"
        det[k] = v
    det["condition"] = f"({_condition(det)}) {joiner} {term}"
    return d


def fields_of(sel) -> set[str]:
    """Field names bound by one selector, whatever its shape."""
    out: set[str] = set()
    items = sel if isinstance(sel, list) else [sel]
    for it in items:
        if isinstance(it, dict):
            out |= {str(k).split("|")[0] for k in it}
    return out


def first_atom(det: dict) -> tuple[str, object] | None:
    """Some existing (key, scalar value) pair, key kept verbatim so modifiers survive."""
    for name, sel in det.items():
        if name == "condition":
            continue
        items = sel if isinstance(sel, list) else [sel]
        for it in items:
            if isinstance(it, dict):
                for k, v in it.items():
                    if isinstance(v, (str, int, float)):
                        return str(k), v
                    if isinstance(v, list) and v and isinstance(v[0], (str, int, float)):
                        return str(k), v[0]
    return None


# ---------------------------------------------------------------- the operators
# Each returns (mutated_doc, predicate, description) or None when inapplicable.
# `predicate(before, after) -> (ok, detail)`.

def op1(doc, r):
    fields = r.possible_fields
    if not fields:
        return None
    f = fields[0]
    d = compose(doc, {"mm_o1": {f: PVAL}}, "and", "mm_o1")
    return d, lambda b, a: (a.min_s == b.min_s + 1 and a.cut_f == 1,
                            f"min|S| {b.min_s}->{a.min_s}, cut|F| {b.cut_f}->{a.cut_f}")


def op2(doc, r):
    d = compose(doc, {"mm_o2": {PA: PVAL}}, "and", "mm_o2")
    return d, lambda b, a: (a.min_s == b.min_s + 1 and a.cut_f == 1,
                            f"min|S| {b.min_s}->{a.min_s}, cut|F| {b.cut_f}->{a.cut_f}")


def op3(doc, r):
    det = doc["detection"]
    m = _NOF_RE.match(_strip_parens(" ".join(_condition(det).split())))
    if not m or m.group(1).lower() != "all":
        return None
    pattern = m.group(2)
    import fnmatch
    matched = [n for n in det if n != "condition" and fnmatch.fnmatch(n, pattern)]
    if len(matched) < 2:
        return None
    seen: set[str] = set()
    for n in matched:                      # selectors must bind disjoint fields
        f = fields_of(det[n])
        if not f or f & seen:
            return None
        seen |= f
    d = copy.deepcopy(doc)
    d["detection"]["condition"] = f"1 of {pattern}"     # rebuilt from the parse, not substituted
    return d, lambda b, a: (a.min_s < b.min_s and a.cut_f is not None and a.cut_f > b.cut_f,
                            f"min|S| {b.min_s}->{a.min_s}, cut|F| {b.cut_f}->{a.cut_f}")


def op4(doc, r):
    d = compose(doc, {"mm_o4": {PB: PVAL}}, "or", "mm_o4")
    return d, lambda b, a: (a.cut_f == b.cut_f + 1,
                            f"cut|F| {b.cut_f}->{a.cut_f}")


def op5(doc, r):
    d = compose(doc, {"mm_o5": {PC: PVAL, PD: PVAL}}, "and", "not mm_o5")
    return d, lambda b, a: (a.min_s == b.min_s and a.escape_set == b.escape_set + 2,
                            f"min|S| {b.min_s}->{a.min_s}, escape {b.escape_set}->{a.escape_set}")


def op6(doc, r):
    at = first_atom(doc["detection"])
    if at is None:
        return None
    k, v = at
    d = compose(doc, {"mm_o6": {k: v}}, "and", "mm_o6")
    return d, lambda b, a: (a.min_s == b.min_s and a.cut_f == b.cut_f,
                            f"min|S| {b.min_s}->{a.min_s}, cut|F| {b.cut_f}->{a.cut_f}")


def op7(doc, r):
    """Cheap paths carried by f, plus one longer path that survives falsifying f."""
    d = compose(doc, {"mm_o7a": {PA: PVAL}, "mm_o7b": {PB: PVAL}},
                "or", "( mm_o7a and mm_o7b )")
    nec = set(r.necessary_fields)
    return d, lambda b, a: (a.cut_f == 2 and not (nec & set(a.necessary_fields)),
                            f"cut|F| {b.cut_f}->{a.cut_f}, necessary {sorted(nec)}->"
                            f"{a.necessary_fields}")


def op6b(doc, r):
    """O6 with an applicability condition that makes the prediction well-posed.

    Added after the fact, and reported as a supplement rather than as a replacement for O6.
    O6 as registered duplicates any atom found in the detection block, but "duplicate an
    atom" only predicts "both measures unchanged" when the atom is entailed by the formula.
    Two constructions in the corpus break that silently: a disjunctive condition, and a
    selector written as a *list* of maps, which is itself a disjunction even when the
    condition names a single identifier. In both, the chosen atom belongs to one branch, and
    conjoining it makes its field necessary and collapses cut|F| to 1 — correct behaviour of
    the measure, and the M versus M* distinction of §2.5 showing through.

    The exact condition for entailment is imposed here: the condition must reference exactly
    one selector, that selector must be a map rather than a list, and each of its values must
    be a scalar rather than a list of alternatives. Then the formula is a conjunction of
    atoms and every atom is entailed.
    """
    det = doc["detection"]
    cond = _strip_parens(" ".join(_condition(det).split()))
    sel = det.get(cond)
    if not isinstance(sel, dict) or not sel:
        return None
    if any(not isinstance(v, (str, int, float)) for v in sel.values()):
        return None
    k, v = next(iter(sel.items()))
    d = compose(doc, {"mm_o6b": {str(k): v}}, "and", "mm_o6b")
    return d, lambda b, a: (a.min_s == b.min_s and a.cut_f == b.cut_f,
                            f"min|S| {b.min_s}->{a.min_s}, cut|F| {b.cut_f}->{a.cut_f}")


def op8(doc, r):
    """Flip one list-valued field of the positive selector from its default OR to `|all`.

    Registered post-hoc, in the addendum to `metamorphic_preregistration.md`, and reported
    as a supplement to the seven rather than as one of them. The seven perturb the four
    recursive clauses that define min|S| plus the M/M* quantifier; this one perturbs a value
    modifier, which changes what an atom means rather than how the tree is shaped. `|all` is
    the modifier that also changes the antichain, so it alone admits a prediction of the
    registered kind.

    Unlike O1-O7 the edit renames a key of an existing selector instead of adding a fresh
    one, so this is the only operator that touches the original detection block. It still
    composes over the document as data, and no regular expression rewrites a condition.

    Applicability is imposed, not assumed (the addendum states why): the positive part of
    the condition must be a single map selector, the field's value a list of at least two
    scalars, and its modifier chain must contain `contains` and not `all` -- several
    `contains` patterns can hold of one string, whereas several exact, prefix or suffix
    patterns on one field generally cannot, and flipping those would manufacture a dead path
    rather than test the measure.
    """
    det = doc["detection"]
    cond = _strip_parens(" ".join(_condition(det).split()))
    name = cond.split()[0] if cond else ""
    sel = det.get(name)
    if not isinstance(sel, dict):
        return None
    for key, val in sel.items():
        mods = str(key).split("|")[1:]
        if "contains" not in mods or "all" in mods:
            continue
        if not isinstance(val, list) or len(val) < 2:
            continue
        if any(not isinstance(v, (str, int, float)) for v in val):
            continue
        k = len(val)
        d = copy.deepcopy(doc)
        # Rebuild the map in order, renaming the one key: the document is data here, so the
        # rest of the selector is carried across untouched.
        d["detection"][name] = {(f"{kk}|all" if kk == key else kk): vv
                                for kk, vv in d["detection"][name].items()}
        return d, lambda b, a, k=k: (
            a.min_s == b.min_s + k - 1 and a.cut_f == b.cut_f,
            f"min|S| {b.min_s}->{a.min_s} (k={k}), cut|F| {b.cut_f}->{a.cut_f}")
    return None


def op8b(doc, r):
    """O8 with the key collision excluded by construction (see the addendum).

    A selector may bind one field under two keys that differ only in their modifier chain
    -- `CommandLine|contains|all` beside `CommandLine|contains` is an idiom in this corpus.
    Renaming the second to `...|contains|all` then collides with the first and the map keeps
    one of them, so the edit deletes a group of atoms rather than conjoining a list. That is
    a defect of the mutation, not of the measure, and it is what O8's two departures are.
    The one added condition is that the renamed key must not already be present.
    """
    det = doc["detection"]
    cond = _strip_parens(" ".join(_condition(det).split()))
    name = cond.split()[0] if cond else ""
    sel = det.get(name)
    if not isinstance(sel, dict):
        return None
    for key, val in sel.items():
        mods = str(key).split("|")[1:]
        if "contains" not in mods or "all" in mods:
            continue
        if not isinstance(val, list) or len(val) < 2:
            continue
        if any(not isinstance(v, (str, int, float)) for v in val):
            continue
        if f"{key}|all" in sel:                      # the collision O8 fell to
            continue
        k = len(val)
        d = copy.deepcopy(doc)
        d["detection"][name] = {(f"{kk}|all" if kk == key else kk): vv
                                for kk, vv in d["detection"][name].items()}
        return d, lambda b, a, k=k: (
            a.min_s == b.min_s + k - 1 and a.cut_f == b.cut_f,
            f"min|S| {b.min_s}->{a.min_s} (k={k}), cut|F| {b.cut_f}->{a.cut_f}")
    return None


OPERATORS = [
    ("O1", "conjunct on an already-bound field", "min|S| +1; cut|F| = 1", op1,
     lambda r: bool(r.possible_fields) and r.cut_f is not None),
    ("O2", "conjunct on a disjoint field", "min|S| +1; cut|F| = 1", op2,
     lambda r: r.cut_f is not None and r.min_s is not None),
    ("O3", "`all of S*` to `1 of S*`, disjoint selectors", "min|S| down; cut|F| up", op3,
     lambda r: r.shape == "all of S*" and r.cut_f is not None),
    ("O4", "disjoin a branch on a disjoint field", "cut|F| = before + 1", op4,
     lambda r: r.cut_f == 1),
    ("O5", "add a 2-atom filter under negation", "min|S| unchanged; escape +2", op5,
     lambda r: r.min_s is not None),
    ("O6", "duplicate an existing atom", "both unchanged", op6,
     lambda r: r.n_positive_atoms > 0 and r.cut_f is not None),
    ("O7", "graft an M/M* shape", "cut|F| = 2; f no longer necessary", op7,
     lambda r: r.cut_f == 1 and r.min_s == 1 and bool(r.necessary_fields)),
    ("O6b", "duplicate an entailed atom (supplement to O6)", "both unchanged", op6b,
     lambda r: r.shape == "S" and r.n_positive_atoms > 0 and r.cut_f is not None),
    ("O8", "flip a list-valued field to `|all` (post-hoc supplement)",
     "min|S| +(k-1); cut|F| unchanged", op8,
     lambda r: r.shape in ("S", "S and not F") and r.min_s is not None
     and r.cut_f is not None),
    ("O8b", "flip a list-valued field to `|all`, no key collision (supplement to O8)",
     "min|S| +(k-1); cut|F| unchanged", op8b,
     lambda r: r.shape in ("S", "S and not F") and r.min_s is not None
     and r.cut_f is not None),
]


def o3_accounting(docs: dict, base: dict) -> list[str]:
    """Why O3's pool is half the rules of its shape, and what the excluded half shows.

    O3 requires the quantified selectors to bind disjoint fields. That is not a convenience:
    where they share an attribute, rewriting `all of` as `1 of` lowers min|S| while cut|F|
    stays at 1, because the shared attribute remains necessary. The excluded rules are
    therefore the measured form of the qualifier in Box 1 (iv) -- disjunction buys resistance only
    over disjoint attributes -- so the accounting belongs in the output, not in a footnote.
    """
    import fnmatch
    reasons: Counter[str] = Counter()
    shared: list[str] = []
    for rel, r in sorted(base.items()):
        if r.shape != "all of S*" or r.cut_f is None:
            continue
        det = docs[rel]["detection"]
        m = _NOF_RE.match(_strip_parens(" ".join(_condition(det).split())))
        if not m or m.group(1).lower() != "all":
            reasons["condition is not a bare `all of`"] += 1
            continue
        matched = [n for n in det if n != "condition" and fnmatch.fnmatch(n, m.group(2))]
        if len(matched) < 2:
            reasons["pattern matches fewer than two selectors"] += 1
            continue
        seen, why = set(), None
        for n in matched:
            f = fields_of(det[n])
            if not f:
                why = "a selector binds no field (keywords)"
                break
            if f & seen:
                why = "selectors share a field"
                shared.append(rel)
                break
            seen |= f
        reasons[why or "applicable"] += 1

    out = ["", "## O3 pool accounting", "",
           "The operator needs the quantified selectors to bind disjoint fields.", ""]
    total = sum(reasons.values())
    for k, v in reasons.most_common():
        out.append(f"- {v} — {k}")
    out.append(f"- **{total} rules of shape `all of S*` in total**")
    # Three cases picked by file order would not establish anything, so mutate all of the
    # shared-field rules and report the distribution of outcomes.
    kept, gained, lower, undet, examples = 0, 0, 0, 0, []
    for rel in shared:
        det = docs[rel]["detection"]
        m = _NOF_RE.match(_strip_parens(" ".join(_condition(det).split())))
        mut = copy.deepcopy(docs[rel])
        mut["detection"]["condition"] = f"1 of {m.group(2)}"
        try:
            a = analyse_yaml_doc(mut, rel)
        except Exception:
            undet += 1
            continue
        if a is None or a.error or a.cut_f is None:
            undet += 1
            continue
        b = base[rel]
        if a.cut_f == 1:
            kept += 1
            if len(examples) < 3 and a.min_s < b.min_s and a.necessary_fields:
                examples.append((rel, a.necessary_fields[0], b, a))
        elif a.cut_f > (b.cut_f or 1):
            gained += 1
        else:
            lower += 1

    out += ["", f"Rewriting all {len(shared)} of the shared-attribute rules as `1 of` anyway:",
            "",
            f"- {kept} still fall to a single attribute — the shared attribute stays necessary, "
            f"so the disjunction buys no resistance",
            f"- {gained} do gain resistance, their blocks sharing an attribute that is not "
            f"present in every branch",
            f"- {lower} end with a cut no larger than before",
            f"- {undet} leave the transversal budget or fail to analyse"]
    if examples:
        out += ["", "| rule | attribute still necessary | min\\|S\\| | cut\\|F\\| |",
                "|---|---|---:|---:|"]
        for rel, fld, b, a in examples:
            out.append(f"| `{rel.split('/')[-1]}` | `{fld}` | {b.min_s} -> {a.min_s} | "
                       f"{b.cut_f} -> {a.cut_f} |")
    out += ["", "Sharing an attribute is therefore not sufficient on its own. What decides "
                "the outcome is whether the shared attribute lies on every satisfying path: "
                "where it does the rule still falls to one edit, where the sharing is only "
                "partial the disjunction buys real resistance."]
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", default="../sigma-corpus")
    ap.add_argument("--results", default="results.csv")
    ap.add_argument("--out", default="metamorphic_results.md")
    ap.add_argument("--sample", default=str(Path(__file__).resolve().parent
                                            / "metamorphic_sample.json"),
                    help="the pinned sample: the rules each operator is applied to")
    ap.add_argument("--redraw", action="store_true",
                    help="draw the sample again from the seed and rewrite the pin: a "
                         "deliberate act, like run_core.py --pin")
    args = ap.parse_args()

    # The sample is pinned. The registration fixes the pool of each operator by a predicate
    # and the draw by a seed, but a draw from a pool is a function of the pool: when eight
    # rules entered three pools because their cut became determinate, a different 25 came
    # out of one of them, and a deviation left the report and two arrived without anyone
    # deciding it. Predictions registered before the run mean little if the rules they are
    # tested on can change afterwards. So the rules drawn are an artefact: read from the pin
    # when it exists, drawn and written only on --redraw or when there is no pin yet.
    sample_path = Path(args.sample)
    pinned = None
    if sample_path.exists() and not args.redraw:
        pinned = json.loads(sample_path.read_text(encoding="utf-8"))["operators"]
    drawn: dict[str, list[str]] = {}
    drifted: list[str] = []

    root = Path(args.corpus)
    csv_rows = {r["path"]: r for r in csv.DictReader(io.open(args.results, encoding="utf-8"))}

    # Load every rule document, and keep only those whose baseline reproduces results.csv.
    # Mutating a rule we cannot reproduce would confound the operator with the loader.
    docs: dict[str, dict] = {}
    base: dict[str, object] = {}
    skipped_unreproduced = 0
    for p in iter_rule_files(root, SUBDIRS):
        rel = p.relative_to(root).as_posix()
        row = csv_rows.get(rel)
        if row is None or row["error"]:
            continue
        try:
            doc = next((d for d in yaml.safe_load_all(p.read_text(encoding="utf-8"))
                        if isinstance(d, dict) and "detection" in d), None)
            if doc is None:
                continue
            res = analyse_yaml_doc(doc, rel)
        except Exception:
            continue
        if res is None or res.error or str(res.min_s) != row["min_s"] \
                or (str(res.cut_f) if res.cut_f is not None else "") != row["cut_f"]:
            skipped_unreproduced += 1
            continue
        docs[rel] = doc
        base[rel] = res

    # The corpus root is recorded relative to the repository, never as it was typed. An
    # absolute path in a released artefact makes that artefact machine-specific: the same
    # run on another machine produces a different file, and the digest in the manifest
    # stops meaning what it is supposed to mean.
    _root = Path(__file__).resolve().parent.parent
    try:
        _corpus_shown = Path(args.corpus).resolve().relative_to(_root).as_posix()
    except ValueError:
        _corpus_shown = Path(args.corpus).as_posix()

    A = ["# Metamorphic testing of min|S| and cut|F|", "",
         f"Registered in `metamorphic_preregistration.md` before the run. Corpus root "
         f"`{_corpus_shown}`, seed {SEED}, N = {N_PER_OP} per operator or the whole pool "
         f"where smaller.", "",
         f"Baseline reproduced for {len(docs)} rules; {skipped_unreproduced} excluded "
         f"because the reloaded document did not reproduce `results.csv` exactly.", "",
         "| Operator | Edit | Prediction | Pool | N | Holds |",
         "|---|---|---|---:|---:|---:|"]
    deviations: list[str] = []
    per_rule: list[dict] = []
    failed = False

    for oid, edit, pred_text, fn, eligible in OPERATORS:
        # The registration defines the pool as the rules the edit can be applied to at all,
        # so eligibility by metadata is not enough: O3 additionally needs its quantified
        # selectors to bind disjoint fields, which is only knowable from the document.
        pool = sorted(p for p, r in base.items()
                      if eligible(r) and fn(docs[p], r) is not None)
        rng = random.Random(SEED)
        if oid == "O2":
            # Registered stratification: the sharper stratum is the rules that do NOT
            # already fall to one attribute, where the prediction is that one added
            # conjunct collapses cut|F| to 1.
            lo = sorted(p for p in pool if base[p].cut_f == 1)
            hi = sorted(p for p in pool if base[p].cut_f is not None and base[p].cut_f >= 2)
            k = min(len(hi), N_PER_OP // 2)
            sample = (random.Random(SEED).sample(hi, k)
                      + random.Random(SEED + 1).sample(lo, min(len(lo), N_PER_OP - k)))
        else:
            sample = rng.sample(pool, min(len(pool), N_PER_OP))
        if pinned is not None:
            # What the seed would draw today is computed above only to say whether the pool
            # has moved; the rules actually tested are the pinned ones.
            if oid not in pinned:
                sys.exit(f"{sample_path.name} pins no sample for {oid}: an operator was "
                         f"added after the pin. Decide it with --redraw.")
            gone = sorted(set(pinned[oid]) - set(pool))
            if gone:
                sys.exit(f"{oid}: {len(gone)} pinned rule(s) are no longer in the operator's "
                         f"pool, so the edit cannot be applied to them as registered:\n  "
                         + "\n  ".join(gone)
                         + "\nThe pin is not replaced silently. Decide it with --redraw.")
            if sorted(sample) != sorted(pinned[oid]):
                drifted.append(oid)
            sample = list(pinned[oid])
        drawn[oid] = sorted(sample)

        held = tried = 0
        for rel in sorted(sample):
            built = fn(docs[rel], base[rel])
            if built is None:
                continue
            mdoc, predicate = built
            try:
                after = analyse_yaml_doc(mdoc, rel)
            except Exception as exc:                      # an assertion inside the measure
                tried += 1
                deviations.append(f"- **{oid}** `{rel}` — measurement raised "
                                  f"`{type(exc).__name__}: {exc}`")
                continue
            tried += 1
            if after is None or after.error:
                deviations.append(f"- **{oid}** `{rel}` — mutated rule did not analyse: "
                                  f"{after.error if after else 'no result'}")
                continue
            ok, detail = predicate(base[rel], after)
            per_rule.append({"operator": oid, "path": rel, "holds": int(bool(ok)),
                             "detail": detail,
                             "min_s_before": base[rel].min_s, "min_s_after": after.min_s,
                             "cut_f_before": base[rel].cut_f, "cut_f_after": after.cut_f,
                             "escape_before": base[rel].escape_set,
                             "escape_after": after.escape_set})
            if ok:
                held += 1
            else:
                deviations.append(f"- **{oid}** `{rel}` — {detail}")
        if held != tried:
            failed = True
        A.append(f"| {oid} | {edit} | {pred_text} | {len(pool)} | {tried} | "
                 f"{'**' if held != tried else ''}{held} / {tried}"
                 f"{'**' if held != tried else ''} |")

    A += ["", "## Deviations", ""]
    A += deviations if deviations else ["None. Every sampled rule matched its registered "
                                        "prediction exactly."]
    A += ["", "No figure is averaged across operators: the predictions are deterministic, "
              "so a mean would not summarise them (see the registration)."]
    A += o3_accounting(docs, base)

    if pinned is None:
        sample_path.write_text(json.dumps(
            {"what": "the rules each metamorphic operator is applied to, as drawn; read by "
                     "metamorphic.py instead of drawing again",
             "seed": SEED, "n_per_operator": N_PER_OP, "corpus_commit": SIGMAHQ_COMMIT,
             "operators": drawn}, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    A += ["", f"The rules tested are the sample pinned in `{sample_path.name}`"
              + (" (written by this run)." if pinned is None else ".")]
    if drifted:
        A += [f"A fresh draw from seed {SEED} would now give other rules for "
              f"{', '.join(drifted)}: the pool has changed since the pin. The pinned rules "
              f"are the ones tested."]

    # One row per mutation, so any single case can be checked rather than the totals
    # trusted. The report is the summary; this file is the evidence under it.
    per_rule_path = Path(args.out).with_name(Path(args.out).stem + "_per_rule.csv")
    if per_rule:
        with open(per_rule_path, "w", encoding="utf-8", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(per_rule[0].keys()))
            w.writeheader()
            w.writerows(per_rule)
        A += ["", f"Per-mutation results, one row each: `{per_rule_path.name}` "
                  f"({len(per_rule)} rows)."]

    out = "\n".join(A) + "\n"
    Path(args.out).write_text(out, encoding="utf-8")
    # The console codepage is not always UTF-8; the report file is authoritative.
    sys.stdout.reconfigure(errors="replace")
    print(out)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
