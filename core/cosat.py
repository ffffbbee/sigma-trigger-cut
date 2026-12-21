"""B1: are minimal satisfying sets realisable by a single event?

minsets() returns sets satisfying the BOOLEAN formula. Two atoms on the same field can
be mutually exclusive as string patterns (Image endswith \a.exe AND Image endswith
\b.exe), in which case no single event satisfies the set and the rule can never fire on
that path. This module measures how often that happens.

Pattern joint-satisfiability, over the four shapes pysigma produces:
  exact  X     literal equality
  prefix X*    startswith
  suffix *X    endswith
  infix  *X*   contains
Anything else -- a regex, an expansion (|windash, |base64offset), an interior `*`, any
`?`, or a non-string value -- is treated as UNKNOWN and excluded rather than guessed at
-- the counts reported are therefore lower bounds on co-satisfiability problems, and the
unknown share is reported alongside.
"""
import csv, itertools, yaml
from collections import Counter
from pathlib import Path
from sigma.rule import SigmaRule
from sigma.types import SpecialChars
from minsupport import _canon, minsets

INCLUDED = ("rules", "rules-emerging-threats", "rules-threat-hunting")


def shape_of(sigma_string):
    """(kind, literal) or None when the pattern is not one of the four simple shapes.

    Non-string value types (regular expressions, numbers, CIDR ranges, field references)
    are undecidable here and return None, which propagates to an 'undecided' verdict
    rather than a guess.
    """
    parts = getattr(sigma_string, "s", None)
    if parts is None:
        return None
    parts = list(parts)
    lead = parts and parts[0] == SpecialChars.WILDCARD_MULTI
    tail = parts and parts[-1] == SpecialChars.WILDCARD_MULTI
    core = parts[1:] if lead else parts
    core = core[:-1] if tail and len(core) else core
    if any(not isinstance(c, str) for c in core):
        return None                      # interior wildcard / single-char wildcard
    lit = "".join(core)
    if lead and tail:
        return ("infix", lit)
    if lead:
        return ("suffix", lit)
    if tail:
        return ("prefix", lit)
    return ("exact", lit)


def compatible(a, b):
    """Can one string satisfy both patterns? None when undecided."""
    sa, sb = shape_of(a), shape_of(b)
    if sa is None or sb is None:
        return None
    ka, la = sa
    kb, lb = sb
    la, lb = la.lower(), lb.lower()
    if ka == "exact" and kb == "exact":
        return la == lb
    if ka == "exact" or kb == "exact":
        lit, (k, l) = (la, sb) if ka == "exact" else (lb, sa)
        l = l.lower()
        return {"prefix": lit.startswith, "suffix": lit.endswith, "infix": lambda x: x in lit}[k](l)
    if ka == "infix" or kb == "infix":
        return True                       # two substrings can always coexist
    if ka == kb == "suffix":
        return la.endswith(lb) or lb.endswith(la)
    if ka == kb == "prefix":
        return la.startswith(lb) or lb.startswith(la)
    return True                           # prefix vs suffix: concatenable


def analyse_set(s, values):
    """Return 'sat', 'unsat' or 'unknown' for one minimal set."""
    by_field = {}
    for f, key in s:
        if f is None:
            continue
        by_field.setdefault(f, []).append(values[(f, key)])
    verdict = "sat"
    for f, vs in by_field.items():
        for x, y in itertools.combinations(vs, 2):
            c = compatible(x, y)
            if c is False:
                return "unsat"
            if c is None:
                verdict = "unknown"
    return verdict


def main():
    import argparse
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("root", nargs="?", default="../sigma-corpus")
    # The verdicts existed only as four totals on stdout: nothing on disk held them,
    # so the table of §5.1 could be compared with itself and with nothing else. One
    # row per rule makes those figures checkable the way every other table is.
    ap.add_argument("--csv", default=str(Path(__file__).resolve().parent / "cosat.csv"),
                    help="per-rule verdicts; the artefact the table is checked against")
    args = ap.parse_args()
    root = Path(args.root).resolve()
    per_rule = Counter()
    never_fires = []
    rows = []
    n = 0
    for sub in INCLUDED:
        for p in sorted((root / sub).rglob("*.yml")):
            try:
                docs = list(yaml.safe_load_all(p.read_text(encoding="utf-8")))
            except Exception:
                continue
            for d in docs:
                if not isinstance(d, dict) or "detection" not in d or "correlation" in d:
                    continue
                try:
                    r = SigmaRule.from_dict(d)
                    if r.errors:
                        continue
                    parsed = r.detection.parsed_condition[0].parse()
                    ms = minsets(parsed)
                except Exception:
                    continue
                values = {}
                def collect(node):
                    from sigma.conditions import ConditionFieldEqualsValueExpression
                    if isinstance(node, ConditionFieldEqualsValueExpression):
                        # Keyed as minsets keys its atoms, by minsupport's canonical value
                        # and not by a `repr` of this module's own: the two are the same
                        # thing only while they are computed by the same function.
                        values[(str(node.field), _canon(node.value))] = node.value
                    for a in getattr(node, "args", []):
                        collect(a)
                collect(parsed)
                n += 1
                rel = str(p.relative_to(root)).replace("\\", "/")
                verdicts = [analyse_set(s, values) for s in ms]
                if all(v == "unsat" for v in verdicts):
                    cls = "never fires"
                    never_fires.append(rel)
                elif any(v == "unsat" for v in verdicts):
                    cls = "some paths unsatisfiable"
                elif any(v == "unknown" for v in verdicts):
                    cls = "undecided (regex/expansion/wildcard)"
                else:
                    cls = "all paths satisfiable"
                per_rule[cls] += 1
                rows.append({
                    "path": rel,
                    "rule_id": d.get("id") or "",
                    "n_minimal_sets": len(ms),
                    "n_unsat": sum(1 for v in verdicts if v == "unsat"),
                    "n_unknown": sum(1 for v in verdicts if v == "unknown"),
                    "n_sat": sum(1 for v in verdicts if v == "sat"),
                    "verdict": cls,
                })
    print(f"rules analysed {n}\n")
    for k, v in per_rule.most_common():
        print(f"  {k:<42} {v:>5}  {v/n:>6.2%}")
    if never_fires:
        print("\nrules whose every minimal path is contradictory:")
        for f in never_fires[:20]:
            print("   ", f)

    out = Path(args.csv)
    with out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["path", "rule_id", "n_minimal_sets",
                                           "n_unsat", "n_unknown", "n_sat", "verdict"])
        w.writeheader()
        w.writerows(rows)
    print(f"\nper-rule verdicts -> {out.name} ({len(rows)} rows)")


if __name__ == "__main__":
    main()
