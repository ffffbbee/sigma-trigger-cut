"""Restricted run: the resistant population only (cut|F| >= 2), from results.csv."""
from __future__ import annotations
import argparse
import csv
import sys
from pathlib import Path
import yaml
from sigma.rule import SigmaRule
# The measure lives in core/: this analysis belongs to the paper, the parser and the
# two measures belong to both. Importing it by path rather than through PYTHONPATH
# keeps the script runnable on its own, which is what REPRODUCE.md tells a reader to do.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "core"))
from minsupport import minsets, cut_fields, escape_atoms, positive_atoms
from filter_cut import suppression_sets, field_cost, Overflow

ap = argparse.ArgumentParser(description=__doc__)
ap.add_argument("--corpus", default="../corpus/sigma-corpus")
# The measurement is core's single output; this analysis is the paper's. A bare
# "results.csv" read whatever sat in the working directory, which is how a pipeline
# starts depending on where the command was typed.
ap.add_argument("--results", default=str(Path(__file__).resolve().parent.parent / "core" / "results.csv"))
args = ap.parse_args()
root = Path(args.corpus)
want = []
for r in csv.DictReader(open(args.results, encoding="utf-8")):
    if r["error"]:
        continue
    v = r["cut_f"]
    if v not in ("", "n/a", None) and int(v) >= 2:
        want.append(r)
print(f"resistant population: {len(want)} rules", flush=True)

out = []
for r in want:
    p = root / r["path"]
    doc = next(d for d in yaml.safe_load_all(p.read_text(encoding="utf-8"))
               if isinstance(d, dict) and "detection" in d)
    rule = SigmaRule.from_dict(doc)
    parsed = rule.detection.parsed_condition[0].parse()
    sets = minsets(parsed)
    esc, pos = escape_atoms(parsed), positive_atoms(parsed)
    rec = dict(path=r["path"], shape=r["shape"], logsource=r["logsource_category"],
               min_s=r["min_s"], cut_f=cut_fields(sets), escape_set=len(esc),
               collisions=len(esc & pos), filter_cut="", keyword_only="",
               n_suppression_sets="", error="")
    assert rec["cut_f"] == int(r["cut_f"]), (r["path"], rec["cut_f"], r["cut_f"])
    if esc:
        try:
            sup = suppression_sets(parsed, False, pos, want_false=True)
            c, kw = field_cost(sup)
            rec.update(filter_cut=("" if c is None else c), keyword_only=kw,
                       n_suppression_sets=len(sup))
        except Overflow as exc:
            rec["error"] = f"Overflow: {exc}"
    out.append(rec)

# Named for the population, not for its size: the stratum was 211 rules and became 219
# when cut|F| was made exact, and a count in a file name is a rename waiting to happen.
with open(Path(__file__).resolve().parent / "filter_cut_resistant.csv", "w", newline="",
          encoding="utf-8") as fh:
    w = csv.DictWriter(fh, fieldnames=list(out[0].keys()))
    w.writeheader(); w.writerows(out)
print(f"wrote filter_cut_resistant.csv ({len(out)} rows)")
