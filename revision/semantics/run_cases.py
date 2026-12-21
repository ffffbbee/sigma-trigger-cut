"""Run the oracle on the hand cases and compare with cases/expected.json.

Compares every key given in expected.json (families of minimum cuts as sets of sets, reason
codes, suppression fields, min|S|, polarities), not only cardinalities. Exit 1 on any failure.

    python revision/semantics/run_cases.py
"""
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from oracle import analyse_rule, load_rule  # noqa: E402


def norm(k, v):
    if k == "family" and v is not None:
        return sorted(sorted(s) for s in v)
    return v


def main():
    exp = json.loads((HERE / "cases" / "expected.json").read_text(encoding="utf-8"))
    bad = 0
    for name, want in exp.items():
        got = analyse_rule(load_rule(HERE / "cases" / name))
        diffs = {k: (w, got.get(k)) for k, w in want.items() if norm(k, w) != norm(k, got.get(k))}
        status = "pass" if not diffs else "FAIL"
        bad += bool(diffs)
        shown = {k: got[k] for k in ("cut", "family", "reason", "min_s", "suppression_fields",
                                     "positive_fields", "negative_fields")}
        print(f"{status}  {name}  {json.dumps(shown)}" + (f"  expected/got {diffs}" if diffs else ""))
    print(f"{len(exp) - bad} of {len(exp)} cases pass")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
