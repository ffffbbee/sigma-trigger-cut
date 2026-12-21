"""P2b, paired runs: the rule-level table behind the exact McNemar test of E1 against E1+F.

Nothing is re-evaluated. Reads telemetry/results/stage3b_outcomes.csv and checks its E1 / E1+F
columns against the hashed telemetry/results/stage3b_predictions.csv and the test against
stage3b_summary.json. One row per rule, so each of the 205 discordant pairs is one rule.
Writes results/mcnemar_p2b_per_rule.csv (498 rows).

    python mcnemar_p2b.py [--results <folder with the Stage 3b results>] [--out <csv>]
"""
import argparse
import csv
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
_ap = argparse.ArgumentParser()
_ap.add_argument("--results", type=Path, default=HERE / "results")
_ap.add_argument("--out", type=Path, default=HERE / "results" / "mcnemar_p2b_per_rule.csv")
_args = _ap.parse_args()
RES = _args.results
sys.stdout.reconfigure(encoding="utf-8")


def read(name):
    with open(RES / name, encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def is_lost(v):
    return {"lost": True, "1": True, "kept": False, "0": False}[v]


summary = json.loads((RES / "stage3b_summary.json").read_text(encoding="utf-8"))
sha = hashlib.sha256((RES / "stage3b_predictions.csv").read_bytes()).hexdigest()
assert sha == summary["predictions_sha256"], sha

rows = [r for r in read("stage3b_outcomes.csv") if (r["profile"], r["scope"]) == ("P2b", "paired")]
pred = {r["rule_id"]: r for r in read("stage3b_predictions.csv")
        if (r["profile"], r["scope"]) == ("P2b", "paired")}
assert len(rows) == len({r["rule_id"] for r in rows}) == 498
for r in rows:
    p = pred[r["rule_id"]]
    assert is_lost(p["pred_E1"]) == is_lost(r["E1"]), r["rule_id"]
    assert is_lost(p["pred_E1F"]) == is_lost(r["E1F"]), r["rule_id"]
    a, b = (r[k] == r["observed"] for k in ("E1", "E1F"))
    r["pair"] = {(True, True): "both_right", (False, True): "E1_only_wrong",
                 (True, False): "E1F_only_wrong", (False, False): "both_wrong"}[a, b]

n = Counter(r["pair"] for r in rows)
x, y = n["E1_only_wrong"], n["E1F_only_wrong"]
assert y == 0
p_value = min(1.0, 2 / 2 ** (x + y))  # two-sided exact binomial with no pair against E1+F
rec = summary["measures"]["P2b paired"]["mcnemar_E1_vs_E1F"]
assert (x, y, float(f"{p_value:.4g}")) == (rec["E1_only_wrong"], rec["E1F_only_wrong"],
                                          rec["p_exact_two_sided"])
print(dict(n), f"p = {p_value:.4g}")
mech = {k: Counter(r["loss_mechanism"] for r in rows if r["observed"] == "lost" and
                   (k == "all" or r["pair"] == k)) for k in ("E1_only_wrong", "both_wrong", "all")}
print("loss mechanism | E1 only wrong | both wrong | both right | all lost")
for m, t in mech["all"].most_common():
    c, w = mech["E1_only_wrong"][m], mech["both_wrong"][m]
    print(f"{m} | {c} | {w} | {t - c - w} | {t}")
print("cause of the E1 miss, the corrected rules:",
      dict(Counter(r["cause_E1"] for r in rows if r["pair"] == "E1_only_wrong")))

cols = ["rule_id", "path", "logsource", "observed", "E1", "E1F", "pair", "loss_mechanism",
        "cause_E1", "cause_E1F"]
out = _args.out
with open(out, "w", encoding="utf-8", newline="") as fh:
    w = csv.DictWriter(fh, cols, extrasaction="ignore", lineterminator="\n")
    w.writeheader()
    w.writerows(sorted(rows, key=lambda r: (r["pair"], r["path"], r["rule_id"])))
