"""Stage 3 / 3b analysis of the 2.1.1 firings, with the published analysis code.

The code of stage3_analyse.py and stage3b_event_prediction.py is imported unchanged. What is replaced, in
memory only: the firings and queries, the output directory, the pipeline probes (taken from the 2.x stack,
run_info.json), and sqlite3.connect (read-only). Paper 1's measures (minimal paths, cuts) come from pySigma 1.5.0.

    python revision/backend21/analyse.py 124 --data DIR --results DIR --corpus DIR   # control: must equal the release
    python revision/backend21/analyse.py 211 --data DIR --results DIR --corpus DIR

Environment: that of Stages 1-3 in paper1/telemetry/README.md (pySigma 1.5.0). Reads what run_211.py wrote to the --results folder and writes
analysis_124/ or analysis_211/ there. p1_firings.csv and comparison.json name events and are not released.
"""
import csv
import json
import pickle
import sqlite3
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "paper1" / "telemetry"))
import paths  # noqa: E402  (the folders, from the command line)
sys.stdout.reconfigure(encoding="utf-8")
csv.field_size_limit(10 ** 9)
_connect = sqlite3.connect


def ro(path, *a, **k):
    if "stage3" in str(path) and not str(path).startswith("file:"):
        return _connect(f"file:{Path(path).as_posix()}?mode=ro", uri=True)
    return _connect(path, *a, **k)


sqlite3.connect = ro
import stage3_analyse as A  # noqa: E402
import stage3b_event_prediction as S  # noqa: E402

which = sys.argv[1]
DATA = paths.RES
NEW = DATA / f"analysis_{which}"
NEW.mkdir(exist_ok=True)
if which == "211":
    info = json.loads((DATA / "run_info.json").read_text(encoding="utf-8"))
    rules = json.loads((DATA / "rules_211.json").read_text(encoding="utf-8"))
    firings = {}
    for r in csv.DictReader(open(DATA / "raw_firings_211.csv", encoding="utf-8")):
        firings.setdefault(r["rule_id"], {}).setdefault(r["conversion"], {}).setdefault(r["dataset"], {}) \
            .setdefault(r["table_kind"], []).extend(map(int, r["event_ids"].split()))
    S.probe_types = lambda c, s, conv: [tuple(x) for x in info["probe_types"][f"{c}|{s or ''}|{conv}"]]

    def column_211(c, conv, f):
        assert conv == "audit"
        return info["audit_columns"][f"{c}|{f}"]
    S.probe_field = column_211
else:
    rules = json.loads((A.OUT / "rules.json").read_text(encoding="utf-8"))
    with open(A.OUT / "firings.pkl", "rb") as fh:
        firings = pickle.load(fh)


class Data(A.Data):
    def __init__(self):
        super().__init__()
        self.rules = {r["id"]: r for r in rules}
        self.firings = firings


# ---- pool under P1, as rule_operability.csv
D = Data()
pool = sorted(i for i, r in D.rules.items() if r["status"] == "evaluated"
              and any(D.fire(i, ds, "P1") for ds in A.DATASETS))
S3REAL, RESREAL = S.S3, S.RES
counts = {}
with open(NEW / "p1_firings.csv", "w", encoding="utf-8", newline="") as fh, \
        open(NEW / "rule_operability.csv", "w", encoding="utf-8", newline="") as fo:
    w, o = csv.writer(fh, lineterminator="\n"), csv.writer(fo, lineterminator="\n")
    w.writerow(["rule_id", "event", "paired"])
    o.writerow(["rule_id", "path", "events_P1", "events_P1_paired"])
    # published row order, then the rules new to the pool by path (the prediction files keep this order)
    for i in sorted(pool, key=lambda x: D.rules[x]["path"]):
        n = m = 0
        for ds in A.DATASETS:
            for r in sorted(D.fire(i, ds, "P1")):
                p = ds != "D1" and D.in_scope(ds, "paired", r)
                w.writerow([i, f"{ds}:{r}", int(p)])
                n, m = n + 1, m + p
        o.writerow([i, D.rules[i]["path"], n, m])
(NEW / "rules.json").write_text(json.dumps(rules, ensure_ascii=False), encoding="utf-8")

# ---- types, predictions (hashed before outcomes are read), outcomes
S.OUT = S.RES = S.S3 = NEW
for name in ("F_PROFILE_TYPES", "F_RULE_TYPES", "F_PRED", "F_OUTCOMES", "F_SUMMARY"):
    setattr(S, name, NEW / getattr(S, name).name)
S.F_PRED_SHA = NEW / "predictions.sha256"
S.step_types()
S.step_predict()
S.S3 = S3REAL
A.Data = Data
S.check_stage4 = lambda: "not part of this run"
S.step_evaluate()

# ---- firing-level comparison and per-rule counts
out, per = {}, defaultdict(dict)
for prof, sc in S.CASES:
    c = A.compare(D, pool, prof, "P1", sc)
    out[f"{prof} {sc}"] = A.strip(c)
    for i, v in c["_per_rule"].items():
        per[i][f"{prof} {sc}"] = v
fs = {i: A.rule_fieldsets(D.rules[i]["path"]) for i in pool}
cuts = {i: A.min_cuts(fs[i], int(D.p1[i]["cut_f"])) if D.p1[i]["cut_f"] not in ("", "0") else [] for i in pool}
p = A.prediction(D, pool, "P2b", "P1", "paired", cuts)
p["disagreements"] = A.summarise_disagreements(p["disagreements"])
out["prediction P2b paired, firing level"] = p
out["null_negation_guarded"] = D.nn_guarded
out["pool"], out["pool_firings"] = len(pool), sum(len(D.fire(i, ds, "P1")) for i in pool for ds in A.DATASETS)
(NEW / "comparison.json").write_text(json.dumps({"summary": out, "per_rule": per}, indent=1, ensure_ascii=False,
                                                default=str), encoding="utf-8")
(NEW / "rules.json").unlink()
print("pool", out["pool"], out["pool_firings"], "guarded", D.nn_guarded)
