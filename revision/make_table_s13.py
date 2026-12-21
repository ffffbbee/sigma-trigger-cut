"""Write supplementary/Table_S13.csv: rules whose outcome differs between the two backends.

    python revision/make_table_s13.py

Source: revision/backend21/rules_changed.csv (34 rules with any changed firing). A rule is kept
if its outcome differs between backends 1.2.4 and 2.1.1 under P2, P2b or P3 on the paired sample,
or under P3 on the full pool. Reasons use the wording of Table S12. Checked against the observed
outcomes of both runs: paper1/telemetry/results/stage3b_outcomes.csv (1.2.4) and
revision/backend21/data/analysis_211/stage3b_outcomes.csv (2.1.1). Needs released files only.
Format as the other tables: every field quoted, CRLF, UTF-8 without BOM.
"""
import csv
from collections import Counter
from pathlib import Path

R = Path(__file__).resolve().parent.parent
read = lambda p: list(csv.DictReader(open(R / p, encoding="utf-8", newline="")))
BASES = {"P2_paired": "P2_paired", "P2b_paired": "P2b_paired", "P3_paired": "P3_paired", "P3_all": "P3_full_pool"}
OLD, NEW = "1.2.4", "2.1.1"


def reason(cause):
    for key, text in (("expression depth", "SQLite expression depth limit in the older backend"),
                      ("without parentheses", "negated group written without parentheses in the older backend"),
                      ("unquoted", "unquoted Boolean value in the older backend"),
                      ("wrapping of `NOT`", "negation over a NULL value only")):
        if key in cause:
            return text
    raise ValueError(cause)


rows = []
for r in read("revision/backend21/rules_changed.csv"):
    if all(r[f"{b}_{OLD}"] == r[f"{b}_{NEW}"] for b in BASES):
        continue
    out = {"rule": r["rule"]}
    for b, name in BASES.items():
        for v in (OLD, NEW):
            out[f"{name}_outcome_backend_{v}"] = r[f"{b}_{v}"]
    out["reason_for_the_difference"] = reason(r["cause"])
    rows.append(out)
rows.sort(key=lambda r: r["rule"])
assert len(rows) == len({r["rule"] for r in rows}) == 22

OUTCOMES = {OLD: "paper1/telemetry/results/stage3b_outcomes.csv",
            NEW: "revision/backend21/data/analysis_211/stage3b_outcomes.csv"}
for v, path in OUTCOMES.items():
    seen = {(r["path"], r["profile"], r["scope"]): r["observed"] for r in read(path)}
    scopes = {s for _, _, s in seen}
    full = (scopes - {"paired"}).pop()
    assert scopes == {"paired", full}, scopes
    for r in rows:
        for b, name in BASES.items():
            key = (r["rule"], name.split("_")[0], "paired" if b.endswith("paired") else full)
            assert r[f"{name}_outcome_backend_{v}"] == seen.get(key, "not in pool"), (v, key)

with open(R / "supplementary/Table_S13.csv", "w", encoding="utf-8", newline="") as fh:
    w = csv.DictWriter(fh, list(rows[0]), quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    w.writeheader()
    w.writerows(rows)
print(len(rows), "rules")
print(Counter(r["reason_for_the_difference"] for r in rows))
for name in BASES.values():
    print(name, Counter((r[f"{name}_outcome_backend_{OLD}"], r[f"{name}_outcome_backend_{NEW}"]) for r in rows))
