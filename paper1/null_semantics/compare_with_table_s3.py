"""Compare ablation.json (ablation_run.py output) with Table S3 on every single-field deletion."""
import csv, json, sys
rows = json.load(open(sys.argv[1], encoding="utf-8"))
s3 = list(csv.DictReader(open(sys.argv[2], encoding="utf-8")))
got = {}
for r in rows:
    p = r["path"].replace("\\", "/")
    got[(p, "__status__")] = r["status"]
    for f, v in (r.get("single") or {}).items():
        got[(p, f)] = str(v)
same = diff = miss = 0
bad = []
for r in s3:
    if r["status"] != "ok":
        k = (r["path"], "__status__"); ok = got.get(k) == r["status"]
    else:
        k = (r["path"], r["dropped_field"]); ok = got.get(k) == r["fires_after_drop"]
    if k not in got: miss += 1; bad.append((k, r.get("fires_after_drop"), None))
    elif ok: same += 1
    else: diff += 1; bad.append((k, r.get("fires_after_drop"), got[k]))
n_single = sum(len(r.get("single") or {}) for r in rows)
print(f"Table S3 rows {len(s3)}: same {same}, different {diff}, missing {miss}; rerun single deletions {n_single}, statuses {dict((s, sum(1 for r in rows if r['status']==s)) for s in set(r['status'] for r in rows))}")
for b in bad: print(" ", b)
