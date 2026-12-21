"""Stage 1, D3: the format of every log in variant E that the dataset .yml files do not describe.

For those files the metadata gives no sourcetype, and a probe of the five smallest Security
files found four in Splunk's classic text WinEventLog format,
where the original field names are gone, and one in XML. This script reads the first 512
bytes of each such file with an HTTP Range request and classifies it. It never reads more
than 512 bytes of a response, so a server that ignored the Range header would still not
cause a download. Writes telemetry/results/stage1_D3_probe.json.

    python paper1/telemetry/stage1_d3_probe.py      # after stage1_d3_estimate.py
"""

from __future__ import annotations

import collections
import json
import re
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import paths  # noqa: E402  (the folders, from the command line)
EST = paths.RES / "stage1_D3_estimate.json"
OUT = paths.RES / "stage1_D3_probe.json"
COMMIT = "c8af10d015d392fca97f9eb65181e9f06bc18e40"
URL = "https://media.githubusercontent.com/media/splunk/attack_data/{c}/{p}"
E = "E_with_unlisted_security_system_all_sysmon_powershell_le_5MB"
N = 512


def classify(head: bytes) -> str:
    t = head.decode("utf-8", "replace").lstrip("﻿ \t\r\n")
    if t.startswith("<Event"):
        return "XmlWinEventLog (XML <Event>)"
    if re.match(r"\d{2}/\d{2}/\d{4} \d{1,2}:\d{2}:\d{2} [AP]M\s*\n?\s*LogName=", t) \
            or t.startswith("LogName="):
        return "WinEventLog (classic text)"
    if t.startswith("{"):
        return "JSON"
    if not t:
        return "empty"
    return "other"


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    est = json.loads(EST.read_text(encoding="utf-8"))
    files = est["candidate_files"][E]
    # Sizes and channels of the unlisted files, recomputed as stage1_d3_estimate.py does.
    sys.path.insert(0, str(Path(__file__).parent))
    import stage1_d3_estimate as de
    rows = [ln.split(None, 4) for ln in de.git("ls-tree", "-r", "-l", COMMIT, "--",
                                                "datasets").decode().splitlines()]
    blobs = [(r[2], r[4]) for r in rows if r[1] == "blob"]
    size = {}
    for (_s, p), body in zip(blobs, de.batch([b for b, _ in blobs])):
        m = re.search(rb"^size (\d+)$", body, re.M) if body.startswith(
            b"version https://git-lfs") else None
        if m:
            size[p] = int(m.group(1))
    listed = set()
    for k, v in est["candidate_files"].items():
        if not k.startswith("E"):
            listed |= set(v)
    # Only the files of E not described by any .yml: what the variants A-D could list is
    # exactly the set of .yml-described XmlWinEventLog files, so "not in any of them" plus a
    # channel word in the name is the unlisted set of E.
    unlisted = []
    for p in files:
        n = p.rsplit("/", 1)[-1].lower()
        if p in listed:
            continue
        ch = next((c for c in ("sysmon", "security", "powershell", "system") if c in n), None)
        unlisted.append((p, ch))
    res, by = [], collections.defaultdict(lambda: collections.Counter())
    for i, (p, ch) in enumerate(sorted(unlisted), 1):
        req = urllib.request.Request(URL.format(c=COMMIT, p=p),
                                     headers={"Range": f"bytes=0-{N - 1}",
                                              "User-Agent": "research-dataset-inventory"})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                status, head = r.status, r.read(N)
            fmt = classify(head)
        except Exception as e:                                   # noqa: BLE001
            status, fmt = None, f"error: {type(e).__name__}: {e}"[:100]
        res.append({"path": p, "channel_by_name": ch, "size": size.get(p), "http": status,
                    "format": fmt})
        by[(ch, fmt)]["files"] += 1
        by[(ch, fmt)]["bytes"] += size.get(p) or 0
        if i % 50 == 0:
            print(f"  {i}/{len(unlisted)}")
    summary = [{"channel_by_name": c, "format": f, "files": v["files"],
                "MB": round(v["bytes"] / 1e6, 1)} for (c, f), v in sorted(
                    by.items(), key=lambda x: (str(x[0][0]), -x[1]["bytes"]))]
    # Variants restricted to logs that keep the original field names: every .yml-described
    # XmlWinEventLog file, plus the unlisted files this probe found to be XML. Non-Sysmon
    # channels whole, Sysmon up to a per-file cap.
    fmt_of = {r["path"]: r["format"] for r in res}
    named = [dict(f, listed=True) for f in est["xml_files"]] + [
        dict(f, listed=False) for f in est["unlisted_files"]
        if fmt_of.get(f["path"], "").startswith("XmlWinEventLog")]
    SYS = "Microsoft-Windows-Sysmon/Operational"
    variants = {}
    for cap in (5e6, 10e6, 15e6, 20e6):
        v = [f for f in named if SYS not in f["source"] or f["size"] <= cap]
        by_ch = collections.Counter()
        for f in v:
            ch = next((c for c in ("Sysmon", "Security", "PowerShell", "System")
                       if c in f["source"]), "other")
            by_ch[ch] += f["size"]
        variants[f"named_only_sysmon_le_{int(cap / 1e6)}MB"] = {
            "files": len(v), "GB": round(sum(f["size"] for f in v) / 1e9, 2),
            "MB_by_channel": {k: round(b / 1e6, 1) for k, b in by_ch.most_common()}}
    OUT.write_text(json.dumps({"commit": COMMIT, "bytes_read_per_file": N,
                               "variants_original_names_only": variants,
                               "files": len(res), "http_status": dict(collections.Counter(
                                   r["http"] for r in res)),
                               "summary": summary, "per_file": res},
                              ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"{len(res)} files probed; HTTP {dict(collections.Counter(r['http'] for r in res))}")
    for k, v in variants.items():
        print(f"  {k}: {v['files']} files, {v['GB']} GB, {v['MB_by_channel']}")
    for s in summary:
        print(f"  {str(s['channel_by_name']):10s} {s['format']:32s} {s['files']:>4d} files "
              f"{s['MB']:>8.1f} MB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
