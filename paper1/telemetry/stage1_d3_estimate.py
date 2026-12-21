"""Stage 1, D3 (Splunk attack_data): size the dataset without downloading it.

The data files are Git LFS objects. A clone made with GIT_LFS_SKIP_SMUDGE=1 holds only
their pointers, and each pointer states the object's size. This script reads the pointers
and the dataset .yml files from the tree of the pinned commit (no checkout needed) and
sizes the candidate subsets. It downloads nothing.

    GIT_LFS_SKIP_SMUDGE=1 git clone --no-checkout https://github.com/splunk/attack_data.git \
        data/external/D3/repo
    python paper1/telemetry/stage1_d3_estimate.py
"""

from __future__ import annotations

import collections
import json
import re
import subprocess
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import paths  # noqa: E402  (the folders, from the command line)
REPO = paths.EXT / "D3" / "repo"
COMMIT = "c8af10d015d392fca97f9eb65181e9f06bc18e40"
OUT = paths.RES / "stage1_D3_estimate.json"
CORE = ("XmlWinEventLog:Security", "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational",
        "XmlWinEventLog:System", "XmlWinEventLog:Microsoft-Windows-PowerShell/Operational",
        "XmlWinEventLog:Windows PowerShell")


def git(*a, inp: bytes | None = None) -> bytes:
    return subprocess.run(["git", "-C", str(REPO), *a], input=inp, capture_output=True,
                          check=True).stdout


def batch(ids: list[str]) -> list[bytes]:
    out = git("cat-file", "--batch", inp=("\n".join(ids) + "\n").encode())
    res, pos = [], 0
    for _ in ids:
        nl = out.index(b"\n", pos)
        size = int(out[pos:nl].split()[2])
        res.append(out[nl + 1:nl + 1 + size])
        pos = nl + 2 + size
    return res


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    rows = [ln.split(None, 4) for ln in
            git("ls-tree", "-r", "-l", COMMIT, "--", "datasets").decode("utf-8").splitlines()]
    blobs = [(r[2], r[4]) for r in rows if r[1] == "blob"]
    size, is_lfs = {}, {}
    for (sha, path), body in zip(blobs, batch([b for b, _ in blobs])):
        m = re.search(rb"^size (\d+)$", body, re.M) if body.startswith(
            b"version https://git-lfs") else None
        size[path], is_lfs[path] = (int(m.group(1)), True) if m else (len(body), False)
    lfs_total = sum(s for p, s in size.items() if is_lfs[p])

    ymls = [p for _, p in blobs if p.endswith(".yml")]
    entries, seen = [], set()
    for y, body in zip(ymls, batch([f"{COMMIT}:{y}" for y in ymls])):
        d = yaml.safe_load(body) or {}
        for ds in d.get("datasets") or []:
            p = (ds.get("path") or "").lstrip("/")
            if p in seen or p not in size:
                continue
            seen.add(p)
            entries.append({"yml": y, "environment": d.get("environment"),
                            "directory": d.get("directory"), "date": str(d.get("date")),
                            "techniques": d.get("mitre_technique") or [],
                            "sourcetype": ds.get("sourcetype"), "source": ds.get("source"),
                            "path": p, "size": size[p]})
    xml = [e for e in entries if e["sourcetype"] == "XmlWinEventLog"]

    def summary(es):
        return {"files": len(es), "bytes": sum(e["size"] for e in es),
                "GB": round(sum(e["size"] for e in es) / 1e9, 2),
                "techniques": len({t for e in es for t in e["techniques"]}),
                "by_source": dict(collections.Counter(e["source"] for e in es).most_common()),
                "bytes_by_source": {k: v for k, v in collections.Counter(
                    {s: sum(e["size"] for e in es if e["source"] == s)
                     for s in {e["source"] for e in es}}).most_common()}}

    art = [e for e in xml if e["directory"] == "atomic_red_team"]
    SYS = "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
    d_set = [e for e in xml if e["source"] != SYS or e["size"] <= 20e6]

    # Many dataset directories hold windows-security.log or windows-system.log beside the
    # Sysmon log their .yml lists, and the .yml does not mention them. They are classified
    # here by file name, which is all there is; their format is not known without a download.
    registered = {e["path"] for e in entries}
    NAME = (("sysmon", SYS), ("security", "XmlWinEventLog:Security"),
            ("powershell", "XmlWinEventLog:Microsoft-Windows-PowerShell/Operational"),
            ("system", "XmlWinEventLog:System"))
    unreg = []
    for p, s in size.items():
        n = p.rsplit("/", 1)[-1].lower()
        if not is_lfs[p] or p in registered or not n.endswith(".log"):
            continue
        for key, src in NAME:
            if key in n:
                unreg.append({"yml": None, "environment": None, "directory": p.split("/")[-2],
                              "date": None, "techniques": [], "sourcetype": "by file name",
                              "source": src + " (by file name, not in .yml)", "path": p,
                              "size": s})
                break
    win = xml + unreg
    is_sys = lambda e: e["source"].startswith(SYS)                       # noqa: E731
    is_ps = lambda e: "PowerShell" in e["source"]                        # noqa: E731
    e_set = [e for e in win if (not is_sys(e) and not is_ps(e))
             or (is_sys(e) and e["size"] <= 5e6) or (is_ps(e) and e["size"] <= 5e6)]
    cand = {
        "A_atomic_red_team_xml": summary(art),
        "B_xml_files_le_20MB": summary([e for e in xml if e["size"] <= 20e6]),
        "C_atomic_red_team_5_channels_le_50MB": summary(
            [e for e in art if e["source"] in CORE and e["size"] <= 50e6]),
        "D_xml_non_sysmon_all_plus_sysmon_le_20MB": summary(d_set),
        "E_with_unlisted_security_system_all_sysmon_powershell_le_5MB": summary(e_set),
    }
    res = {"commit": COMMIT, "files_in_datasets": len(blobs), "lfs_objects": sum(is_lfs.values()),
           "lfs_total_GB": round(lfs_total / 1e9, 2),
           "yml_files": len(ymls), "yml_dataset_entries_with_file": len(entries),
           "by_sourcetype_GB": {k: round(v / 1e9, 3) for k, v in collections.Counter(
               {s: sum(e["size"] for e in entries if e["sourcetype"] == s)
                for s in {e["sourcetype"] for e in entries}}).most_common()},
           "xml_all": summary(xml),
           "xml_environments": dict(collections.Counter(e["environment"] for e in xml)),
           "windows_logs_not_in_yml": summary(unreg),
           "xml_files": [{"path": e["path"], "source": e["source"], "size": e["size"]}
                         for e in xml],
           "unlisted_files": [{"path": e["path"], "source": e["source"], "size": e["size"]}
                              for e in unreg],
           "candidates": cand,
           "candidate_files": {k: [e["path"] for e in (
               art if k.startswith("A") else
               [e for e in xml if e["size"] <= 20e6] if k.startswith("B") else
               [e for e in art if e["source"] in CORE and e["size"] <= 50e6]
               if k.startswith("C") else d_set if k.startswith("D") else e_set)]
               for k in cand}}
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(res, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"LFS {res['lfs_objects']} objects, {res['lfs_total_GB']} GB; XmlWinEventLog "
          f"{res['xml_all']['files']} files, {res['xml_all']['GB']} GB")
    for k, v in cand.items():
        print(f"  {k}: {v['files']} files, {v['GB']} GB, {v['techniques']} techniques")
    return 0


if __name__ == "__main__":
    sys.exit(main())
