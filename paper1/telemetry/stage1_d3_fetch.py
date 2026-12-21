"""Stage 1, D3: download variant E' of Splunk attack_data and verify every file.

Variant E' (chosen by the author on 2026-11-06): every log
that keeps the original field names -- each XmlWinEventLog file described by a dataset
.yml, plus each undescribed log that stage1_d3_probe.py found to be XML -- with non-Sysmon
channels whole and Sysmon files up to 15 MB.

Each file is checked against the SHA-256 in its Git LFS pointer (the `oid`). Files are
stored as data/external/D3/files/<sha256>.log, because the repository paths nest deep
enough to pass Windows' 260-character limit under this folder; the manifest
telemetry/results/stage1_D3_fetch.json maps each repository path to its hash and records
the outcome. A file already present with the right hash is not downloaded again, so the
script can be re-run to resume.

    python paper1/telemetry/stage1_d3_fetch.py      # after stage1_d3_estimate.py, stage1_d3_probe.py
    python paper1/telemetry/stage1_d3_fetch.py --verify-only   # no network: check what is on disk

The data were collected on a managed Windows host, where antivirus software removed part of the
selection. Stage 1 was finished with the files that are present and verified, so --verify-only
records the rest as missing instead of fetching them.
"""

from __future__ import annotations

import concurrent.futures as cf
import hashlib
import json
import re
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import paths  # noqa: E402  (the folders, from the command line)
EST = paths.RES / "stage1_D3_estimate.json"
PROBE = paths.RES / "stage1_D3_probe.json"
OUT = paths.RES / "stage1_D3_fetch.json"
DST = paths.EXT / "D3" / "files"
COMMIT = "c8af10d015d392fca97f9eb65181e9f06bc18e40"
URL = "https://media.githubusercontent.com/media/splunk/attack_data/{c}/{p}"
SYSMON_CAP = 15e6
LIMIT = 2e9


def selection() -> list[dict]:
    est = json.loads(EST.read_text(encoding="utf-8"))
    fmt = {r["path"]: r["format"] for r in json.loads(PROBE.read_text(encoding="utf-8"))["per_file"]}
    named = [dict(f, listed=True) for f in est["xml_files"]] + [
        dict(f, listed=False) for f in est["unlisted_files"]
        if fmt.get(f["path"], "").startswith("XmlWinEventLog")]
    sel = [f for f in named
           if "Microsoft-Windows-Sysmon/Operational" not in f["source"] or f["size"] <= SYSMON_CAP]
    return sorted(sel, key=lambda f: f["path"])


def oids(paths: list[str]) -> dict[str, str]:
    sys.path.insert(0, str(Path(__file__).parent))
    import stage1_d3_estimate as de
    bodies = de.batch([f"{COMMIT}:{p}" for p in paths])
    res = {}
    for p, b in zip(paths, bodies):
        m = re.search(rb"^oid sha256:([0-9a-f]{64})$", b, re.M)
        res[p] = m.group(1).decode() if m else None
    return res


def sha(p: Path) -> str | None:
    try:
        h = hashlib.sha256()
        with p.open("rb") as fh:
            for b in iter(lambda: fh.read(1 << 20), b""):
                h.update(b)
        return h.hexdigest()
    except OSError:
        return None


def scrub(msg: str) -> str:
    """Keep the local checkout path out of the released manifest: an error message names the
    file it failed on, and that path holds the user's home directory."""
    root = str(paths.EXT)
    for r in (root, root.replace("\\", "\\\\"), root.replace("\\", "/")):
        msg = msg.replace(r, "<repo>/data/external")
    # A message cut at 160 characters can end inside the path, before the repository part.
    return re.sub(r"[A-Za-z]:[\\/]+Users[\\/]+[^'\"]*", "<home>", msg)


def drop(p: Path) -> None:
    """Remove a partial file; one still held by a scanner is left for the next run."""
    try:
        p.unlink(missing_ok=True)
    except OSError:
        pass


VERIFY_ONLY = "--verify-only" in sys.argv


def fetch(f: dict) -> dict:
    dst = DST / f"{f['oid']}.log"
    if sha(dst) == f["oid"]:
        return dict(f, status="present", verified=True)
    if VERIFY_ONLY:
        return dict(f, status="missing or unreadable (not fetched: --verify-only)",
                    verified=False)
    tmp = dst.with_suffix(".part")
    try:
        req = urllib.request.Request(URL.format(c=COMMIT, p=f["path"]),
                                     headers={"User-Agent": "research-dataset-inventory"})
        h = hashlib.sha256()
        with urllib.request.urlopen(req, timeout=300) as r, tmp.open("wb") as out:
            for b in iter(lambda: r.read(1 << 20), b""):
                h.update(b)
                out.write(b)
        if h.hexdigest() != f["oid"]:
            drop(tmp)
            return dict(f, status="hash mismatch on download", verified=False)
        tmp.replace(dst)
    except Exception as e:                                       # noqa: BLE001
        drop(tmp)
        return dict(f, status=scrub(f"write or download failed: {type(e).__name__}: {e}")[:160],
                    verified=False)
    # Read back from disk: an antivirus that quarantines on write leaves nothing to read.
    ok = sha(dst) == f["oid"]
    return dict(f, status="downloaded" if ok else "gone or altered after write (antivirus?)",
                verified=ok)


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sel = selection()
    total = sum(f["size"] for f in sel)
    print(f"variant E': {len(sel)} files, {total / 1e9:.2f} GB")
    if total > LIMIT:
        sys.exit(f"selection is {total / 1e9:.2f} GB, over the agreed {LIMIT / 1e9:.0f} GB")
    o = oids([f["path"] for f in sel])
    for f in sel:
        f["oid"] = o[f["path"]]
    if any(f["oid"] is None for f in sel):
        sys.exit("a selected file has no LFS pointer; refusing to guess its hash")
    DST.mkdir(parents=True, exist_ok=True)
    res = []
    with cf.ThreadPoolExecutor(max_workers=6) as ex:
        for i, r in enumerate(ex.map(fetch, sel), 1):
            res.append(r)
            if i % 50 == 0 or not r["verified"]:
                print(f"  {i}/{len(sel)}  {r['status']}  {r['path'] if not r['verified'] else ''}")
    bad = [r for r in res if not r["verified"]]
    OUT.write_text(json.dumps({
        "commit": COMMIT, "variant": "E'", "sysmon_cap_bytes": SYSMON_CAP,
        "mode": "verify-only" if VERIFY_ONLY else "fetch",
        "verified_bytes": sum(r["size"] for r in res if r["verified"]),
        "files": len(res), "bytes": total, "verified": len(res) - len(bad),
        "not_verified": [{"path": r["path"], "status": r["status"]} for r in bad],
        "manifest": [{"path": r["path"], "source": r["source"], "listed_in_yml": r["listed"],
                      "size": r["size"], "sha256": r["oid"], "status": r["status"]}
                     for r in res]}, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"verified {len(res) - len(bad)} of {len(res)}; not verified {len(bad)}")
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
