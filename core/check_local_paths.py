"""Fail if a released file records the filesystem of the machine that produced it.

    python check_local_paths.py

An artefact carrying `C:\\Users\\someone\\...` does not reproduce at a reader's: they cannot
compare their run against it, and the digest the manifest records describes one machine's
filesystem rather than the measurement. This is a reproducibility check, not a privacy one —
an account name is not a secret, and nothing here is about hiding it.

It reads **every** released file, not the ones a text search happens to reach. `grep -rI`
skips binary files silently, which is how three Word documents once went unscanned
while a scan reported success: the same defect as a check that declines to run and says
nothing. Files that are ZIP containers — .docx and its relatives — are opened and every part
inside them is scanned.

A path that must stay is named in local_paths_allowed.txt with a reason: there is no third state between scanned-and-clean and allowed-by-name.
"""

from __future__ import annotations

import io
import re
import subprocess
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
ALLOWED = HERE / "local_paths_allowed.txt"

# A drive-lettered Windows path, a UNC share, or a POSIX home. The account name is not part
# of any pattern: the check is about a path being absolute and local, not about whose it is.
PATTERNS = [
    (re.compile(rb"[A-Za-z]:[\\/](?:Users|home|Documents and Settings)[\\/]", re.I),
     "an absolute Windows path under a user's home"),
    (re.compile(rb"\\\\[A-Za-z0-9_.-]+\\[A-Za-z0-9_$.-]+"), "a UNC share"),
    (re.compile(rb"/(?:home|Users)/[A-Za-z0-9._-]+/"), "an absolute POSIX path under a home"),
]

ZIP_SUFFIXES = {".docx", ".dotx", ".xlsx", ".pptx", ".zip", ".odt"}


def allowed() -> dict[str, str]:
    """path<TAB>reason. A path allowed without a reason is not allowed."""
    out: dict[str, str] = {}
    if not ALLOWED.exists():
        return out
    bad = []
    for n, line in enumerate(io.open(ALLOWED, encoding="utf-8"), 1):
        line = line.rstrip("\n")
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if "\t" not in line or not line.split("\t", 1)[1].strip():
            bad.append((n, line.strip()))
            continue
        p, reason = line.split("\t", 1)
        out[p.strip()] = reason.strip()
    if bad:
        print("local_paths_allowed.txt carries entries with no reason:")
        for n, line in bad:
            print(f"  line {n}: {line}")
        raise SystemExit(2)
    return out


def released() -> list[str]:
    """Every file under version control: what a reader gets, and nothing else."""
    r = subprocess.run(["git", "-C", str(ROOT), "ls-files"],
                       capture_output=True, text=True, encoding="utf-8")
    return [p for p in r.stdout.splitlines() if p.strip()]


def scan_bytes(blob: bytes) -> list[str]:
    found = []
    for rx, what in PATTERNS:
        m = rx.search(blob)
        if m:
            a = max(0, m.start() - 30)
            ctx = blob[a:m.start() + 70].decode("utf-8", "replace").replace("\n", " ")
            found.append(f"{what}: …{ctx}…")
    return found


def main() -> int:
    sys.stdout.reconfigure(errors="replace")
    ok_list = allowed()
    hits: dict[str, list[str]] = {}
    scanned = containers = 0

    for rel in released():
        path = ROOT / rel
        if not path.exists():
            continue
        scanned += 1
        blob = path.read_bytes()
        found = scan_bytes(blob)
        if path.suffix.lower() in ZIP_SUFFIXES and zipfile.is_zipfile(path):
            containers += 1
            with zipfile.ZipFile(path) as z:
                for name in z.namelist():
                    for line in scan_bytes(z.read(name)):
                        found.append(f"[{name}] {line}")
        if found:
            hits[rel] = found

    unexplained = {k: v for k, v in hits.items() if k not in ok_list}
    print(f"scanned {scanned} released files, of which {containers} were opened as archives")

    for rel in sorted(hits):
        if rel in ok_list:
            print(f"  allowed  {rel} — {ok_list[rel]}")
    if not unexplained:
        print("no released file records the filesystem it was produced on")
        return 0

    print(f"\n{len(unexplained)} released files record a local filesystem:")
    for rel in sorted(unexplained):
        print(f"  {rel}")
        for line in unexplained[rel][:3]:
            print(f"      {line}")
    print("\nNormalise the path, or name the file in local_paths_allowed.txt with the reason "
          "it must keep it.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
