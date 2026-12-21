"""External calibration of the atom extractor against Uetz et al., on THEIR commit.

Uetz et al. (USENIX Sec 2024, §3) publish a field distribution over search expressions in
`process_creation` rules at SigmaHQ commit 12054544 (4 February 2021): CommandLine 45 %,
Image 29 %, ParentImage 10 %. Those percentages are an independently obtained measurement
of the same objects our extractor parses, and reproducing them requires no evasion labels.

Why run on the 2021 snapshot rather than today's corpus. Comparing their 2021 figures with
our 2026 slice conflates two different things: whether the extractor is correct, and whether
the corpus drifted. Agreement would then be evidence of the conjunction, and a disagreement
could not be attributed. On their own commit the corpus is held fixed, so any residual delta
is attributable to extraction and methodology alone. Running both snapshots separates the
two: delta(2021) is extractor error, and delta(2026) - delta(2021) is measured drift.

Usage:
    python calibrate_2021.py --snapshot <dir>            # 2021 tree, from git archive
    python calibrate_2021.py --snapshot <dir> --compare ../sigma-corpus
"""

from __future__ import annotations

import argparse
import json
import subprocess
from collections import Counter
import sys
from pathlib import Path

import yaml
from sigma.rule import SigmaRule

# The measure lives in core/: this analysis belongs to the paper, the parser and the
# two measures belong to both. Importing it by path rather than through PYTHONPATH
# keeps the script runnable on its own, which is what REPRODUCE.md tells a reader to do.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "core"))
from minsupport import positive_atoms

# The three fields Uetz et al. name with a percentage. Their §3 also lists "Description,
# ParentCommandLine, and User" as following, without figures, so those are not calibration
# targets and are only used for the rank check.
UETZ = {"CommandLine": 45.0, "Image": 29.0, "ParentImage": 10.0}
UETZ_TOTAL_RULES = 707      # "out of 707 rules Sigma" (§6)
UETZ_ANALYSED = 292         # process_creation rules they analysed


def read_text(p: Path) -> str:
    """Read a file, falling back to the Windows extended-length path prefix.

    One 2021 rule has a name long enough to exceed MAX_PATH once the snapshot directory is
    prepended, and fails with FileNotFoundError. Skipping it would drop exactly the rule that
    reconciles our slice with the 292 of Uetz et al., so the fallback is load-bearing.
    """
    try:
        return p.read_text(encoding="utf-8")
    except (FileNotFoundError, OSError):
        return Path("\\\\?\\" + str(p.resolve()).replace("/", "\\")).read_text(encoding="utf-8")


def _deep_merge(base: dict, over: dict) -> dict:
    """Merge `over` onto a copy of `base`; nested dicts merge, everything else overrides."""
    out = dict(base)
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def expand_collection_scoped(docs: list) -> list[tuple[dict, set[str] | None]]:
    """Like `expand_collection`, but also returns which detection blocks each document owns.

    Six of the ten 2021 collection files put a shared `detection` in the `action: global`
    document. Expanding the collection then repeats those blocks once per variant, which
    inflates the field counts for exactly the shared blocks. Uetz et al. report 292 rules,
    which is the number of *files* in `rules/windows/process_creation`, so their
    normalisation counts a shared block once. The second element of each pair names the
    blocks the document itself contributes: the global's blocks are attributed to the first
    emitted variant only, and `None` means "all blocks" (no collection involved).
    """
    out: list[tuple[dict, set[str] | None]] = []
    glob: dict = {}
    glob_spent = False
    for doc in docs:
        if not isinstance(doc, dict):
            continue
        action = doc.get("action")
        body = {k: v for k, v in doc.items() if k != "action"}
        if action == "global":
            glob = _deep_merge(glob, body)
            glob_spent = False
            continue
        if action == "reset":
            glob = {}
            continue
        if not glob:
            out.append((body, None))
            continue
        merged = _deep_merge(glob, body)
        own = set((body.get("detection") or {}).keys())
        if not glob_spent:
            own |= set((glob.get("detection") or {}).keys())
            glob_spent = True
        out.append((merged, own))
    return out


def expand_collection(docs: list) -> list[dict]:
    """Expand the legacy Sigma *rule collection* format used in the 2021 corpus.

    A file may open with `action: global`, whose contents apply to every following document,
    so the later documents are rule *fragments* rather than rules and carry no title of their
    own. pySigma 1.5.0 does not implement this format and rejects the fragments with
    `SigmaTitleError`. Dropping them would silently bias the calibration, since the affected
    files are APT rules whose field mix is not representative, so we expand the collection
    ourselves: `global` accumulates, `reset` clears it, and every other document is emitted
    merged under the accumulated global.
    """
    out: list[dict] = []
    glob: dict = {}
    for doc in docs:
        if not isinstance(doc, dict):
            continue
        action = doc.get("action")
        body = {k: v for k, v in doc.items() if k != "action"}
        if action == "global":
            glob = _deep_merge(glob, body)
        elif action == "reset":
            glob = {}
        elif action == "repeat":
            out.append(_deep_merge(glob, body))
        else:
            out.append(_deep_merge(glob, body) if glob else body)
    return out


def detection_items(det):
    """Flatten a detection into its leaf items, descending through nested lists/maps."""
    for it in getattr(det, "detection_items", []) or []:
        if hasattr(it, "detection_items"):
            yield from detection_items(it)
        else:
            yield it


def measure(root: Path, subdirs: tuple[str, ...], by_dir: bool = False) -> dict:
    """Field distribution over process_creation rules under `root`.

    Two normalisations are returned because Uetz et al. do not define "search expression"
    numerically: per detection item (`field: values` counted once) and per value (each
    element of a value list counted separately). Only one of them can reproduce 45 %.
    """
    per_item: Counter = Counter()
    per_value: Counter = Counter()
    n_rules = n_failed = 0
    failures: list[str] = []
    total_yml = 0

    for sub in subdirs:
        base = root / sub
        if not base.is_dir():
            continue
        for p in sorted(base.rglob("*.yml")):
            total_yml += 1
            try:
                docs = list(yaml.safe_load_all(read_text(p)))
            except Exception as exc:  # noqa: BLE001 - counted, not hidden
                n_failed += 1
                failures.append(f"{p.name}: yaml: {type(exc).__name__}")
                continue
            for doc, own_blocks in expand_collection_scoped(docs):
                if "detection" not in doc:
                    continue
                ls = doc.get("logsource") or {}
                # by_dir reproduces the selection of Uetz et al., who took the directory
                # rules/windows/process_creation wholesale; otherwise select on logsource,
                # which is how the rest of this study slices the corpus.
                if not by_dir and ls.get("category") != "process_creation":
                    continue
                # Tags are irrelevant to a field distribution, and two 2021 rules carry a
                # tag in a format pySigma rejects. Dropping the key measures the same rule
                # rather than discarding it; nothing downstream reads tags here.
                doc = {k: v for k, v in doc.items() if k != "tags"}
                try:
                    rule = SigmaRule.from_dict(doc)
                    if rule.errors:
                        raise ValueError("; ".join(type(e).__name__ for e in rule.errors))
                    n_rules += 1
                    for name, det in rule.detection.detections.items():
                        # Skip blocks inherited from an already-counted global (see
                        # expand_collection_scoped): counting them per variant would
                        # inflate the shared fields.
                        if own_blocks is not None and name not in own_blocks:
                            continue
                        for it in detection_items(det):
                            f = getattr(it, "field", None)
                            if not f:
                                continue
                            per_item[str(f)] += 1
                            vals = getattr(it, "value", None)
                            per_value[str(f)] += len(vals) if isinstance(vals, list) else 1
                except Exception as exc:  # noqa: BLE001 - counted and listed
                    n_failed += 1
                    failures.append(f"{p.name}: {type(exc).__name__}: {exc}"[:140])

    return {
        "root": str(root),
        "total_yml": total_yml,
        "rules": n_rules,
        "failed": n_failed,
        "failures": failures,
        "per_item": per_item,
        "per_value": per_value,
    }


def table(m: dict, label: str) -> None:
    ti, tv = sum(m["per_item"].values()), sum(m["per_value"].values())
    print(f"\n{label}")
    print(f"  process_creation rules {m['rules']}   yml files scanned {m['total_yml']}   "
          f"parse failures {m['failed']}")
    print(f"  detection items {ti}   individual values {tv}")
    print(f"\n  {'field':<20} {'Uetz':>7} {'per item':>10} {'delta':>8} {'per value':>11}")
    for f, u in UETZ.items():
        pi = m["per_item"].get(f, 0) / ti * 100 if ti else 0
        pv = m["per_value"].get(f, 0) / tv * 100 if tv else 0
        print(f"  {f:<20} {u:>6.0f}% {pi:>9.1f}% {pi-u:>+7.1f} {pv:>10.1f}%")
    print(f"\n  top 6 by detection item:")
    for f, n in m["per_item"].most_common(6):
        print(f"    {f:<24} {n:>5}  {n/ti:>6.1%}")
    if m["failures"]:
        print(f"\n  failures ({len(m['failures'])}):")
        for x in m["failures"][:15]:
            print(f"    {x}")


def git_head(root: Path) -> tuple[str | None, str | None]:
    """The commit a tree is checked out at, and its date, or (None, None) if not a checkout."""
    def run(*a):
        r = subprocess.run(["git", "-C", str(root), *a], capture_output=True, text=True)
        return r.stdout.strip() if r.returncode == 0 else None
    return run("rev-parse", "HEAD"), (run("log", "-1", "--format=%cs") or None)


def as_slice(m: dict) -> dict:
    """One measurement in the released shape.

    The artefact carries `files`, `rules`, `parse_failures`, `failure_detail`, `items_total`,
    `values_total`, `per_item`, `per_value`. `measure()` names three of those differently and
    leaves the two totals implied; the translation lives here rather than in `measure()` so
    that the internal shape stays convenient and the released shape stays stable.
    """
    return {
        "files": m["total_yml"],
        "rules": m["rules"],
        "parse_failures": m["failed"],
        "failure_detail": list(m["failures"]),
        "items_total": sum(m["per_item"].values()),
        "values_total": sum(m["per_value"].values()),
        # Sorted by count, descending. The released artefact was ordered this way and
        # make_report.py reads the ranking positionally, so emitting Counter insertion
        # order silently moved a field out of third place in METRICS.md §5a.
        "per_item": dict(sorted(m["per_item"].items(), key=lambda kv: (-kv[1], kv[0]))),
        "per_value": dict(sorted(m["per_value"].items(), key=lambda kv: (-kv[1], kv[0]))),
    }


NOTE = (
    "uetz_2021_dir reproduces the selection of Uetz et al. exactly: every file in "
    "rules/windows/process_creation at their commit (292 files, matching their stated count; "
    "the repository holds 707 rules, also matching). Shares are per detection item. "
    "Regenerate with: python calibrate_2021.py --snapshot <2021 tree> --compare <2026 corpus> "
    "--json calibration.json"
)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--snapshot", required=True, help="2021 tree at commit 12054544")
    ap.add_argument("--by-dir", action="store_true",
                    help="select rules/windows/process_creation wholesale, as Uetz et al. did;"
                         " implied when --json is given, which needs every slice")
    ap.add_argument("--compare", default=None, help="current corpus, for the drift term")
    ap.add_argument("--json", default=None,
                    help="write the released artefact; requires --compare, because the file"
                         " holds all three slices and two of them come from the 2026 corpus")
    args = ap.parse_args()

    if args.json and not args.compare:
        ap.error("--json needs --compare: the artefact holds three slices, and "
                 "ours_2026_dir and ours_2026_logsource both come from the 2026 corpus")

    # The directory slice is what §4.4 reports, so it is what --json must contain whatever
    # the flags say. --by-dir still selects what goes to the console, which is where the
    # logsource reading is worth seeing beside it.
    snap_dir = measure(Path(args.snapshot), ("rules/windows/process_creation",), by_dir=True)
    snap = snap_dir if (args.by_dir or args.json) else measure(Path(args.snapshot), ("rules",))
    table(snap, "=== 2021 snapshot, commit 12054544 (Uetz et al.'s own commit) ===")

    all_yml = len(list((Path(args.snapshot) / "rules").rglob("*.yml")))
    print(f"\n  corpus size check: {all_yml} rules under rules/ "
          f"(Uetz et al. state {UETZ_TOTAL_RULES}) -> "
          f"{'MATCH' if all_yml == UETZ_TOTAL_RULES else 'DIFFERS'}")
    print(f"  they analysed {UETZ_ANALYSED} process_creation rules; we find {snap['rules']} "
          f"({snap['rules'] - UETZ_ANALYSED:+d})")

    cur = None
    if args.compare:
        cur = measure(Path(args.compare), ("rules", "rules-emerging-threats",
                                           "rules-threat-hunting"))
        table(cur, "=== current corpus, 2026 ===")
        ti_s = sum(snap["per_item"].values())
        ti_c = sum(cur["per_item"].values())
        print("\n=== extractor error vs corpus drift, separated ===")
        print(f"  {'field':<20} {'d(2021)':>9} {'d(2026)':>9} {'drift':>9}")
        for f, u in UETZ.items():
            d21 = snap["per_item"].get(f, 0) / ti_s * 100 - u
            d26 = cur["per_item"].get(f, 0) / ti_c * 100 - u
            print(f"  {f:<20} {d21:>+8.1f} {d26:>+8.1f} {d26-d21:>+8.1f}")
        print("\n  d(2021) is attributable to extraction alone -- same commit, same objects.")
        print("  d(2026) - d(2021) is corpus drift, now measured rather than assumed.")

    if args.json:
        # Both commits are read from the trees rather than from pins.py, so the artefact
        # records what was actually measured and not what was meant to be.
        c21, d21 = git_head(Path(args.snapshot))
        c26, _ = git_head(Path(args.compare))
        cur_dir = measure(Path(args.compare), ("rules/windows/process_creation",), by_dir=True)
        out = {
            "uetz_published": dict(UETZ),
            "commit_2021": c21,
            "commit_2021_date": d21,
            "commit_2026": c26,
            "note": NOTE,
            "slices": {
                "uetz_2021_dir": as_slice(snap_dir),
                "ours_2026_dir": as_slice(cur_dir),
                "ours_2026_logsource": as_slice(cur),
            },
        }
        Path(args.json).write_text(json.dumps(out, indent=1), encoding="utf-8")
        print(f"\n  written: {args.json} (three slices)")


if __name__ == "__main__":
    main()
