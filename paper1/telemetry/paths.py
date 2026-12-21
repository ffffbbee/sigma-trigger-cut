"""Where the telemetry scripts read and write, given on the command line.

Every script in this folder imports this module before anything else. It takes four options
off the command line and leaves the rest to the script's own arguments:

    --data DIR      the downloaded datasets and everything built from them event by event:
                    D1/, D2/, D3/ (the archives and the Splunk checkout), profiles/ (the
                    published configurations of profiles.json), normalized/, stage3/,
                    stage3b/, stage4/. Keep it outside this repository: the processed
                    telemetry is not released.
    --results DIR   the folder the results are written to and read from between steps. Some
                    of them hold one row per event (lost_firings.csv, stage4_predictions.csv,
                    stage4_outcomes.csv); keep it outside this repository too. The per-rule
                    results released with the paper are in results/ beside this file, for
                    comparison.
    --corpus DIR    a SigmaHQ checkout at da9bb07d642a2826e89702445d32c795209ec108
                    (default: corpus/sigma-corpus, relative to the current folder).
    --repo DIR      the root of this repository, for core/results.csv and
                    paper1/field_deletion/ (default: two folders above this file).

A step that does not read the datasets runs without --data; a step that does stops with
"No such file or directory" on a path under MISSING--data.

The released result files record some paths as text (rule_operability.csv in
stage3_operability.json, the predictions file in stage3b/predictions.sha256). They were
written in the layout of the working repository, telemetry/results/ and data/external/;
label() writes the same text here, so a re-run produces the same files wherever the two
folders are.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent

_ap = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
_ap.add_argument("--data", type=Path, default=Path("MISSING--data"))
_ap.add_argument("--results", type=Path, default=Path("MISSING--results"))
_ap.add_argument("--corpus", type=Path, default=Path("corpus") / "sigma-corpus")
_ap.add_argument("--repo", type=Path, default=HERE.parents[1])
_args, _rest = _ap.parse_known_args(sys.argv[1:])
sys.argv[1:] = _rest

EXT = _args.data.resolve()
RES = _args.results.resolve()
CORPUS = _args.corpus.resolve()
REPO = _args.repo.resolve()
CORE = REPO / "core"
FIELD_DELETION = REPO / "paper1" / "field_deletion"

if _args.results != Path("MISSING--results"):
    RES.mkdir(parents=True, exist_ok=True)

for _p in (str(HERE), str(CORE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)


def label(p: Path) -> str:
    """The path as the working repository wrote it: telemetry/results/... or data/external/..."""
    p = Path(p).resolve()
    for base, text in ((RES, "telemetry/results"), (EXT, "data/external")):
        try:
            return f"{text}/{p.relative_to(base).as_posix()}"
        except ValueError:
            pass
    return p.as_posix()
