"""The measurement, and nothing that belongs to a paper.

    python run_core.py
    python run_core.py --check-determinism

Runs, in order:

  1. the test suite — one test per grammar construct, plus the synthetic cases pinning cut|F|
  2. the corpus measurement                     -> results.csv
  3. every pinned artefact against its digest   <- pinned.sha256
  4. the independent brute-force check of min|S|
  5. the independent semantic check of cut|F|
  6. the co-satisfiability analysis
  7. the construct census                       -> construct_counts.json
  8. metamorphic testing of both measures       -> metamorphic_results.md
  9. the definitions of the measures            -> METRICS.md
 10. no released file records a local filesystem

results.csv is what this directory releases to the paper, and METRICS.md states what
the measures are — no table of results is generated here. Every table in the paper is computed
from it by paper1/run.py; nothing here reads a manuscript, generates a figure or writes a
report.

Step 3 is there because a re-run that quietly produces a different results.csv is the
worst thing this pipeline can do: every table in the paper is computed from that file,
and nothing else compares it against what the paper was written from. pinned.sha256
holds a digest for each artefact nothing can re-derive — the measurement and
the 2021 calibration — and the run fails on any disagreement.
Changing the pin is a deliberate act — `--pin` rewrites it, and nothing else does.

Determinism is the property this pipeline is built around: PYTHONHASHSEED is pinned, the
directory traversal is sorted, and the sampling step takes a fixed seed. `--check-determinism`
asserts it rather than assuming it, by running the measurement a second time under a
different hash seed and requiring the per-rule output to be byte-identical. Minimal-set
selection uses a canonical order rather than hash order; without that, `min()` returns a
different — though equally minimal — carrying set per process, so |S| stays stable while the
fields attributed to it drift between runs.

Paths resolve against the repository root, never against the working directory. A pipeline
whose behaviour depends on where the command was typed is not reproducible.

The 2021 calibration of §2.7 and Supplementary S5 sits outside this pipeline because it needs a
second checkout, the corpus at the 2021 commit. Its commands are in paper1/REPRODUCE.md.
"""

from __future__ import annotations

import argparse
import filecmp
import os
import shutil
import subprocess
import sys
from pathlib import Path

from pins import SIGMAHQ_COMMIT

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
PINNED_COMMIT = SIGMAHQ_COMMIT
STEPS = 10


def run(step: str, args: list[str], seed: str = "0", allow_fail: bool = False) -> None:
    """Run one step of the pipeline.

    `allow_fail` is for a step whose non-zero exit reports a finding rather than a
    malfunction: the metamorphic run exits non-zero when a registered prediction does not
    hold, and those cases are named in its report and discussed in the validation appendix.
    The exit code is still surfaced loudly, so a new deviation cannot slip past unnoticed.
    """
    print("\n" + "=" * 74)
    print(f"  {step}")
    print("=" * 74, flush=True)
    env = dict(os.environ, PYTHONHASHSEED=seed)
    r = subprocess.run([sys.executable, *args], cwd=HERE, env=env)
    if r.returncode != 0:
        if not allow_fail:
            sys.exit(f"FAILED at: {step}")
        print(f"\n  NOTE: {step} reported deviations from its registered predictions "
              f"(exit {r.returncode}).\n        They are named in that step's report and "
              f"discussed in the validation appendix — a finding, not a pipeline failure.",
              flush=True)


def sha256(path: Path) -> str:
    import hashlib
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def check_pin(pin: Path, rewrite: bool) -> None:
    """Compare every pinned artefact against the digest the paper was written from.

    Two files are pinned, and each is pinned for the same reason: nothing else in the
    repository can tell whether it still holds what the paper describes.

      results.csv       every table in the paper is computed from it
      calibration.json  the 2021 distribution; it cannot be regenerated without a second
                        corpus checkout, so it rests on the committed file

    A re-run that quietly produces a different one is the worst thing this pipeline can do.
    It happened once already and went unnoticed because nothing compared the result against
    the release; the figures had the same defect, and their check is the same as this one.

    Changing a pin is a deliberate act: `--pin` rewrites the file and nothing else does.
    """
    PINNED = ("results.csv", "calibration.json")
    here = pin.parent
    got = {name: sha256(here / name) for name in PINNED if (here / name).exists()}
    absent = [n for n in PINNED if n not in got]

    if rewrite:
        body = "".join(f"{got[n]}  {n}\n" for n in sorted(got))
        pin.write_text(body, encoding="utf-8")
        print(f"pin rewritten: {pin.name} now holds {len(got)} digests")
        for n in sorted(got):
            print(f"  {got[n][:16]}…  {n}")
        if absent:
            print(f"  not pinned, absent from this run: {', '.join(absent)}")
        return

    if not pin.exists():
        sys.exit(f"no pinned digests at {pin} — write them with --pin once this run is the "
                 f"one the paper is computed from")
    want = {}
    for line in pin.read_text(encoding="utf-8").splitlines():
        if line.strip() and not line.lstrip().startswith("#"):
            digest, _, name = line.partition("  ")
            want[name.strip()] = digest.strip()

    bad = []
    for name, digest in sorted(want.items()):
        if name not in got:
            bad.append(f"  {name}: pinned, and not produced by this run")
        elif got[name] != digest:
            bad.append(f"  {name}\n      run    {got[name]}\n      pinned {digest}")
        else:
            print(f"  {name} matches its pinned digest {digest[:16]}… — OK")
    for name in sorted(set(got) - set(want)):
        bad.append(f"  {name}: produced by this run and not pinned — add it with --pin")
    if bad:
        print("\n" + "\n".join(bad))
        sys.exit("a pinned artefact changed. Every table in the paper is computed from "
                 "these files. If the change is intended, say so with --pin; if it is not, "
                 "the paper no longer describes what this run produced.")


def check_corpus(corpus: Path) -> None:
    if not corpus.exists():
        sys.exit(f"corpus not found at {corpus} — see README.md")
    head = subprocess.run(["git", "-C", str(corpus), "rev-parse", "HEAD"],
                          capture_output=True, text=True).stdout.strip()
    if head != PINNED_COMMIT:
        print(f"WARNING: corpus is at {head},")
        print(f"         the paper reports {PINNED_COMMIT}.")
        print("         Every figure computed from it will differ from the paper.")
    else:
        print(f"corpus at pinned commit {head[:12]} — OK")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", default="corpus/sigma-corpus",
                    help="relative to the repository root")
    ap.add_argument("--check-determinism", action="store_true",
                    help="run the measurement twice under different hash seeds and diff")
    ap.add_argument("--pin", action="store_true",
                    help="rewrite pinned.sha256 from this run: a deliberate act, because "
                         "it declares a new measurement to be the one the paper describes")
    args = ap.parse_args()

    corpus = (ROOT / args.corpus).resolve()
    check_corpus(corpus)
    c = str(corpus)

    run(f"1/{STEPS} test suite", ["-m", "pytest", "test_minsupport.py", "test_cutf.py",
                                  "test_modifiers.py", "-q"])
    run(f"2/{STEPS} corpus measurement -> results.csv", ["run_corpus.py", "--corpus", c])

    if args.check_determinism:
        shutil.copy(HERE / "results.csv", HERE / "results.seed0.csv")
        run("2b   determinism re-run (PYTHONHASHSEED=12345)",
            ["run_corpus.py", "--corpus", c], seed="12345")
        same = filecmp.cmp(HERE / "results.seed0.csv", HERE / "results.csv", shallow=False)
        (HERE / "results.seed0.csv").unlink()
        print("\nDETERMINISM:",
              "byte-identical across hash seeds" if same else "*** DIFFERS ***")
        if not same:
            sys.exit("non-deterministic output")

    print("\n" + "=" * 74)
    print(f"  3/{STEPS} pinned artefacts against their digests")
    print("=" * 74, flush=True)
    check_pin(HERE / "pinned.sha256", args.pin)

    run(f"4/{STEPS} independent brute-force check of min|S|",
        ["verify_bruteforce.py", "--corpus", c])
    run(f"5/{STEPS} independent semantic check of cut|F|", ["verify_cutf.py", c])
    run(f"6/{STEPS} co-satisfiability of minimal sets", ["cosat.py", c])
    # The construct census is regenerated here rather than shipped: the atomic-predicate
    # section of the paper is checked against construct_counts.json, so a reviewer
    # re-running everything would otherwise be validating that table against a stale file.
    run(f"7/{STEPS} construct census -> construct_counts.json",
        ["construct_counts.py", "--corpus", c])
    run(f"8/{STEPS} metamorphic testing of the measures", ["metamorphic.py", "--corpus", c],
        allow_fail=True)
    # The definitions are stated once, here. The report of the paper carries its tables and
    # points here for what they measure.
    run(f"9/{STEPS} definitions of the measures -> METRICS.md",
        ["make_definitions.py", "--corpus", c])
    # A released artefact that records the filesystem it was produced on does not reproduce
    # at a reader's. This ran as a one-off command once and missed every Word document,
    # because a text search skips binary files without saying so; it is a step now, and it
    # opens archives.
    run(f"10/{STEPS} no released file records a local filesystem",
        ["check_local_paths.py"])

    print("\n" + "=" * 74)
    print("  done — results.csv, construct_counts.json and metamorphic_results.md")
    print("         regenerated. The paper's tables and figures come from paper1/run.py.")
    print("=" * 74)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
