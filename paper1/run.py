"""Everything the paper prints, regenerated from core's measurement.

    python run.py

Runs, in order:

  1. the filter-entry cost of the resistant population  -> filter_cut_resistant.csv
  2. the null model for the headline figure             -> null_model.csv,
                                                           null_model_per_replicate.csv
  3. the cost of the rewrite Box 1 (iv) suggests       -> rewrite_cost.csv
  4. the report of this paper's tables                   -> METRICS.md
  5. Figures 3-5 of the paper and Figure S1, drawn into a temporary directory and compared
     with the released files (figures_en/ and supplementary/, PNG and PDF), and the plotted
     values with figures/figure_data.json — the run verifies, it does not rewrite. Figures 6
     and 7 need event-level files that are not released
  6. the field universe the search for cut|F| ranges over -> cut_universe_sizes.csv
  7. what folding case and number-as-string would move   -> fold_case_and_number.csv
  8. every value modifier pySigma knows, and its use       -> modifier_census.csv

Nothing here measures the corpus: that is core/run_core.py, whose results.csv is the single
input every step below reads. Run it first, or these steps price a corpus that was never
measured.

Paths resolve against the repository root. Step 4 writes this paper's own report: the
definitions it reports against live once, in core/METRICS.md.

Two analyses this paper relies on sit outside the pipeline because each needs a second
checkout: the 2021 calibration of Supplementary S5, and the structural profile of the rule set
Uetz et al. analysed. Their outputs are committed and the commands are in REPRODUCE.md.
"""

from __future__ import annotations

import argparse
import filecmp
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
CORE = ROOT / "core"
STEPS = 8


def run(step: str, script: Path, args: list[str], cwd: Path) -> None:
    print("\n" + "=" * 74)
    print(f"  {step}")
    print("=" * 74, flush=True)
    env = dict(os.environ, PYTHONHASHSEED="0")
    r = subprocess.run([sys.executable, str(script), *args], cwd=str(cwd), env=env)
    if r.returncode != 0:
        sys.exit(f"FAILED at: {step}")


def draw(script: Path, args: list[str]) -> bool:
    """Run one figure script; print its output only if it fails."""
    env = dict(os.environ, PYTHONHASHSEED="0", PYTHONIOENCODING="utf-8")
    r = subprocess.run([sys.executable, str(script), *args], cwd=str(ROOT), env=env,
                       capture_output=True, text=True, encoding="utf-8")
    if r.returncode != 0:
        print(r.stdout[-2000:])
        print(r.stderr[-2000:])
    return r.returncode == 0


def check_figures(results: str, refresh: bool) -> bool:
    """Draw the figures into a temporary directory and compare with the released ones.

    The released images were once produced by a generator that had since been edited: no run
    could reproduce them, and MANIFEST.sha256 recorded digests nothing could produce. The
    artwork was right — the plotted values matched the data — so every check passed and the
    disagreement sat between the release and the generator, where nothing was looking.

    So the run verifies rather than rewrites. `--refresh` updates the released figures, and
    that is a deliberate act, the way `run_core.py --pin` is for the measurement.
    """
    out = Path(tempfile.mkdtemp(prefix="figures-"))
    try:
        data, main_figs, s1 = out / "data", out / "main", out / "s1"
        data.mkdir()
        if not (draw(HERE / "make_figures.py", ["--results", results, "--out", str(data)])
                and draw(ROOT / "figures_en" / "make_figures_en.py", ["--out", str(main_figs)])
                and draw(ROOT / "revision" / "figure_s1_supplementary.py", ["--out", str(s1)])):
            return False
        # make_figures.py also draws the two data figures in an earlier layout, which is not
        # released; of its output only the plotted values are compared.
        pairs = [(data / "figure_data.json", HERE / "figures" / "figure_data.json")]
        pairs += [(p, ROOT / "figures_en" / p.name) for p in sorted(main_figs.iterdir())]
        pairs += [(p, ROOT / "supplementary" / p.name) for p in sorted(s1.iterdir())]
        if refresh:
            for new, released in pairs:
                shutil.copy2(new, released)
            print(f"  refreshed {len(pairs)} files — rebuild the manifests")
            return True
        bad = 0
        for new, released in pairs:
            name = released.relative_to(ROOT).as_posix()
            if not released.exists():
                print(f"  MISSING  {name}: the generator produces it and the release does not hold it")
                bad += 1
            elif not filecmp.cmp(new, released, shallow=False):
                print(f"  DIFFERS  {name}")
                bad += 1
        if not bad:
            print(f"  {len(pairs)} files, all byte-identical to the released ones — OK")
            return True
    finally:
        shutil.rmtree(out, ignore_errors=True)
    print("\nThe released figures are not what the generators draw. Either a generator changed "
          "and the figures were not refreshed, the figures were edited by hand, or matplotlib "
          "has another FreeType than the wheel in core/requirements.txt (paper1/REPRODUCE.md). "
          "If the new drawing is intended, run with --refresh and rebuild the manifests.")
    return False


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", default="corpus/sigma-corpus",
                    help="relative to the repository root")
    ap.add_argument("--refresh", action="store_true",
                    help="replace the released figures with what the generator now draws: "
                         "deliberate, like run_core.py --pin")
    ap.add_argument("--replicates", default="100",
                    help="null-model replicates per arm; the released arms use 100")
    args = ap.parse_args()

    corpus = str((ROOT / args.corpus).resolve())
    results = str(CORE / "results.csv")
    if not Path(results).exists():
        sys.exit(f"no measurement at {results} — run core/run_core.py first")

    run(f"1/{STEPS} filter-entry cost of the resistant population -> filter_cut_resistant.csv",
        HERE / "filter_cut_resistant.py", ["--corpus", corpus], HERE)
    run(f"2/{STEPS} null model for the headline figure -> null_model.csv",
        HERE / "null_model.py",
        ["--corpus", corpus, "--replicates", args.replicates], HERE)
    run(f"3/{STEPS} cost of the rewrite §6.2 recommends -> rewrite_cost.csv",
        HERE / "rewrite_cost.py", ["--corpus", corpus], HERE)
    run(f"4/{STEPS} report of this paper's tables -> METRICS.md",
        HERE / "make_report.py", ["--corpus", corpus], HERE)
    print("\n" + "=" * 74)
    print(f"  5/{STEPS} Figures 3-5 and S1 against the released ones (PNG, PDF)")
    print("=" * 74, flush=True)
    if not check_figures(results, refresh=args.refresh):
        sys.exit(f"FAILED at: 5/{STEPS} figures")
    # Three statements of §3 that are counts and not tables: neither feeds the report or a
    # figure, so they run after both.
    run(f"6/{STEPS} field universe of the cut -> cut_universe_sizes.csv",
        HERE / "cut_universe.py", ["--corpus", corpus], HERE)
    run(f"7/{STEPS} folding case and number-as-string -> fold_case_and_number.csv",
        HERE / "fold_case_and_number.py", ["--corpus", corpus], HERE)
    run(f"8/{STEPS} census of value modifiers -> modifier_census.csv",
        HERE / "modifier_census.py", ["--corpus", corpus], HERE)

    print("\n" + "=" * 74)
    print("  done — every table of the paper regenerated from core/results.csv,")
    print("         and Figures 3-5 and S1 verified against the generators")
    print("=" * 74)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
