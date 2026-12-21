# Reproducing the paper

The Data Availability Statement is a statement; this is the manual behind it. Every number of the
paper and of `supplementary.md` is traced to a script, an artefact and a command in
`provenance.md`, together with the ones no script produces.

**The short version:** clone the corpus at the pinned commit, install the pinned requirements,
run the two commands below in this order, and compare against *What you should see*.

```sh
python core/run_core.py --check-determinism   # the measurement            -> core/results.csv
python paper1/run.py                          # tables and figures from that measurement
```

The first command measures the corpus. The second computes the tables that rest on that
measurement. Both commands end without an error. Together they take about an hour. Every other script has its command under
*Every other script* below.

Paths in both commands resolve against the repository root, so it does not matter which
directory you run them from.

None of the other scripts feeds the two runners.

## Common setup

```sh
git clone https://github.com/SigmaHQ/sigma.git corpus/sigma-corpus
git -C corpus/sigma-corpus checkout da9bb07d642a2826e89702445d32c795209ec108

python -m venv .venv
./.venv/Scripts/python.exe -m pip install -r core/requirements.txt   # Windows
# .venv/bin/pip install -r core/requirements.txt                     # POSIX
```

Use a **full clone**. A `--depth 1` clone cannot check the pinned commit out, and running
against a later HEAD will not reproduce the paper's numbers. The runner reports the commit it
actually finds rather than proceeding quietly.

**The corpus must be at `corpus/sigma-corpus` inside the repository.** With `--corpus` pointing outside it,
step 10/10 of `core/run_core.py` fails: `core/metamorphic_results.md` then records an absolute path, and that step
allows none in a released file. The measurements are not affected.

**On Windows, keep the repository in a short path.** Some corpus files lie about 180
characters below `corpus/sigma-corpus/`. Beyond the 260-character limit, git and Python
silently fail to open them, and the measurement no longer matches its pinned digest. Clone
into a short folder, or enable long paths (`git config --global core.longpaths true` and the
Windows long-path setting).

Python 3.13.9, pySigma 1.5.0, pytest 8.4.2. The exact pins are in `core/requirements.txt`, and
the `pip freeze` of each environment used is under `core/environment/`.

## The measurement: `core/run_core.py`

Ten steps:

1. the unit tests (`test_minsupport.py`, `test_cutf.py`, `test_modifiers.py`): one per grammar construct, the synthetic cases pinning cut\|F\|, and one per
   value modifier;
2. the corpus measurement (`run_corpus.py`, with `minsupport.py`) → `core/results.csv`;
3. every pinned artefact against its digest in `core/pinned.sha256`;
4. the independent exhaustive check of min\|S\| (`core/verify_bruteforce.py`);
5. the independent exhaustive check of cut\|F\| (`core/verify_cutf.py`);
6. co-satisfiability of the positive-support paths (`cosat.py`) → `core/cosat.csv`;
7. the construct census (`construct_counts.py`) → `core/construct_counts.json`;
8. metamorphic testing of both measures (`metamorphic.py`) → `core/metamorphic_results.md`;
9. the definitions of the measures (`make_definitions.py`) → `core/METRICS.md`;
10. that no released file records a local filesystem (`check_local_paths.py`).

**Step 3.** Every table is computed from `core/results.csv`, and the calibration of
Section 2.7 rests on `core/calibration.json`, which cannot be regenerated without a second
corpus checkout. Step 3 compares both files with the digests the
paper was written from. If a re-run produces a different one, the run fails and prints both
digests. Changing a pin is deliberate: `--pin` rewrites them, and nothing else does.

**Step 8** exits non-zero when a registered metamorphic prediction does not hold. Four do not
(Supplementary S5); they are named in its report. The runner shows the exit code and continues,
because a departure is a finding rather than a malfunction.

**Step 10.** A released artefact that records the filesystem it was produced on does not
reproduce on a reader's machine. The step reads every file under version control, and opens the
ones that are archives. A path that must stay is named, with its reason, in
`core/local_paths_allowed.txt`.

## The paper: `paper1/run.py`

Eight steps:

1. the filter route over the rules with cut\|F\| ≥ 2 (`filter_cut_resistant.py`, with `core/filter_cut.py`) → `filter_cut_resistant.csv`;
2. the null models of Section 2.6 (`null_model.py`) → `null_model.csv`, `null_model_per_replicate.csv`;
3. the cost of the rewrite of Box 1 (iv) (`rewrite_cost.py`) → `rewrite_cost.csv`;
4. the report of every table (`make_report.py`) → `METRICS.md`;
5. Figures 3–5 and S1, drawn into a temporary directory and compared byte for byte with
   `figures_en/` and `supplementary/` in PNG and PDF, and the plotted values with
   `figures/figure_data.json`; Figures 6 and 7 need files that are not released (their section is below);
6. the field universe the search for cut\|F\| ranges over (`cut_universe.py`) → `cut_universe_sizes.csv`;
7. what folding case and number-as-string would move (`fold_case_and_number.py`) → `fold_case_and_number.csv`;
8. every value modifier pySigma knows, and how much of the corpus uses it (`modifier_census.py`) →
   `modifier_census.csv`.

**Step 2** draws 100 replicates per arm, the count the paper reports, each arm from a stream of
its own. A run at another count gives other draws than the released ones. The arm summaries and every individual draw are released, so the reported means and
standard deviations can be recomputed rather than trusted.

**Not part of the release.** During the writing of the paper a further script compared the text of the
manuscript with these results. It is keyed to the submitted text, is internal, and is not released; no
step above depends on it.

## What you should see

```
python core/run_core.py --check-determinism

corpus at pinned commit da9bb07d642a — OK
  1/10 test suite                                   96 passed
  2/10 corpus measurement -> results.csv            3 756 scored, 1 error
DETERMINISM: byte-identical across hash seeds
  3/10 pinned artefacts against their digests       results.csv matches b58c0be8251b8ee0… — OK
  4/10 independent brute-force check of min|S|      3 442 agree, 0 mismatches, 314 skipped
  5/10 independent semantic check of cut|F|         3 752 agree, 0 mismatches, 4 skipped
  6/10 co-satisfiability of minimal sets            3 644 satisfiable, 111 undecided,
                                                    1 with some paths unsatisfiable
  8/10 metamorphic testing of the measures          246 of 250 predictions hold
 10/10 no released file records a local filesystem
```

```
python paper1/run.py

  5/8 figures                                       9 files, all byte-identical
```

**The skipped rules of steps 4 and 5 of `core/run_core.py`.**
- Of the 314 rules skipped in step 4, 292 have more than 18 positive atoms and 22 need more
  than six; both bounds are in `core/pins.py`.
- The 4 rules skipped in step 5 have a path made only of keyword atoms, so no set of fields
  defeats them.

## Field deletion on regression events (Section 3.4, Tables S2 and S3)

The test needs an Elasticsearch 8.17.0 container and the corpus checkout. The scripts, the
container configuration, the commands and the released results are described in
`field_deletion/README.md`.

## The two further tree generators (Supplementary S1)

```sh
python revision/r18_null_b_unified.py --replicates 100
```

This draws Null B under Rémy's uniform binary shapes and under recursive splitting, beside the
released generator, and writes `revision/r18_null_model.csv` with its per-replicate draws. The
arms that share a configuration with `revision/null_model_100_per_replicate.csv` are checked
against it replicate by replicate. An arm takes minutes, and finished arms are cached, so a
rerun resumes.

Two more analyses of S1 count the corpus's own connectives:

```sh
python revision/r12_p_and_positive.py --replicates 50   # p(AND) four ways -> r12_p_and.csv
python revision/r20_binary_node_composition.py         # what the binary ORs are -> r20_binary_node_composition.csv
```

The first counts AND and OR in every reading:
- over every internal node;
- over the nodes with a positive atom beneath them;
- over the nodes that join positive material;
- over binary nodes.

It also draws Null B at each of those ratios (`r12_null_b.csv`). The second classifies the
binary nodes by what sits beneath them, which is where the 28 939 ORs from value lists come
from.

## The numbers no other script prints (S1–S4, §3.3)

```sh
python paper1/supplementary_numbers.py
```

This script reads only released artefacts and the corpus at the pinned commit, and writes
`supplementary_numbers.csv`: one row per number, with where the paper quotes it and how it is
computed. It covers:
- the 40 249 atoms of the null models;
- the split of the regex rules and of the regex-free undecided rules;
- the four calibration readings of S2;
- Proposition 3 against the per-rule results;
- the largest antichain and the 28 rules of M\*;
- the process_creation share of §3.3.

## External calibration against Uetz et al. (Section 2.7, Supplementary S5)

This needs the corpus at the 2021 commit as well as the pinned one:

```sh
git -C corpus/sigma-corpus fetch origin 12054544bbac415438b2207c08bd92633a51b116
git -C corpus/sigma-corpus archive 12054544bbac415438b2207c08bd92633a51b116 | tar -x -C <snap>
python paper1/calibrate_2021.py --snapshot <snap> --compare corpus/sigma-corpus \
    --json core/calibration.json
```

`core/calibration.json` is released and pinned, so the report and the check work without
re-running this.

The four counting units S2 compares come from the same 2021 tree:

```sh
python revision/t2_calibration_units.py --snapshot <snap> --corpus corpus/sigma-corpus
```

This writes `revision/t2_calibration_units.json` and `.csv`.

## Figures 3–7 and Figure S1

```sh
python figures_en/make_figures_en.py --out <folder>                                # Figures 3–5
python figures_en/make_figures_en.py --out <folder> --telemetry <results folder>   # Figures 3–7
python revision/figure_s1_supplementary.py --out <folder>                          # Figure S1
```

Inputs of Figures 3–5 and S1 are released; `paper1/provenance.md` lists them. Figures 6 and 7 also
need `stage4_outcomes.csv`, `stage4_predictions.csv`, `stage4_summary.json`, `lost_firings.csv` and
`stage3_operability.json`, which hold event-level records and are not released; `--telemetry` names the
folder with them, the `--results` folder of `paper1/telemetry/`. Every figure is checked against a second source
before it is drawn. Output: PNG and PDF, to compare with `figures_en/` and `supplementary/`.

Figures 3–7 and S1 are byte-identical under `core/requirements.txt` installed with pip (matplotlib 3.10.6 with the
FreeType 2.6.1 of its wheel, Pillow 12.3.0). With another FreeType, for example that of a conda build, some text labels
move by a fraction of a point; every plotted mark stays the same.

## Every other script

Run from the repository root. `<data>`, `<results>` and `<corpus>` are the folders described in
`paper1/telemetry/README.md`; rows marked † need the telemetry datasets or files built from them event by event, which
are not released. Unless stated otherwise, the environment is `core/requirements.txt` and the corpus is at `corpus/sigma-corpus`.

| Command | Inputs | Output | Supports |
|---|---|---|---|
| `python paper1/association.py` | `core/results.csv` | console: τ-b = −0.2571, γ = −0.9405 | §3.1 |
| `python revision/implic.py . revision/implic.json` | corpus | `revision/implic.json`; counts on the console, first without the excluded rule, as in the paper (216, 200, 12), then with it (217, 200, 12) | §3.1, Table in S4 |
| `python revision/r1_single_field_population.py` | corpus, `revision/r18_null_model_per_replicate.csv` | `revision/r1_by_population*.csv` | §3.3 |
| `python revision/null_b_high_p_and.py` | corpus, `revision/r1_by_population_per_replicate.csv` | `revision/null_b_high_p_and*.csv` | §3.3, Table S1, Figure 5 |
| `python revision/null_a_block_diag.py` | corpus, `paper1/null_model_per_replicate.csv` | `revision/null_a_block_diag.txt` | §3.3 |
| `python revision/t3_null_model_ext.py --corpus corpus/sigma-corpus --replicates 100` | corpus | `revision/null_model_100_per_replicate.csv`, read by `r18_null_b_unified.py` | S1 |
| `python revision/ci_s2_s6.py` | Tables S2 and S6 | `revision/ci_s2_s6.csv` | §3.4, §3.5 (intervals) |
| `python revision/active_branch_test.py` † | corpus, Table S2, `stage4_predictions.csv`, `stage4_outcomes.csv` in `paper1/telemetry/results/` | `revision/active_branch_test.json` (released), `.csv` (not) | §3.4–3.6 |
| `python revision/semantics/run_cases.py` | `revision/semantics/cases/` | console: 14 of 14 | §2.5 |
| `python revision/semantics/compare.py` | corpus, `core/results.csv` | `revision/semantics/compare.json`, `oracle_corpus.csv` | §2.5, §3.2 |
| `python revision/semantics/not_translation.py > <file>` | corpus; once in each environment of `paper1/null_semantics/requirements_pysigma-*.txt` | `revision/semantics/not_translation_pysigma-*.json` | §4.4, Table S12 |
| `python revision/review_checks/min_s_exhaustive.py` | corpus, `core/results.csv` | `revision/review_checks/min_s_exhaustive.csv` | §2.5 |
| `python revision/review_checks/review_checks.py` | corpus, released tables; with `--results <results>` † also the Stage 4 sections, otherwise taken from `results.json` | `revision/review_checks/results.json`, `README.md`, the other tables there | §2.5, §3.1, §3.5, §3.7 |
| `python revision/backend21/run_211.py --data <data> --results <results> --corpus <corpus>` † | the Stage 3 tables, `stage1_addendum.json`; pySigma 2.0.3, backend 2.1.1 | `run_info.json`; `rules_211.json` and `raw_firings_211.csv` (not released) | §3.7 on backend 2.1.1 |
| `python revision/backend21/analyse.py 211 --data <data> --results <results> --corpus <corpus>` † (`124` is the control) | output of `run_211.py` | `revision/backend21/data/analysis_211/` | the same |
| `python revision/backend21/compare.py --data <data> --results <results>` † | output of both | `revision/backend21/data/compare.json` | the same |
| `python -I revision/backend21/independent_count.py <data> <raw_firings_211.csv>` † | the Stage 3 tables | `revision/backend21/data/independent_count.json` | the same |
| `python -I revision/backend21/check_office_hostnames.py <data>/stage3/D3.sqlite ID …` † | the Stage 3 tables | console | the same |
| `python revision/backend21/make_report.py` | `revision/backend21/data/` | `revision/backend21/README.md`, `p2b_decomposition.csv`, `rules_changed.csv` | the same |
| `python revision/make_table_s13.py` | `revision/backend21/rules_changed.csv`, the `stage3b_outcomes.csv` of both runs | `supplementary/Table_S13.csv` | S9, Table S13 |
| the commands of `paper1/telemetry/README.md`, in their order † | the datasets | `paper1/telemetry/results/` (the released part) | §3.5–3.7, Tables S4–S12 |
| `python paper1/telemetry/mcnemar_p2b.py --out <csv>` | `paper1/telemetry/results/stage3b_*` | `mcnemar_p2b_per_rule.csv` | §3.7 |
| `python paper1/naive_baseline/naive_baseline.py . --data <data> --results <results> --corpus <corpus>` † | Stage 2 and 3 files | `paper1/naive_baseline/naive_baseline.json` | not printed |
| the commands of `paper1/field_deletion/README.md` | corpus with its regression events, Elasticsearch 8.17.0, `revision/t1_results_augmented.csv` | Tables S2 and S3 and the files beside that README | §3.4 |
| the commands of `paper1/null_semantics/README.md` | corpus, Table S3, `paper1/telemetry/results/stage1_addendum.json` | `paper1/null_semantics/results/` | S6 |
| `python core/step3_metrics.py --corpus corpus/sigma-corpus` | corpus | console | supporting metrics, not printed |
| `python core/fetch_2021.py --snapshot <snap> --compare corpus/sigma-corpus --out <json>` | corpus at two commits | the distribution in `core/calibration.json` | S5 |
| `python supplementary/check_tables.py` | Tables S1–S13, CSV and TSV | console | Tables S1–S13 |
| `python tools/check_csv.py .` | every CSV file here | console | — |

`revision/t1_results_augmented.csv` holds the results of `core/results.csv` with more columns; no script here writes it
(`paper1/provenance.md`). `paper1/make_figures.py`, `figures_ru/make_figures_ru.py`, `core/report_format.py`,
`paper1/telemetry/paths.py` and `revision/semantics/oracle.py` are imported by the scripts above. The steps of
the two runners can also be run one by one.

## Pinned reference data

| Pin | Where | Regenerated by |
|---|---|---|
| SigmaHQ commit `da9bb07d` | `core/pins.py` | not regenerated; it is the corpus of record |
| Computation budgets and seeds | `core/pins.py` | not regenerated; changing one changes what is reported as undetermined |
| Figure timestamp | `core/pins.py` | fixed, so a re-run reproduces the released files byte for byte |
| The measurement's digest | `core/pinned.sha256` | `python core/run_core.py --pin`, deliberately |
