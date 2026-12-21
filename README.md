# Formal Assessment of the Structural Robustness of Sigma Detection Rules to Telemetry Field Loss

Code, data and checks behind the paper of that title (MDPI *Computers*, manuscript
computers-4790162) and its Supplementary Materials.

Author of the program: Klara Sauanova (Satbayev University). Copyright holder: Satbayev University.
The program is registered in the State Register of Rights to Copyright Objects of the Republic of
Kazakhstan, certificate No. 79678 of 13 October 2026.

DOI: https://doi.org/10.5281/zenodo.25501723

Licences: code MIT (`LICENSE`); Supplementary tables, figures and per-rule results CC BY 4.0
(`LICENSE-DATA`); SigmaHQ content Detection Rule License (DRL) 1.1; the full
rule set is not redistributed, and `NOTICE.md` lists the files with excerpts and the rules' authors.

The paper measures two properties of every
rule in the public SigmaHQ corpus:

- **min|S|**, the minimum firing requirement: the smallest number of positive checks that must
  hold in one event for the rule to fire;
- **cut|F|**, the minimum attribute cut: the smallest number of event fields that, if missing
  or mismatched, stop it from firing.

Every table, every data figure and every number quoted in the text is computed from one pinned
corpus commit by the code released here. The numbers that no
script prints are listed in `paper1/provenance.md`.

`core/results.csv` gives 300 necessary fields and 5331 rule–field instances; the paper reports 298 and 5318,
after the correction for positive `field: null` atoms, which
`python revision/semantics/compare.py` computes (`revision/semantics/README.md`, Section 5). The HHI of 0.1161
over 318 fields that `core/run_core.py` prints refers to the carrying set (one minimal set per rule); the HHI of 0.0774
over 298 fields in the paper refers to the necessary fields.

    python core/run_core.py --check-determinism   # the measurement      -> core/results.csv
    python paper1/run.py                          # tables and figures

Run `core/run_core.py` first: `paper1/run.py` reads its output.

## Layout

| | |
|---|---|
| `core/` | the parser interface, both measures, filter-cut, co-satisfiability, the verification apparatus, and what they produce: `results.csv` (one row per rule), `cosat.csv`, `calibration.json`, and `METRICS.md`, which states what the measures are |
| `paper1/` | the paper's analyses (null model, filter route, field universe, modifier census, case folding, calibration), Kendall's τ-b (`association.py`), its report `METRICS.md`, the text of the Supplementary (`supplementary.md`), `REPRODUCE.md` and `provenance.md` |
| `paper1/field_deletion/` | the field-deletion test on SigmaHQ regression events of Section 3.4, Tables S2 and S3: the scripts, the container configuration and the per-variant results of both engines |
| `paper1/telemetry/` | the attack-telemetry and collection-profile experiments of Sections 3.5–3.7, Tables S4–S12: the scripts, the profile and dataset manifests, and the per-rule results. The datasets and the processed telemetry are not included |
| `paper1/null_semantics/` | the check that the SQLite results of Table S3 are not an artefact of SQL's NULL semantics, on pySigma 1.5.0 and 2.0.3 |
| `paper1/naive_baseline/` | naive baselines for the P2b firing-level prediction of the telemetry pipeline |
| `revision/` | analyses of Section 3.3 and Supplementary S1 made during revision: the two further tree generators, the corpus ratio p(AND) counted over positive and over binary nodes, where the binary ORs come from, the split by number of fields (2234 rules), Model B at p(AND) = 0.746, 0.8 and 0.9, and the diagnostics of Model A with blocks, each with its results; the per-rule results file the field-deletion scripts read; the 95% intervals of the field-deletion proportions of Sections 3.4 and 3.5 (Clopper–Pearson and a bootstrap over rules); and, in `revision/semantics/`, an independent oracle for the minimum cut under explicit absence semantics (`null`, `exists`) with its hand cases, the corpus comparison and the `NOT` translation of two pySigma versions; the script testing the active-branch explanation for the cut\|F\| ≥ 2 rules, with its summary (its telemetry half needs results that are not released); the implication check of Section 3.1 (`implic.py`, `implic.json`); the script of Figure S1; in `revision/review_checks/`, the exhaustive check of min\|S\| for the 314 rules outside the limits of `core/verify_bruteforce.py`, bounds and rule-level intervals; and, in `revision/backend21/`, the collection-profile experiment run again on pySigma 2.0.3 with SQLite backend 2.1.1 (per-rule results; nothing that names an event) |
| `figures_en/`, `figures_ru/` | Figures 3–7 of the paper in PNG and PDF, and the scripts that draw them; `figures_en/make_figures_en.py` sets the English wording and imports the drawing code from `figures_ru/` |
| `supplementary/` | Tables S1–S13 of the Supplementary as submitted, each as a quoted CSV and as a tab-separated copy with the same values; `check_tables.py`, which checks that both load and agree; Figure S1 in PNG and PDF. The text of the Supplementary is `paper1/supplementary.md` |
| `tools/` | the check that every CSV file loads with standard tools |
| `corpus/` | where the SigmaHQ checkout goes. It is **not** in this repository: it is a separate project at a pinned commit |

The data figures of the paper, in PNG and PDF:
- Figures 3–7: `figures_en/figure3_cut_by_min_s.*`, `figure4_shapes.*`, `figure5_null_model_b.*`,
  `figure6_field_deletion.*`, `figure7_profiles.*`;
- Figure S1: `supplementary/Figure_S1.*`.

`paper1/run.py` redraws Figures 3–5 and S1 and compares them with these files. The values plotted in
Figures 3 and 4 are in `paper1/figures/figure_data.json`.

Figures 1 and 2 of the paper are diagrams (four schematic conditions, and two corpus rules
drawn as paths); they are not generated by the code here.

## Getting the corpus and the environment

```sh
git clone https://github.com/SigmaHQ/sigma.git corpus/sigma-corpus
git -C corpus/sigma-corpus checkout da9bb07d642a2826e89702445d32c795209ec108
```

Use a full clone: a `--depth 1` clone cannot check that commit out, and a later HEAD will not
reproduce the paper's numbers. Each runner reports the commit it actually finds rather than
proceeding quietly.

On Windows, keep the repository in a short path. The deepest files of the corpus are about 180
characters below `corpus/sigma-corpus/`, and Windows limits a path to 260 characters unless
long paths are enabled. Past that limit, git and Python cannot open some rule files, and the
measurement differs from the pinned one: step 4 of `core/run_core.py` then fails on the digest
of `results.csv`. Either clone into a folder close to the root of the drive, or run
`git config --global core.longpaths true` and enable long paths in Windows.

```sh
python -m venv .venv
./.venv/Scripts/python.exe -m pip install -r core/requirements.txt   # Windows
# .venv/bin/pip install -r core/requirements.txt                     # POSIX
```

Python 3.13.9, pySigma 1.5.0, pytest 8.4.2. The `pip freeze` of every environment used is
under `core/environment/`.

## Analyses outside the two runners

Ten analyses need something the two runners do not set up, and each has its own
instructions:

- **Field deletion on regression events** (Section 3.4, Tables S2 and S3). It needs an
  Elasticsearch 8.17.0 container and the corpus checkout. See `paper1/field_deletion/README.md`.
- **Attack telemetry and collection profiles** (Sections 3.5–3.7, Tables S4–S12). They need the
  three public datasets [4]–[6] and the published configurations [22]–[26], which are not
  included. See `paper1/telemetry/README.md`.
- **The revision analyses of Supplementary S1.** Each needs the corpus checkout:
  - the two further tree generators (Rémy's uniform shapes, recursive splitting):
    `python revision/r18_null_b_unified.py --replicates 100`;
  - the corpus ratio p(AND) counted several ways: `python revision/r12_p_and_positive.py`;
  - where the binary ORs come from: `python revision/r20_binary_node_composition.py`.
- **The 95% intervals of the field-deletion proportions** (Sections 3.4 and 3.5). They need only
  Tables S2 and S6, which are here: `python revision/ci_s2_s6.py` writes `revision/ci_s2_s6.csv`.
- **The absence-semantics oracle.** It needs the corpus checkout: `python revision/semantics/run_cases.py`,
  then `python revision/semantics/compare.py`; see `revision/semantics/README.md`.
- **Implication between predicates** (Section 3.1, Supplementary S4). It needs the corpus checkout:
  `python revision/implic.py . implic.json`, then compare with `revision/implic.json`.
- **Figures 3–7 and S1.** Figures 3–5 and S1 need only released files; Figures 6 and 7 need event-level
  results. See `paper1/REPRODUCE.md`.
- **The recounts of the revision.** They need the corpus checkout: `python revision/review_checks/min_s_exhaustive.py`, then
  `python revision/review_checks/review_checks.py`; see `revision/review_checks/README.md`.
- **The collection profiles on the 2.x stack.** The run needs the datasets; `python revision/backend21/make_report.py` rebuilds
  its report and tables from the released files alone, and `python revision/make_table_s13.py` then writes Table S13. See `revision/backend21/README.md`.
- **The calibration against Uetz et al.** (Section 2.7, Supplementary S2 and S5). It needs a
  second checkout of the corpus at its 2021 commit. See `paper1/REPRODUCE.md`.

The numbers of the Supplementary that no other script prints are derived by
`python paper1/supplementary_numbers.py` from the released artefacts and the corpus, into
`paper1/supplementary_numbers.csv`.

## What is asserted rather than assumed

A reproducibility claim is only worth what checks it. Each property below is tested by a
command, and each failed at least once during this work, which is why it is tested:

- **The measurement is deterministic.** `core/run_core.py --check-determinism` measures the
  corpus twice under different hash seeds and requires byte-identical per-rule output.
- **The released artefacts are the ones the paper describes.** `core/pinned.sha256` holds a
  digest for `results.csv` and `calibration.json`, and the run fails on any
  disagreement. Changing a pin takes `--pin`, deliberately.
- **The computation is checked independently.** The run includes:
  - the unit tests;
  - an exhaustive re-computation of min|S| (`core/verify_bruteforce.py`) and of cut|F|
    (`core/verify_cutf.py`);
  - the metamorphic tests registered in advance (`core/metamorphic_preregistration.md`).
- **The figures are what the generator draws.** `paper1/run.py` redraws Figures 3–5 and S1 into a
  temporary directory and compares them byte for byte against the released files (PNG and PDF).
- **No released file records the machine it was made on.** `core/check_local_paths.py`, the
  last step of the measurement run, fails on any absolute local path that
  `core/local_paths_allowed.txt` does not name with a reason.
- **The Supplementary tables load and agree with their copies.** `python supplementary/check_tables.py`
  reads Tables S1–S13 and requires the same cells in the CSV and the TSV file of each.
- **Every CSV file loads with standard tools.** `python tools/check_csv.py .` parses each file
  with Python's csv module and, when pandas is installed, with `pandas.read_csv`, both with the
  comma and with the delimiter guessed, and requires the same cells; it fails on mixed line
  endings and on semicolons or tabs outside quotes, and names the files with `#` comment lines.
  Six internal files start or end with such lines and need `comment='#'` in `pandas.read_csv`:
  `cut_universe_sizes.csv`, `fold_case_and_number.csv`, `modifier_census.csv` and `null_model.csv` in `paper1/`,
  `r18_null_model.csv` and `r1_by_population.csv` in `revision/`.
  The Supplementary Tables S1–S13 pass with `--strict` (every field quoted, no comment lines).

`core/MANIFEST.sha256` and `paper1/MANIFEST.sha256` give the size and SHA-256 of every released
file.

## Configuration parameters

| Parameter | Value | File |
|---|---|---|
| Definitions of the collection profiles P1, P2, P2b and P3 | Table S7 | `supplementary/Table_S7.csv`; in code, `PROFILES` in `paper1/telemetry/stage2_profiles.py` |
| Source configurations of the profiles, with versions and SHA-256 | Table S8, and the list below | `supplementary/Table_S8.csv`; read by the code from `paper1/telemetry/profiles.json` |
| Stack 1.x (the measurement; the published profile results) | Python 3.13, pySigma 1.5.0, SQLite backend 1.2.4, pipelines sysmon 2.0.0 and windows 2.0.1 | measurement: `core/requirements.txt`, `core/pins.py`; backend: `paper1/null_semantics/requirements_pysigma-1.5.0.txt`; pipelines: `versions` in `paper1/telemetry/results/stage3b_summary.json` |
| Stack 2.x (field deletion on telemetry; the backend comparison) | Python 3.13, pySigma 2.0.3, SQLite backend 2.1.1, pipelines sysmon 3.0.0 and windows 3.0.0 | `paper1/telemetry/results/stage4_pip_freeze_s4.txt`; `versions` in `revision/backend21/data/run_info.json` |
| Limits of the exhaustive verification of min\|S\| | at most 18 positive atoms, subsets of at most six | `BRUTEFORCE_MAX_ATOMS`, `BRUTEFORCE_MAX_K` in `core/pins.py` |
| Cap on the minimal sets at one node | 20,000 | `ANTICHAIN_CAP` in `core/pins.py` |
| Bootstrap over rules | 10,000 resamples, seed 20261218 | `--boot`, `--seed` in `revision/ci_s2_s6.py`; the same values in `revision/review_checks/review_checks.py` and `revision/active_branch_test.py` |
| Corpus | SigmaHQ at `da9bb07d642a2826e89702445d32c795209ec108` | `SIGMAHQ_COMMIT` in `core/pins.py` |

The source configurations (Table S8 also gives the URL, the date of access and the licence):

| Source | Profiles | Version | SHA-256 |
|---|---|---|---|
| sysmon-modular, `Excludes only` | P1 | release configs-a45dedb13a43 (2026-10-14), commit a45dedb13a43c0d8ea1fc6b580a0ac396fa74457 | `4c7d27bc2847f7de816ddde90e7de37d5b9473461b27424882e9b93f00cd28a4` |
| SwiftOnSecurity sysmon-config | P3 | commit 1836897f12fbd6a0a473665ef6abc34a6b497e31 (2021-10-17), latest on master | `055febc600e6d7448cdf3812307275912927a62b1f94d0d933b64b294bc87162` |
| Microsoft, audit policy recommendations | P1, P2, P2b, P3 | MicrosoftDocs/windowsserverdocs commit 2205ce8e55001a9b5e8e0de43981baa8ad782562 | `ca4ab3a868c080da87a3678b4e9bf6d19127e0c7bcc40162c17be6db9e325890` |
| Microsoft, command line process auditing | P2, P2b | MicrosoftDocs/windowsserverdocs commit 2205ce8e55001a9b5e8e0de43981baa8ad782562 | `35cd94f61dad4cab001ca2f8a34a5eb2168fc2a9d5ae510485c74fe2e760f5b8` |
| Microsoft, Windows security audit events | P1, P2, P2b, P3 | as served on 2026-11-06 | `67550232363e5321ad12339a1572fe41f860bdfb4539faed99714a5148d0094b` |
| Microsoft, Sysmon documentation | P1, P3 | MicrosoftDocs/sysinternals commit 2fd3249657118505564fd220e672e8ea45d35916 | `ee061a7c632a4e8ba8c170088abe313658104af617a534fedaed7485e97119c9` |
| Microsoft, about_Logging (PowerShell 5.1) | P1, P2, P2b, P3 | MicrosoftDocs/PowerShell-Docs commit ebaa235784a688ec72ab642186c4c17460fb438b | `c9d70d5c8a7cb51e59c941c03a92140041bcc595ca6a74d91a013997d575707c` |
| Microsoft Security Baseline, Windows 10 22H2 | P1, P2b, P3 | Windows-10-v22H2-Security-Baseline (documentation dated 2022-10-18) | `cbda99d18339ed7445566447323bd1da40b3e31ab7a5fdba1dae024517a52e1a` |
| Microsoft Security Baseline, Windows Server 2022 | P1, P2b, P3 | Windows Server-2022-Security-Baseline-FINAL (documentation dated 2021-09-06) | `49590cc694626d171fc934fafea6494f13ecd3843086704b7a5b98355909b8e0` |

## Not included, and why

- **Processed telemetry.** The datasets belong to their publishers, and the files processed from them
  event by event are not published; they are available from the authors on request. The same holds for
  results that hold one row or one record per event (`paper1/telemetry/README.md` lists them).
- **SigmaHQ rule texts** and the SigmaHQ regression events: a separate project under its own licence. They
  are regenerated from commit da9bb07 with the two `git` commands of "Getting the corpus and the
  environment" above.
- **The query file of the backend 2.x comparison,** `rules_211.json` (the SQL query of every Windows rule).
  `revision/backend21/run_211.py` builds it. The comparison scripts `analyse.py`, `compare.py` and
  `check_office_hostnames.py` in that folder are included for reading: they need the processed telemetry (on
  request) and this file. The command is
  `python revision/backend21/run_211.py --data <data> --results <results> --corpus corpus/sigma-corpus`.
- **Deposit material and the code of other studies:** not part of this release.
- **The TIFF versions of the figures.** Each is over 5 MB; PNG and PDF are provided.
- **The manuscript and the Word files.** The text of the Supplementary is in `paper1/supplementary.md`.

## Reproducing the paper

`paper1/REPRODUCE.md` is the manual: the commands in the order they must be run, what a clean
run prints, and a section for each comparison that needs a second checkout.

`paper1/provenance.md` traces every table and every data figure to a script, an artefact and a
command, and it says plainly what no script produces.

## How to cite

The paper:

> Klara Sauanova, Venera Rystygulova, Bagdat Sataev, Aliya Abdukarimova, Moldir Ydyryshbayeva.
> Formal Assessment of the Structural Robustness of Sigma Detection Rules to Telemetry Field Loss.
> Submitted to Computers (MDPI), manuscript computers-4790162.

The software: Klara Sauanova. Minimum firing requirement and minimum attribute cut of Sigma detection rules: measurement code and data. Version 1.0.0, https://doi.org/10.5281/zenodo.25501723. `CITATION.cff` holds both
references in machine-readable form.

## Licences

- **Code:** MIT (`LICENSE`), copyright Satbayev University.
- **Supplementary tables, figures, per-rule results and reports:** CC BY 4.0 (`LICENSE-DATA`),
  licensor Satbayev University.
- **SigmaHQ content:** Detection Rule License (DRL) 1.1. The corpus is not redistributed here. Some
  files quote single rules or hold text derived from them; `NOTICE.md` lists these files and their terms.
