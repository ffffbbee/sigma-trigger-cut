# Attack telemetry and collection profiles (Sections 3.5–3.7, Tables S4–S12)

The scripts of the telemetry experiments: field deletion on independent attack telemetry
(Section 3.5, Supplementary S7, Tables S4–S6), the limits of the prediction (Section 3.6) and the
Windows collection profiles P1, P2, P2b and P3 with the prediction levels E0, E1 and E1+F
(Section 3.7, Supplementary S8–S9, Tables S7–S12).

They are one pipeline: later steps import the earlier ones (`stage3_evaluate`, `stage3_analyse`,
`stage2_profiles`), so they share this folder. `paths.py` takes the folders from the command line;
"Changes to the scripts" below lists what changed.

## Inputs: not in this repository

The datasets are not redistributed, and the processed telemetry built from them event by event is
not released (Data Availability Statement). Put them in one folder outside the repository and pass
it as `--data`:

| `--data` subfolder | Dataset | Reference | Version | How it is read |
|---|---|---|---|---|
| `D1/EVTX-ATTACK-SAMPLES-4ceed2f.zip` | EVTX-ATTACK-SAMPLES | [4] | commit `4ceed2f4706daf601c212a8f91c113dd85349a2c`, GitHub archive of that commit; SHA-256 in `datasets.json` | read inside the archive, never unpacked |
| `D2/Security-Datasets-d9d40ef.zip` | OTRF Security-Datasets | [5] | commit `d9d40ef123d2c87d5d3df28c96bcab4f0faccc87`, GitHub archive; SHA-256 in `datasets.json` | read inside the archive, never unpacked |
| `D3/repo`, `D3/files` | Splunk attack_data | [6] | commit `c8af10d015d392fca97f9eb65181e9f06bc18e40`, cloned with `GIT_LFS_SKIP_SMUDGE=1`; the selected LFS files fetched by `stage1_d3_fetch.py` and verified against their LFS object ids | `stage1_d3_estimate.py`, `stage1_d3_probe.py`, `stage1_d3_fetch.py` |
| `profiles/` | the published configurations of the profiles | [22]–[26] | file names, versions and SHA-256 in `profiles.json` (Table S8); `stage2_profiles.py` refuses to run if a file differs | |

Twenty Splunk files listed for D3 are missing from the run (Table S5).

The SigmaHQ checkout at `da9bb07d642a2826e89702445d32c795209ec108` is passed as `--corpus`, and the
per-rule measures are read from `core/results.csv` of this repository.

## Running

Every command takes `--data <folder> --results <folder> --corpus <checkout>`; keep `--results`
outside the repository too, because some results hold one row per event. From the repository root:

```sh
A="--data ../telemetry-data --results ../telemetry-results --corpus corpus/sigma-corpus"
python paper1/telemetry/stage1_d3_estimate.py $A        # D3: which files, from the clone
python paper1/telemetry/stage1_d3_probe.py $A
python paper1/telemetry/stage1_d3_fetch.py $A           # downloads the LFS files of D3
python paper1/telemetry/stage1_datasets.py D1 $A        # normalise; also D2, D3
python paper1/telemetry/stage1_addendum.py $A           # paired runs; fields 4688 lacks
python paper1/telemetry/stage2_profiles.py $A           # P1, P2, P2b, P3: event membership
python paper1/telemetry/stage3_evaluate.py build $A     # SQLite tables per dataset
python paper1/telemetry/stage3_evaluate.py run $A       # the rules, under every profile
python paper1/telemetry/stage3_analyse.py $A            # outcomes by profile, Wilson intervals
python paper1/telemetry/stage3_p1_excluded.py $A        # the 49 rules P1 silences (Table S10)
python paper1/telemetry/stage3_backend2.py evaluate $A  # pySigma 2.x backend (Table S12)
python paper1/telemetry/stage3_backend2.py compare $A
python paper1/telemetry/stage3b_event_prediction.py types $A     # E0, E1, E1+F
python paper1/telemetry/stage3b_event_prediction.py predict $A
python paper1/telemetry/stage4_field_deletion.py base $A         # Section 3.5
python paper1/telemetry/stage4_field_deletion.py predict $A
python paper1/telemetry/stage4_field_deletion.py evaluate $A
python paper1/telemetry/stage4_field_deletion.py analyse $A
python paper1/telemetry/stage3b_event_prediction.py evaluate $A  # reads the Stage 4 results
python paper1/telemetry/mcnemar_p2b.py --results ../telemetry-results --out <csv>
```

Environments (Python 3.13.15):
- Stages 1–3 and 3b: pySigma 1.5.0, pySigma-backend-sqlite 1.2.4, pySigma-pipeline-sysmon 2.0.0,
  pySigma-pipeline-windows 2.0.1, pyparsing 3.3.2.
- `stage3_backend2.py evaluate`: pySigma 2.0.3 with pySigma-backend-sqlite 2.x.
- Stage 4: `base` and `evaluate` on pySigma 2.0.3, `predict` on pySigma 1.5.0, `analyse` on either; their
  `pip freeze` are `results/stage4_pip_freeze_s4.txt` and `results/stage4_pip_freeze_s4ref.txt`.

`stage3_evaluate.py` reads `stage1_addendum.json` from `--results` when it is imported, so every
step after `stage1_addendum.py`, and `paper1/null_semantics/semantics_check.py`, needs that file.
It is released in `results/`: copy it to `--results` to start from a later step, or, for
`semantics_check.py`, pass `--results paper1/telemetry/results`.

None of this was re-run for this snapshot: the datasets are not part of it.

## Results in `results/`

Only per-rule results that the Supplementary Tables already publish, and the inputs of the
McNemar table, are released. Results that hold one row or one record per event are not:

| File | Released | What it is |
|---|---|---|
| `stage3_p1_excluded.csv`, `.json` | yes | the 49 rules that do not fire under P1 (Table S10) |
| `rule_operability.csv` | yes | per rule: measures, whether it fires under each profile and on how many events (pool of 905 rules) |
| `stage3b_profile_types.csv` | yes | event types (channel, EventID) labelled per profile (Table S9) |
| `stage3b_rule_types.csv` | yes | per rule: L(r), P(r) from the rule text |
| `stage3b_predictions.csv` | yes | E0, E1, E1+F per rule, profile and scope (Table S11) |
| `stage3b_outcomes.csv`, `stage3b_summary.json` | yes | observed outcome per rule, the measures and the McNemar tests (Table S11, Section 3.7) |
| `Table_S6_field_deletion_per_rule.csv` | yes | Table S6 as published: field deletion on the telemetry, one row per rule (919 rules); `revision/ci_s2_s6.py` reads it |
| `mcnemar_p2b_per_rule.csv` | yes | E1 against E1+F on P2b, one row per rule (the 205 discordant rules of Section 3.7) |
| `stage4_pip_freeze_s4.txt`, `stage4_pip_freeze_s4ref.txt` | yes | the Stage 4 environments |
| `lost_firings.csv` | **no** | one row per lost firing, with its event |
| `stage3_operability.json` | **no** | the Stage 3 analysis; it lists individual events |
| `stage3_backend2_p2b.json` | **no** | the backend comparison behind Table S12; it lists individual events |
| `stage4_predictions.csv`, `stage4_outcomes.csv`, `stage4_summary.json` | **no** | one row per rule–event–deletion test; Tables S4 and S6 aggregate them; `revision/active_branch_test.py`, `figures_en/make_figures_en.py` and `revision/review_checks/review_checks.py` also read the first two |
| `stage1_addendum.json` | yes | counts per dataset and archive, the fields of Sysmon event 1 with no counterpart in Security event 4688; no event |
| the other `stage1_*.json`, `stage2_profiles.json` | **no** | dataset inventories and profile membership counts |

## Changes to the scripts

The folders, and parts of the Stage 1 scripts that the paper does not use, which were removed. Each
script used paths fixed relative to the working repository
(`data/external/`, `telemetry/results/`, `corpus/sigma-corpus`, `core/`); it now takes them from
`paths.py`. Where a result file records a path as text, `paths.label()` writes it as before
(`telemetry/results/...`). Run commands in the docstrings name `paper1/telemetry/`.
