# Provenance of the numbers of computers-4790162

"Formal Assessment of the Structural Robustness of Sigma Detection Rules to Telemetry Field
Loss", MDPI *Computers*, manuscript computers-4790162. This file traces every number and table of
Sections 3.1–3.7 and of Tables S1–S13 to the script that computes it and the file that holds it.
The numbers no script in this repository produces are listed separately at the end.

Paths are relative to the repository root. **core** marks a step of `python core/run_core.py`,
**paper** a step of `python paper1/run.py`. *own* marks a script with its own command (in its
README or docstring). *data* marks one that needs the telemetry datasets, which are not released
(`paper1/telemetry/README.md`).

## The Supplementary text

`paper1/supplementary.md` is the rendering of the Supplementary Materials Word file, made with pandoc:
the backslash escapes are removed and a bar inside a table cell is written as `&#124;`. The manuscript
and the Word files are not released.

## The measurement

Every number of Sections 3.1–3.2 is computed from `core/results.csv` (one row per rule). It is
written by `core/run_corpus.py` with `core/minsupport.py` in step 2 of **core**, and pinned by
SHA-256 in `core/pinned.sha256`. `--check-determinism` measures twice under different hash seeds
and requires identical output. `revision/t1_results_augmented.csv` carries the same min|S|,
cut|F|, necessary and possible fields for all 3757 rows; the field-deletion scripts read it.

## Section 3.1

| Number | Script | Output file |
|---|---|---|
| 3757 rules; 3756 evaluated; one over the computational limit (`proc_creation_win_susp_service_tamper.yml`) | `core/run_corpus.py`, `core/minsupport.py` (**core** 2) | `core/results.csv` (`status`); `paper1/METRICS.md` §0 |
| 1311 rules with min\|S\| = 1 (34.90%); 3451 with a necessary field (91.88%); 219 with cut\|F\| ≥ 2 (5.83%); 86 undefined (2.29%) | same; tabulated by `paper1/make_report.py` (**paper** 4) | `core/results.csv` → `paper1/METRICS.md` §1, §1a |
| 86 = 78 keyword-only + 4 without inclusion conditions + 4 with a keyword-only path | same | `core/results.csv` |
| 8 rules with more than four fields in the cut | same | `core/results.csv` |
| 111 rules with potentially incompatible predicates | `core/cosat.py` (**core** 7) | `core/cosat.csv` |
| Upper bound 91.96% of the share with cut\|F\| = 1 (3 of the 111 rules have cut\|F\| = 2); min\|S\| = 3 and cut\|F\| = 1 for the excluded rule (revision; not in the submitted text) | `revision/review_checks/review_checks.py`, `min_s_exhaustive.py` (*own*) | `revision/review_checks/results.json`, `min_s_exhaustive.csv`; with the limit on minimal sets lifted: `excluded_rule_uncapped.json`, which names the method (Supplementary S4) |
| 216 rules with a one-way implication between predicates on one field; reduction computed for 200 of them; cut\|F\| unchanged in all 200; min\|S\| lower by one in 12. With the 4 rules of mutually equivalent predicates: 220 and 204 (Table in Supplementary S4) | `revision/implic.py` (*own*) | `revision/implic.json`, one entry per rule. It and the printed counts (221, 217, 17 not reduced) include the rule excluded from the measurement, `proc_creation_win_susp_service_tamper.yml`; without it they are 220, 216 and 16 |
| 462 rules with min\|S\| ≥ 4, 458 of them with a necessary field (99.13%) | `core/minsupport.py`; `paper1/make_report.py` | `core/results.csv` → `paper1/METRICS.md` §1a |
| 207 of 1246 (16.61%) with min\|S\| = 1; 12 of 2424 (0.50%) with min\|S\| ≥ 2; Figure 3 | same | `core/results.csv` → `paper1/METRICS.md` §1a |
| Kendall's τ-b = −0.2571 | `paper1/association.py` (*own*), from the contingency table of the two measures over the 3670 rules with a defined cut | console; input `core/results.csv` |
| 612 rules with `all of S*`, none with cut\|F\| > 1; 27.9% for `1 of S*`; 33.7% for top-level `or`; Figure 4 | `core/minsupport.py`; `paper1/make_report.py` | `core/results.csv` → `paper1/METRICS.md` §1a |
| 995 rules (26.5%) with min\|S\| ≥ 2 and a single necessary field | same | `core/results.csv` |

## Section 3.2

| Number | Script | Output file |
|---|---|---|
| 300 field names; 5331 necessary rule–field instances, before the correction for positive `field: null` atoms (298 and 5318 after it: `revision/semantics/compare.py` → `revision/semantics/compare.json`); 51.02% from five fields; HHI 0.0770 (0.0774 over the 298 fields after the correction; the 0.1161 over 318 fields that `core/run_core.py` prints refers to the carrying set, not to the necessary fields); Image necessary in 681 rules, possible in 1404 | `core/minsupport.py` → `paper1/make_report.py` | `core/results.csv` → `paper1/METRICS.md` §3 |
| CommandLine and Image: 1798 occurrences (33.7%), 1273 of them in Windows process_creation (70.8%) | `paper1/supplementary_numbers.py` | `paper1/supplementary_numbers.csv` |
| 1416 Windows process_creation rules among the 3756 evaluated (37.7%) | — | counted from `core/results.csv`; `supplementary_numbers.csv` prints 1417, over all 3757 documents |
| 21.4% of the corpus with an excluding check; median three checks | `core/minsupport.py` → `paper1/make_report.py` | `paper1/METRICS.md` §2 |
| 48 of the 219 blocked by one exclusion field (21.9%); 171 not (78.1%, 4.55% of the corpus) | `core/filter_cut.py` via `paper1/filter_cut_resistant.py` (**paper** 1) | `paper1/filter_cut_resistant.csv` → `paper1/METRICS.md` §2a |

## Section 3.3, Table S1, Figure 5

| Number | Script | Output file |
|---|---|---|
| 2234 rules on two or more fields; 90.06% of them with cut\|F\| = 1; Model A 82.02% (sd 0.37) | `revision/r1_single_field_population.py` (*own*) | `revision/r1_by_population.csv`, `revision/r1_by_population_per_replicate.csv` |
| Model B at p(AND) = 0.477: 61.85%; at 0.1: 13.39% | `paper1/null_model.py` (**paper** 2); by population `revision/r1_single_field_population.py` | `paper1/null_model.csv`, `paper1/null_model_per_replicate.csv`; `revision/r1_by_population*.csv` |
| Model A with blocks 88.98% (sd 0.25); about 87% of the gap; residual about 24 rules; corpus above the maximum of 100 replicates | `paper1/null_model.py` (arm `A_block_permuted`); `revision/null_a_block_diag.py` (*own*) | `paper1/null_model_per_replicate.csv`; `revision/null_a_block_diag.txt` |
| Model B at p(AND) = 0.746, 0.8 and 0.9 (89.95% and 95.61% at the last two); below the corpus in all 100 replicates at the three measured ratios | `revision/null_b_high_p_and.py` (*own*) | `revision/null_b_high_p_and.csv`, `revision/null_b_high_p_and_per_replicate.csv` |
| p(AND) over nodes 0.477; over binary nodes 0.154 | `revision/r12_p_and_positive.py` (*own*) | `revision/r12_p_and.csv` |
| p(AND) over binary nodes without the value lists of one field, 0.746 | `revision/r20_binary_node_composition.py` (*own*) | `revision/r20_binary_node_composition.csv` gives 5637 AND and 1921 OR outside value lists; the ratio itself is printed by no script |
| 8.04 percentage points between the corpus and Model A | `revision/r1_single_field_population.py` | `revision/r1_by_population.csv` (90.06 − 82.02) |
| Table S1: 12 values of p(AND) on bases of 2234 and 3752 rules | `paper1/null_model.py`, `revision/null_b_high_p_and.py` | `paper1/null_model_per_replicate.csv`, `revision/null_b_high_p_and_per_replicate.csv`; the table as published: see the end |

## Section 3.4, Tables S2 and S3 (SigmaHQ regression events)

| Number | Script | Output file |
|---|---|---|
| 202 rules in Elasticsearch, 201 firing (183 with cut\|F\| = 1, 18 with ≥ 2); 257 variants over 183 rules and 199 rule–event pairs, all silenced; 148 with min\|S\| ≥ 2; of the 18, 13 survive and 5 are silenced | `paper1/field_deletion/siem_ablation.py` (*own*, Elasticsearch 8.17.0) | `paper1/field_deletion/siem_ablation_results.csv`; Table S2 = `paper1/field_deletion/Table_S2_field_deletion_per_variant.csv` |
| 492 single-field deletions, SQLite equal to Elasticsearch in all | `paper1/field_deletion/ablation_run.py` with `ablation_events.py` (*own*) | Table S3 = `paper1/field_deletion/ablation_sqlite_results.csv`; column `fires_sqlite` of Table S2 |
| The SQLite results reproduce on pySigma 2.0.3 with backend 2.1.1 and are not an artefact of NULL semantics | `paper1/null_semantics/run_posix_paths.py`, `compare_with_table_s3.py`, `semantics_check.py` (*own*) | `paper1/null_semantics/results/pysigma-2.0.3/`, `.../pysigma-1.5.0/` |
| 205 rules with regression tests (two with `fieldref`, one without a JSON event) | — | **no output file** (see the end) |
| Fisher exact test p < 10⁻¹⁵ on the regression data | — | **no script in this repository** (see the end) |
| 95% intervals of the field-deletion proportions of Sections 3.4 and 3.5 (257/257, 183/183, 13/18 here; 8876/8876, 577/577, 17/64, 0/853, 25/64, 2266/2650 on the telemetry): Clopper–Pearson over variants and over rules, percentile bootstrap over rules, design effect (16.4 for the filter-only deletions) | `revision/ci_s2_s6.py` (*own*; reads Tables S2 and S6) | `revision/ci_s2_s6.csv` |

## Sections 3.5 and 3.6, Tables S4–S6 (attack telemetry)

All from `paper1/telemetry/stage4_field_deletion.py` (*data*; steps `base`, `predict`,
`evaluate`, `analyse`), on the datasets normalised by `stage1_datasets.py` and evaluated by
`stage3_evaluate.py`. Its output files hold one row per rule–event–deletion test and are not
released (`paper1/telemetry/README.md`). Their per-rule and per-dataset aggregates are Tables S4
and S6.

| Number | Output file (not released) | Published in |
|---|---|---|
| 919 rules, up to 20 events each; 2 without positive checks | `stage4_summary.json` (`pool`, `sample20`) | Table S6 = `paper1/telemetry/results/Table_S6_field_deletion_per_rule.csv` |
| 853 rules with cut\|F\| = 1; 8876 necessary-field deletions, all silenced; 602 with min\|S\| ≥ 2 | `stage4_summary.json`, `stage4_outcomes.csv` | Table S6 |
| 64 rules with cut\|F\| ≥ 2; 577 whole-cut deletions, all silenced; 17 survive every single deletion (25 on the first event) | same | Table S6 |
| Fisher p = 2.5 × 10⁻²¹ (all events) and 7.6 × 10⁻³² (first event, Figure 6) | `stage4_summary.json` | — |
| 2266 of 2650 filter-only deletions fire; 384 failures on 37 rules with `field: null` | `stage4_summary.json` (`filter_only_single`) | Table S6 |
| Recall 90% (single) and 63% (pairs), no false prediction; 89.8% and 55.7% from the rule text alone; the naive heuristic 28% and 64% wrong | `stage4_predictions.csv`, `stage4_summary.json` | Table S4 |
| 1537 discrepancies = 1150 active branch + 384 filters + 3 other | `stage4_summary.json` (`disagreements`) | — |
| cut\|F\| = 2: 819 deletions, 41 rules, 223 silenced (27.2%); ≥ 3: 687, 23 and 67 (9.8%); 290 failures, 226 not predicted, 224 + 2 | `stage4_summary.json` | — |
| 20 Splunk files missing from D3 | `paper1/telemetry/stage1_d3_fetch.py` → `stage1_D3_fetch.json` | Table S5 |

Section 3.6 also uses the regression events, all from released files:

| Number | Script | Output file |
|---|---|---|
| 32 of 33 filter-only deletions fire | `paper1/field_deletion/siem_ablation.py` | Table S2 |
| 8 of 225 deletions of a positive, non-necessary field silence the rule | `siem_ablation.py`, `ablation_run.py` | Table S2 |
| Elasticsearch equal to the offline evaluator in 868 of 869 variants (99.88%) | `siem_ablation.py --offline` | `paper1/field_deletion/siem_ablation_offline_reference.csv`, `siem_ablation_results.csv` |

## Section 3.7, Tables S7–S13 (collection profiles)

| Number | Script | Output file |
|---|---|---|
| Profile definitions (Table S7) and configuration sources (Table S8) | `paper1/telemetry/stage2_profiles.py` (*data*) | `paper1/telemetry/profiles.json` (sources, versions, SHA-256) |
| Event-type labels (Table S9) | `paper1/telemetry/stage3b_event_prediction.py types` | `paper1/telemetry/results/stage3b_profile_types.csv` |
| 117 OTRF and 88 Splunk runs with Sysmon and Security together | `paper1/telemetry/stage1_addendum.py` (*data*) | `paper1/telemetry/results/stage1_addendum.json` |
| 498 paired rules; 905 in the full pool | `paper1/telemetry/stage3_analyse.py` (*data*) | `paper1/telemetry/results/rule_operability.csv`; `stage3b_summary.json` (`stage3_pools`) |
| P2: 473 of 498 (95.0%, Wilson 92.7–96.6); P2b: 434 (87.1%, 83.9–89.8); P3: 52 (10.4%), 103 of 905 (11.4%, 9.5–13.6) | `stage3_analyse.py`; the counts also by `stage3b_event_prediction.py evaluate` | `stage3_operability.json` (not released); `paper1/telemetry/results/stage3b_outcomes.csv`, `stage3b_summary.json` |
| Lost firings: P2 15,660, P3 3498, P2b 15,322 (91.8% event not collected, 8.2% field missing); 18 firings lost to NULL semantics (Figure 7a) | `stage3_analyse.py` | `stage3_operability.json`, `lost_firings.csv` (neither released) |
| P2b by rule: 299 events only, 125 both, 8 field only, 2 NULL semantics | `stage3b_event_prediction.py evaluate` | `paper1/telemetry/results/stage3b_outcomes.csv` (`loss_mechanism`) |
| Recall on P2b: E0 0.433, E1 0.454, E1+F 0.926; misses 237 → 32; no false positive at any level (Figure 7b) | `stage3b_event_prediction.py predict`, `evaluate` | `stage3b_predictions.csv`, `stage3b_summary.json` (`measures`) |
| McNemar E1 against E1+F: 205 : 0, p = 3.9 × 10⁻⁶²; 205 = 122 + 7 + 76, all process_creation | `stage3b_event_prediction.py evaluate`; `paper1/telemetry/mcnemar_p2b.py` | `stage3b_summary.json`; `paper1/telemetry/results/mcnemar_p2b_per_rule.csv` |
| P3: 20 misses, all partial collection; P2b at E1+F: 19 value mismatches, 9 other, 4 paths through CommandLine | `stage3b_event_prediction.py evaluate` | `stage3b_summary.json` (`error_causes`, `errors`) |
| Rules not firing under P1: 49 = 34 Security + 11 sysmon-modular exclusions + 4 DnsLookup, one of them only through NULL handling; pool 954; P1 loses 5.1% (Table S10) | `paper1/telemetry/stage3_p1_excluded.py` (*data*) | `paper1/telemetry/results/stage3_p1_excluded.csv`, `.json` |
| Outcomes and predictions by rule (Table S11) | `stage3b_event_prediction.py` | `stage3b_outcomes.csv`, `stage3b_predictions.csv` |
| 28 rules with different firing counts on backend 2.x, 23 of them only through NULL semantics (Table S12) | `paper1/telemetry/stage3_backend2.py evaluate`, `compare` (*data*) | `stage3_backend2_p2b.json` (not released) |
| 22 rules with different outcomes on backend 2.1.1 under P2, P2b or P3: 16 only through NULL semantics, 3 unquoted Boolean values, 2 expression depth, 1 negated group without parentheses (Table S13, Supplementary S9) | `revision/make_table_s13.py` (*own*) | `supplementary/Table_S13.csv`, from `revision/backend21/rules_changed.csv` |
| Naive baselines for the P2b firing-level prediction (not printed in the paper) | `paper1/naive_baseline/naive_baseline.py` (*data*) | `paper1/naive_baseline/naive_baseline.json` |
| The same quantities on backend 2.1.1, P3 included (revision; not in the submitted text) | `revision/backend21/run_211.py`, `analyse.py`, `compare.py` (*data*); `make_report.py` | `revision/backend21/README.md`, `data/analysis_211/`, `data/compare.json`; the lists of events are not released |
| P2b by mechanism with exact intervals; intervals over rules for the recall of the cut prediction (revision; not in the submitted text) | `revision/review_checks/review_checks.py` | `revision/review_checks/results.json` |

## Figures

| Figure | Script | Input |
|---|---|---|
| Figures 3, 4 | `figures_en/make_figures_en.py` (*own*), which imports `figures_ru/make_figures_ru.py` and `paper1/make_figures.py` | `core/results.csv`, checked against `paper1/figures/figure_data.json` |
| Figure 5 | the same | `paper1/null_model.csv`, `revision/null_b_high_p_and.csv` and their per-replicate files, `revision/r20_binary_node_composition.csv` |
| Figure 6 | the same, with `--telemetry` (*data*) | `paper1/field_deletion/Table_S2_field_deletion_per_variant.csv`; `stage4_outcomes.csv`, `stage4_predictions.csv`, `stage4_summary.json` (not released) |
| Figure 7 | the same, with `--telemetry` (*data*) | `stage3b_outcomes.csv`, `stage3b_summary.json`; `lost_firings.csv`, `stage3_operability.json` (not released) |
| Figure S1 | `revision/figure_s1_supplementary.py` (*own*) | `paper1/null_model_per_replicate.csv`, `revision/null_b_high_p_and_per_replicate.csv`, checked against `supplementary/Table_S1.csv` |

Figures 1 and 2 are diagrams. `paper1/make_figures.py` writes `paper1/figures/figure_data.json`, the values
plotted in Figures 3 and 4.

## Numbers with no script in this repository

| Number | Where | What there is |
|---|---|---|
| 205 rules with regression tests; two with `fieldref`, one without a JSON event | §3.4 | From the record of the Elasticsearch run. Table S2 has 202 rules and Table S3 has 204. |
| Fisher exact test on the regression data, p < 10⁻¹⁵ | §3.4, Figure 6 | Computable from the 183 / 0 and 5 / 13 counts of Table S2 (p = 9.1 × 10⁻¹⁷); no script prints it. |
| p(AND) = 0.746 | §3.3, Figure 5 | 5637 / (5637 + 1921) from `revision/r20_binary_node_composition.csv`; no script prints the ratio. |
| 1416 Windows process_creation rules among the 3756 evaluated | §3.2 | `paper1/supplementary_numbers.py` prints 1417, which counts them among all 3757 rule documents. The one rule excluded from the measurement, `proc_creation_win_susp_service_tamper.yml`, is itself a Windows process_creation rule, so 1417 − 1 = 1416 of 3756 (confirmed on `core/results.csv`). |
| Tables S1 and S4–S12 as published (`supplementary/Table_S*.csv`, with `.tsv` copies) | Supplementary | Assembled from the files above when the Supplementary was built (30 November 2026); no script assembles them. Table S2 joins `siem_ablation_results.csv` and `ablation_sqlite_results.csv` without a released script (`paper1/field_deletion/README.md`). Table S3 is `ablation_sqlite_results.csv` with CRLF line endings. |
| The exhaustive cut\|F\| check over 3670 rules; 96 unit tests; 3442 / 314 for min\|S\| | §2.5, S5 | Printed to the console by steps 1, 4 and 5 of `core/run_core.py`; no per-rule file. The 314 rules were enumerated during the revision: `revision/review_checks/min_s_exhaustive.csv`, one row per rule. |
| The numbers of §3.5–3.7 marked "not released" above | | Produced by the scripts named, into files that hold per-event records and are not released for that reason. |
