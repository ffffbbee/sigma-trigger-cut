# Field-deletion test (Section 3.5, Table 7, Supplementary S6, Table S2)

The rules that SigmaHQ ships with regression-test events are evaluated on those events, first
as recorded and then with fields deleted. A deletion models a telemetry gap; no rule and no
value is changed. Two engines evaluate queries that pySigma generates from the rules:

- **Elasticsearch 8.17.0** (local container), running OpenSearch-Lucene queries as
  `query_string`;
- **SQLite**, an in-memory table.

## Engine versions

| Component | Version |
|---|---|
| Elasticsearch | 8.17.0, local container from `docker-compose.yml` |
| pySigma (Elasticsearch run) | 1.5.1 |
| pySigma OpenSearch backend | 2.0.3 |
| elasticsearch-py, luqum, pandas and the rest of the Elasticsearch run's environment | `versions.txt`, its `pip freeze` |
| pySigma (SQLite run) | not recorded at the time; reproduced on 2.0.3 (see below) |
| pySigma SQLite backend | not recorded at the time; reproduced on pySigma-backend-sqlite 2.1.1 (see below) |
| Processing pipelines (SQLite run) | none: `ablation_run.py` converts with `sqliteBackend()` and no pipeline |

The measurement itself (`core/`) uses pySigma 1.5.0. Both versions parse the corpus rules
alike, which is what the per-rule results these scripts read assume.

### Versions that reproduce the SQLite results

The versions of the SQLite run were not recorded. On 2026-11-09 the unmodified
`ablation_run.py` reproduced every row of `ablation_sqlite_results.csv` (Table S3) — the outcome
of each of the 501 single-field deletions, `event_min_drop`, the field roles and the
`baseline_no_match` row — in this environment:

| Component | Version |
|---|---|
| Python | 3.13.15 |
| pySigma | 2.0.3 |
| pySigma-backend-sqlite | 2.1.1 |
| processing pipelines | none |
| PyYAML | 6.0.3 |
| pandas | 3.1.1 |

The full `pip freeze` and the run are in `paper1/null_semantics/`. On Windows the run needs
forward slashes in rule paths (see "Changes to the scripts as handed over"); the check does this
with `run_posix_paths.py`, a wrapper around `glob.glob` that runs the script unchanged.

The table does **not** reproduce on pySigma 1.5.0 with pySigma-backend-sqlite 1.2.4, the newest
backend that installs beside pySigma 1.5.0. That backend writes the table as `<TABLE_NAME>`,
which the script does not replace, so no rule is evaluated. With the table name supplied, 23
single-field deletions come out silent where Table S3 has them fire: backend 1.2.4 writes a
negation as `NOT x`, which is `NULL` when `x` reads the deleted field, while backend 2.1.1 writes
`NOT COALESCE((x), 0)`, which is true there, as Sigma reads a filter on an absent field.
Backend 2.x requires pySigma 2.x.

## Inputs

Both scripts need two inputs:

- **a SigmaHQ checkout at `da9bb07d642a2826e89702445d32c795209ec108`**, the corpus commit of the
  paper. It holds the rules and `regression_data/`.
- **the per-rule results, `revision/t1_results_augmented.csv`.** It carries the same
  min|S|, cut|F|, necessary and possible fields as `core/results.csv` for all 3 757 rows.

## Files

| File | What it is | How it was produced |
|---|---|---|
| `siem_ablation.py` | the experiment: builds the events and their deletion variants, converts each rule, runs it on one engine, and records which variants fire and what the model predicts | written for the experiment |
| `docker-compose.yml` | the Elasticsearch 8.17.0 container (with Kibana) the Elasticsearch run used; security off, ports bound to 127.0.0.1 | written for the experiment |
| `siem_ablation_offline_reference.csv` | 869 variants of 238 events of 202 rules, evaluated by the script's offline Lucene evaluator | `python siem_ablation.py --sigma <checkout> --results revision/t1_results_augmented.csv --offline --out siem_ablation_offline_reference.csv` |
| `ablation_events.py` | event loading and flattening used by the SQLite run | written for the experiment |
| `ablation_run.py` | the SQLite run: first firing event per rule, every single-field deletion, and the smallest number of positive fields whose deletion silences that event | `python ablation_run.py --sigma <checkout> --results revision/t1_results_augmented.csv`, run from this directory; writes `ablation.json` |
| `ablation_sqlite_results.csv` | the SQLite results, 502 rows over 204 rules (203 firing, 1 without a firing event), one row per single-field deletion | flattened from `ablation.json`; the flattening code is not here (see below) |
| `siem_ablation_results.csv` | the Elasticsearch run: the same 869 variants, each with whether it fired in Elasticsearch 8.17.0 | `docker compose up -d`, then `python siem_ablation.py --sigma <checkout> --results revision/t1_results_augmented.csv --engine elastic --out siem_ablation_results.csv` |
| `versions.txt` | the `pip freeze` of the Elasticsearch run's environment | `pip freeze` in that environment |
| `Table_S2_field_deletion_per_variant.csv` | Table S2, the per-variant record of both engines: every variant with its rule, event, deleted fields, role and model prediction; the Elasticsearch outcome in `fires_elasticsearch`; and, for the single-field deletions on the first firing event, the SQLite outcome in `fires_sqlite` | `siem_ablation_results.csv` joined with `ablation_sqlite_results.csv`; the joining code is not here (see below) |

## How Table S2 relates to the engine outputs

Table S2 is `siem_ablation_results.csv` with the SQLite outcome added beside it. Every one of its
869 rows agrees with that file on all of the following:
- the variant (rule, event, deletion);
- the role of the deleted fields and the number deleted;
- whether the original event fires;
- the model's prediction;
- the Elasticsearch outcome: `fires_elasticsearch` equals `fires`.

All 492 of its `fires_sqlite` values agree with `ablation_sqlite_results.csv`. The code that
joined the two engines into the table is not released, so this agreement is how the join can be
checked.

## Changes to the scripts as handed over

`ablation_run.py` and `ablation_events.py` are the author's files with three changes, all to
inputs and none to the logic:

1. **The checkout.** It was hard-coded as `SIG='../sig/'` and is now `--sigma` in
   `ablation_run.py` and the first argument of `ablation_events.py`.
2. **The per-rule results.** They were read from an absolute path where the script ran and are
   now `--results`.
3. **The module name.** `from ev import …` is now `from ablation_events import …`, the name the
   module was handed over under.

The scripts open files without naming an encoding and build rule paths by string prefix, as
they did on the POSIX machine they ran on. On Windows, run them under WSL or with
`PYTHONUTF8=1`.

## What the files reproduce

Read off the released CSVs:

| Figure in the text | Read off the CSVs |
|---|---|
| Events firing in Elasticsearch | 223 of 238 (`siem_ablation_results.csv`) |
| Rules firing in Elasticsearch | 201 of 202 |
| Elasticsearch against the offline evaluator | 868 of 869 agree. The exception is `proc_creation_win_hktl_wsass.yml`, event 0, `drop:Hashes+Image`, where a bounded regular expression exceeds Lucene's determinization limit. |
| Necessary-field deletions on firing events | 257, all silent, from 183 rules |
| Filter-only deletions | 32 of 33 still fire (Elasticsearch); 32 of 35 still fire (SQLite) |
| Model predictions | 289 of 290 hold in Elasticsearch |
| SQLite necessary-field deletions | 238 of 238 silent |
| Single-field deletions with both an Elasticsearch and a SQLite result | 492, all agree: 236 necessary, 225 positive, 31 filter-only |

## Code that will not be released

Two steps between the engine outputs and the released tables have no code, and none will be
released:

- **The flattening of `ablation.json` into `ablation_sqlite_results.csv`.** `ablation_run.py`
  writes `ablation.json`, so a rerun gives the input of this step, and its single-field
  deletions can be compared with the CSV row by row.
- **The join of `siem_ablation_results.csv` and `ablation_sqlite_results.csv` into Table S2.**
  The agreement described above, on all 869 rows and all 492 SQLite outcomes, is how the table
  can be checked without it.

The versions of the SQLite run were not recorded at the time; `versions.txt` covers the
Elasticsearch run only. The versions that reproduce the SQLite results are under "Versions that
reproduce the SQLite results" above.
