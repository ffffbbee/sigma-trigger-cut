# Mechanism B and the SQLite field-deletion test of Paper 1

Question (2026-11-09): did SQL's three-valued logic — `NOT x` is `NULL` when `x` reads an absent
field, so the event is not selected, while Sigma reads a filter on an absent field as not
matching and `not filter` as true — change any outcome of Paper 1's SQLite field-deletion test
(Table S3 = `paper1/field_deletion/ablation_sqlite_results.csv`; the copy at the repository root,
`Table_S3_field_deletion_sqlite.csv`, has the same content with CRLF line endings)?
Found in Stage 3 of the telemetry study (Supplementary S7–S9).

Nothing in `paper1/` was changed by this check.

## Answer

**No.** Table S3 was produced by a SQLite backend that writes a negation as
`NOT COALESCE((x), 0)`, which is true on an absent field. The unmodified `ablation_run.py`
reproduces every row of Table S3 on pySigma 2.0.3 with pySigma-backend-sqlite 2.1.1, and mechanism
B occurs in none of them. On pySigma 1.5.0 with backend 1.2.4 (the Stage 3 environment) the script
does not run, and with its table name supplied 23 rows differ from Table S3, every one of them by
mechanism B.

| Environment | `ablation_run.py` as released | Rows equal to Table S3 | Mechanism B |
|---|---|---|---|
| pySigma 2.0.3, backend 2.1.1 | runs: 203 `ok`, 1 `baseline_no_match` | **502 of 502** (outcome, `event_min_drop`, field role) | 0 |
| pySigma 1.5.0, backend 1.2.4 | fails on all 204 rules: the backend writes `SELECT * FROM <TABLE_NAME>`, which the script does not replace | 0 | — |
| same, table name set to `logs` (`semantics_check.py`) | — | 476 of 499; 2 rules fail (`Expression tree is too large`) | 23 rows: 22 filter-only, 1 positive |

Of the 23 rows, 22 are confirmed by rewriting every condition on the deleted field to its Sigma
value on an absent field: the rewritten query fires. The 23rd,
`win_security_explicit_credential_local_logon`, `SubjectUserName`, goes through a field
reference (`SubjectUserName=TargetUserName`) inside the `NOT`, which the rewrite does not handle;
read off the query, it is the same mechanism.

### The three filter-only exceptions of Table S3 (32 of 35 fire)

None is mechanism B. Each rule has a filter `field: null`; deleting the field makes
`field IS NULL` true, the filter matches and the rule is silent — as Sigma reads it too.

| Rule | Deleted field | Filter | Elasticsearch |
|---|---|---|---|
| `registry_set_susp_user_shell_folders` | `Details` | `filter_main_details_null: Details: null` | silent too: the one Elasticsearch filter-only exception (32 of 33) and the one failed model prediction (289 of 290) |
| `proc_creation_win_susp_cross_user_process_spawn` | `User` | `filter_optional_user_null: User: null` | not in the Elasticsearch run: the Lucene backend does not convert `fieldref` (`SigmaFeatureNotSupportedByBackendError`) |
| same rule | `ParentUser` | `filter_optional_parent_null: ParentUser: null` | as above |

### SQLite against the reference evaluator

No disagreement. All 492 single-field deletions that have both a SQLite and an Elasticsearch
outcome (Table S2) agree with the offline reference evaluator and with Elasticsearch. The other
10 SQLite rows have no reference: `win_security_explicit_credential_local_logon` (6 rows) and
`proc_creation_win_susp_cross_user_process_spawn` (3 rows), both with `fieldref`, which the
Lucene backend does not convert, and the `baseline_no_match` row. The one disagreement in the
whole test, `proc_creation_win_hktl_wsass`, is Elasticsearch against the offline evaluator.

### Side finding: pyparsing

pySigma 1.5.0 with pyparsing 3.3.3 fails to convert 52 of the 204 rules
(`'str' object is not callable` while parsing the condition); with pyparsing 3.3.2, the version in
`core/environment/pip-freeze-verify.txt` and in `.venv-telemetry`, it converts all of them.
`core/requirements.txt` therefore pins pyparsing 3.3.2.

## Files

| File | What it is |
|---|---|
| `run_posix_paths.py` | runs `paper1/field_deletion/ablation_run.py` unmodified, with `glob.glob` returning forward slashes. The script cuts rule paths by string prefix; on Windows the backslashes after the prefix make every lookup in `--results` miss, so `event_min_drop` and the field roles come out empty. Nothing else changes. |
| `compare_with_table_s3.py` | compares the `ablation.json` of a run with Table S3: outcome of every single-field deletion and the status of every rule |
| `semantics_check.py` | per Table S3 row: the outcome as the installed backend gives it, and with Sigma's reading of the absent field |
| `requirements_pysigma-2.0.3.txt`, `requirements_pysigma-1.5.0.txt` | `pip freeze` of the two environments (Python 3.13.15) |
| `results/pysigma-2.0.3/`, `results/pysigma-1.5.0/` | per environment: `ablation_run.log`, `ablation.json` (2.0.3 only; 1.5.0 writes one with every rule failed), `compare_with_table_s3.txt`, `semantics_check.json`, `semantics_check.txt` |

## Reproduce

From the repository root, with `corpus/sigma-corpus` at `da9bb07d642a2826e89702445d32c795209ec108`
and an environment built from one of the requirements files (`PYTHONUTF8=1` on Windows):

```sh
D=paper1/null_semantics; V=pysigma-2.0.3        # or pysigma-1.5.0
(cd $D/results/$V && python ../../run_posix_paths.py ../../../../paper1/field_deletion/ablation_run.py \
    --sigma ../../../../corpus/sigma-corpus --results ../../../../revision/t1_results_augmented.csv > ablation_run.log)
python $D/compare_with_table_s3.py $D/results/$V/ablation.json paper1/field_deletion/ablation_sqlite_results.csv
python $D/semantics_check.py . $D/results/$V/semantics_check.json --corpus corpus/sigma-corpus --results <telemetry results>
```

`semantics_check.py` imports `absent_as_sigma` from `paper1/telemetry/stage3_analyse.py`. That
import reads `stage1_addendum.json` from the folder given as `--results` (see
`paper1/telemetry/README.md`); the file is released, so `paper1/telemetry/results` will do.
