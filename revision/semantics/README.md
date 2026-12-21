# Absence semantics: independent oracle, the eight `null` rules, NOT translation

A check made during the revision of computers-4790162, on the corpus at da9bb07. Under pySigma's
reading `field: null` is true when the field is absent, so a positive `null` atom cannot be killed
by deleting its field; the main measurement (`core/`) treats it as an ordinary check. This folder
recomputes the affected measures with an independent oracle and records how two pySigma versions
translate `NOT` over a nullable field.

Reference semantics: `exists: false` is true exactly when the field is absent and `exists: true`
when it is present (Sigma specification v2.1.0); `null` is true when the field is absent or null
(pySigma's reading); every other predicate is false on an absent field.

## Summary

Cut|F| stays 1 in all eight rules with a positive `null` on a necessary field; only the `null`
fields leave their families, and the corpus numbers move as in Section 5. One further finding is
listed under Section 6: on the two corpus rules with a positive `fieldref`, the main
measurement leaves the referenced field out of the family of minimum cuts (cut|F| = 1 in both,
unchanged).

## 1. What the existing verification compared

Only the cardinality. `core/verify_cutf.py` computes the semantic cut as the first k for which
some k-field set defeats the rule (`return k`, line 52) and compares that integer with the
integer `cut_fields(ms)` returns: line 85, `if ours == sem:`. No family of minimum cuts is built
or compared. The min|S| verifier, `core/verify_bruteforce.py`, likewise compares two integers,
line 104, `if bf == ours:`. Both verifiers also share the assumption under test: `fires()` in
`verify_cutf.py` (lines 26-27) makes every atom on a deleted field false, `null` included, so it
could not have caught the positive-`null` case.

## 2-3. Oracle and hand cases

`oracle.py` shares only PyYAML with the main code: its own condition parser (`and`, `or`, `not`,
parentheses, `1 of` / `all of` patterns, `them`), its own expansion of detection items and
modifiers (value lists, `|all`, `windash`, `base64offset`, `exists`, `fieldref`, `null`), De Morgan
down to the atoms, the reference semantics, and brute-force evaluation of every field subset by
increasing size (budget 2,000,000 subsets per rule; never reached on the corpus).
`run_cases.py`: **14 of 14 hand cases pass**, compared on families, reason codes, suppression
fields, min|S| and polarities (`cases/expected.json`). Case 14 has F positive and S negative, as
expected; its cut is undefined (`no_positive`), because the path `not S` alone survives deletion
of every field.

## 4. The eight rules (and the two vscode_tunnel rules)

Main measurement: `cut_f` and `necessary_fields` from `core/results.csv`; the family rebuilt from the
main code's antichain (`core/minsupport.minsets`, every field set of size cut_f meeting each minimal
set). Oracle: `oracle.py`. Every family below is a family of single fields (cut 1).

| Rule | main cut | main necessary_fields | oracle cut | oracle necessary | family changed | left the family |
|---|---|---|---|---|---|---|
| `web_webshell_regeorg.yml` | 1 | cs-method, cs-referer, cs-uri-query, cs-user-agent | 1 | cs-method, cs-uri-query | yes | {cs-referer}, {cs-user-agent} |
| `create_remote_thread_win_hktl_cactustorch.yml` | 1 | SourceImage, StartModule, TargetImage | 1 | SourceImage, TargetImage | yes | {StartModule} |
| `aws_cloudtrail_bucket_deleted.yml` | 1 | errorCode, eventName | 1 | eventName | yes | {errorCode} |
| `aws_cloudtrail_guardduty_detector_deleted_or_updated.yml` | 1 | errorCode, eventName, eventSource | 1 | eventName, eventSource | yes | {errorCode} |
| `aws_cloudtrail_ssm_malicious_usage.yml` | 1 | errorCode, eventName, eventSource | 1 | eventName, eventSource | yes | {errorCode} |
| `aws_cloudtrail_vpc_flow_logs_deleted.yml` | 1 | errorCode, eventName | 1 | eventName | yes | {errorCode} |
| `azure_ad_risky_sign_ins_with_singlefactorauth_from_unknown_devices.yml` | 1 | AuthenticationRequirement, DeviceDetail.trusttype, RiskState, Status | 1 | AuthenticationRequirement, RiskState, Status | yes | {DeviceDetail.trusttype} |
| `image_load_win_signed_dll_no_metadata.yml` | 1 | Company, Description, FileVersion, OriginalFileName, Product, SignatureStatus, Signed | 1 | SignatureStatus, Signed | yes | {Company}, {Description}, {FileVersion}, {OriginalFileName}, {Product} |
| `proc_creation_win_vscode_tunnel_execution.yml` (vscode, extra) | 1 | CommandLine | 1 | CommandLine | no | — |
| `proc_creation_win_vscode_tunnel_renamed_execution.yml` (vscode, extra) | 1 | CommandLine | 1 | CommandLine | no | — |

In `compare.json`, `in_task_list` marks these eight rules.

Confirmed: cut|F| = 1 in all eight; for the four AWS rules {errorCode} leaves the family and
{eventName} stays (with {eventSource} where the rule has it). No set entered any family. The two
`vscode_tunnel` rules have positive `null` on `OriginalFileName`, which is not in their cut; their
family {CommandLine} is unchanged. These ten are all the corpus rules with a positive absence atom
(`compare.json`, `rules_with_positive_absence_atoms`).

## 5. Corpus-level numbers, before and after correcting the eight rules

| | before | after |
|---|---|---|
| distinct necessary fields | 300 | 298 (gone: DeviceDetail.trusttype, errorCode) |
| rule–field instances | 5331 | 5318 |
| HHI over necessary-field instances (sum of squared shares) | 0.0770 (0.076992) | 0.0774 (0.077365) |
| rules with at least one necessary field | 3451 | 3451 |
| cut\|F\| = 0/1/2/3/4/5/6/7 | 86/3451/147/46/18/6/1/1 | unchanged |

One rule, `proc_creation_win_susp_service_tamper.yml`, has no cut in `results.csv` (antichain over the
cap); the oracle, which does not build the antichain, gives it cut 1, family {CommandLine}.
The 86 undefined cuts, by the oracle's reason: 82 `keyword_path` (78 with no positive field at all,
4 with a keyword path beside field-bound checks) and 4 `no_positive`: the 78/4/4 breakdown,
unchanged. No rule becomes `absence_path`.

## 6. Random check of ordinary rules

Pool: 3584 rules with a defined cut and no absence atom anywhere (positive or negated); seed
20261218; 100 drawn (list in `compare.json`). **0 mismatches** of family or cardinality.

Beyond the sample, the whole corpus was compared (`oracle_corpus.csv`): of the 3668 rules with no
absence atom, 3665 agree on the whole family. The other three:
- `file_delete_win_delete_own_image.yml` (`TargetFilename|fieldref: Image`): main {TargetFilename},
  oracle {Image}, {TargetFilename};
- `proc_creation_win_susp_parent_execute_itself.yml` (`Image|fieldref: ParentImage`): main {Image},
  oracle {Image}, {ParentImage};
- `proc_creation_win_susp_service_tamper.yml`: no family on the main side (antichain over the cap).
The first two are hand case 13 in the corpus: `fieldref` reads a second field, and an event without it
cannot match, but the main code binds the atom to its first field only. cut|F| stays 1, and the
referenced fields (Image, ParentImage) are already necessary elsewhere in the corpus, so the counts of
Section 5 change by +2 rule–field instances if corrected; not applied here.
79 rules have suppression fields (`not F: null` or the like); listed in `oracle_corpus.csv`.

## 7. NOT translation

Details and verbatim queries in `not_translation.md`. pySigma 1.5.0 has backend 1.2.4, pySigma 2.0.3
has 2.1.1; neither offers a `presence_field` option.
- Backend 1.2.4 translates `not` as bare `NOT (...)`, with no `IS NULL` guard: over an absent field
  the filter is NULL, NOT NULL is NULL, and the row is dropped although Sigma would fire.
- Backend 2.1.1 translates it as `NOT COALESCE((...), 0)`: still no `IS NULL` guard, but a null-safe
  wrap that reads an unknown filter as false, so the rule fires as Sigma requires.
The two telemetry experiments are on different sides of this: the collection profiles were evaluated with
backend 1.2.4 (`paper1/telemetry/stage3_evaluate.py`), the field deletion with backend 2.1.1
(`paper1/telemetry/stage4_field_deletion.py`). Both read an absent field as NULL, and they agree on filters
of the form `field: null`. The evidence behind this paragraph quotes single events and is not in
this repository.
Rules: `proc_creation_win_svchost_uncommon_command_line_flags.yml` (a `null` and an `''` filter: an
absent CommandLine makes the `null` filter true and suppresses the rule in both versions), and
`posh_ps_web_request_cmd_and_cmdlets.yml`, one of the 23 rules of Table S12 that changed through NULL
handling only, with the ordinary negated predicate `Path|startswith`.

## Files and commands

`oracle.py`, `run_cases.py`, `cases/` (14 YAML and `expected.json`), `compare.py` → `compare.json`,
`oracle_corpus.csv`; `not_translation.py` → `not_translation_pysigma-1.5.0.json`,
`not_translation_pysigma-2.0.3.json`, `not_translation.md`. With `core/requirements.txt` and the
corpus checkout: `python revision/semantics/run_cases.py`, then
`python revision/semantics/compare.py`; `not_translation.py` once in each environment of
`paper1/null_semantics/requirements_pysigma-*.txt` (see its docstring).
