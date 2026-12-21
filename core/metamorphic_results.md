# Metamorphic testing of min|S| and cut|F|

Registered in `metamorphic_preregistration.md` before the run. Corpus root `corpus/sigma-corpus`, seed 20260829, N = 25 per operator or the whole pool where smaller.

Baseline reproduced for 3756 rules; 0 excluded because the reloaded document did not reproduce `results.csv` exactly.

| Operator | Edit | Prediction | Pool | N | Holds |
|---|---|---|---:|---:|---:|
| O1 | conjunct on an already-bound field | min|S| +1; cut|F| = 1 | 3674 | 25 | 25 / 25 |
| O2 | conjunct on a disjoint field | min|S| +1; cut|F| = 1 | 3756 | 25 | 25 / 25 |
| O3 | `all of S*` to `1 of S*`, disjoint selectors | min|S| down; cut|F| up | 325 | 25 | 25 / 25 |
| O4 | disjoin a branch on a disjoint field | cut|F| = before + 1 | 3451 | 25 | 25 / 25 |
| O5 | add a 2-atom filter under negation | min|S| unchanged; escape +2 | 3756 | 25 | 25 / 25 |
| O6 | duplicate an existing atom | both unchanged | 3688 | 25 | **23 / 25** |
| O7 | graft an M/M* shape | cut|F| = 2; f no longer necessary | 1039 | 25 | 25 / 25 |
| O6b | duplicate an entailed atom (supplement to O6) | both unchanged | 772 | 25 | 25 / 25 |
| O8 | flip a list-valued field to `|all` (post-hoc supplement) | min|S| +(k-1); cut|F| unchanged | 393 | 25 | **23 / 25** |
| O8b | flip a list-valued field to `|all`, no key collision (supplement to O8) | min|S| +(k-1); cut|F| unchanged | 334 | 25 | 25 / 25 |

## Deviations

- **O6** `rules/windows/process_creation/proc_creation_win_hktl_certify.yml` — min|S| 1->1, cut|F| 4->1
- **O6** `rules/windows/process_creation/proc_creation_win_pua_frp.yml` — min|S| 1->1, cut|F| 3->1
- **O8** `rules-emerging-threats/2022/Malware/SocGholish/proc_creation_win_malware_socgholish_fakeupdates_activity.yml` — min|S| 7->8 (k=6), cut|F| 1->1
- **O8** `rules/linux/process_creation/proc_creation_lnx_bpf_kprob_tracing_enabled.yml` — min|S| 3->2 (k=2), cut|F| 1->1

No figure is averaged across operators: the predictions are deterministic, so a mean would not summarise them (see the registration).

## O3 pool accounting

The operator needs the quantified selectors to bind disjoint fields.

- 325 — applicable
- 281 — selectors share a field
- 6 — a selector binds no field (keywords)
- **612 rules of shape `all of S*` in total**

Rewriting all 281 of the shared-attribute rules as `1 of` anyway:

- 137 still fall to a single attribute — the shared attribute stays necessary, so the disjunction buys no resistance
- 144 do gain resistance, their blocks sharing an attribute that is not present in every branch
- 0 end with a cut no larger than before
- 0 leave the transversal budget or fail to analyse

| rule | attribute still necessary | min\|S\| | cut\|F\| |
|---|---|---:|---:|
| `web_cve_2014_6287_hfs_rce.yml` | `cs-uri-query` | 2 -> 1 | 1 -> 1 |
| `web_cve_2020_0688_msexchange.yml` | `cs-uri-query` | 3 -> 1 | 1 -> 1 |
| `web_cve_2021_22893_pulse_secure_rce_exploit.yml` | `cs-uri-query` | 2 -> 1 | 1 -> 1 |

Sharing an attribute is therefore not sufficient on its own. What decides the outcome is whether the shared attribute lies on every satisfying path: where it does the rule still falls to one edit, where the sharing is only partial the disjunction buys real resistance.

The rules tested are the sample pinned in `metamorphic_sample.json`.

Per-mutation results, one row each: `metamorphic_results_per_rule.csv` (250 rows).
