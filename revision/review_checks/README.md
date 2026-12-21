# Recounts made during the revision of computers-4790162

Run `min_s_exhaustive.py`, then `review_checks.py`, which writes this file. They read released tables and the corpus at da9bb07, and run nothing on
telemetry. Two sections aggregate per-event results that are not released (see the docstring). All intervals are 95%.

| Subject | Result |
|---|---|
| excluded rule | it has min\|S\| = 3 and cut\|F\| = 1; with it the share is 3,452/3,757 = 91.88%, unchanged |
| min\|S\| | the 314 rules are now enumerated exhaustively: min\|S\| agrees in 314 of 314 |
| undecided compatibility | share with cut\|F\| = 1 lies between 91.88% and 91.96% |
| P2b by mechanism | where P2b removed a field, E1 finds 0 of 133 lost rules and E1+F 129 |
| filters and the active branch | recall 0.865 (cuts), 0.899 (with `null` filters), 0.997 (with the active branch too) |
| rule-level uncertainty | rule-level intervals for the 90% and 63% recall |
| atoms and fields | 941 of 3451 rules with cut\|F\| = 1 have an atom-level minimum cut of 2 or more |

## The 314 rules

**Why they were not enumerated.** The check had two fixed limits, at most 18 positive atoms and subsets of at most six. They concern **min|S|** only; the
exhaustive check of cut|F| covers all 3670 rules with a defined cut. 292 rules have more than 18 atoms (up to 4,432), mostly long value lists, and 22
need more than six atoms at once. The atom limit guards against 2^n subsets, but that is not the cost of this check: to establish min|S| = k only the subsets
smaller than k have to be examined. The limits were a setting, not a property of the method.

**Now enumerated** (`min_s_exhaustive.py`). For every one of the 314 rules, all subsets of fewer than k atoms were evaluated and none satisfies the condition, and one subset
of k atoms does. **min|S| agrees in 314 of 314**; 4,253,442 subsets in all, at most 1,091,059 for one rule. With the 3442 rules checked before, the
enumeration covers all 3,756 evaluated rules. Per rule: `min_s_exhaustive.csv`.

There is no limit on the number of subsets in the script, and the number evaluated equals the full count of the sizes below k for every rule. If the sizes up to and
**including** k were enumerated, 310 rules would stay within 10 million subsets and four would not. That last size is not needed for the proof: one satisfying subset of
size k is enough. The four, all of which agree:

| Rule | Atoms | min\|S\| = k | Subsets smaller than k (all evaluated) | Subsets up to and including k |
|---|---:|---:|---:|---:|
| `proc_creation_win_curl_download_susp_file_sharing_domains.yml` | 72 | 5 | 1,091,059 | 15,082,603 |
| `proc_creation_win_wget_download_susp_file_sharing_domains.yml` | 71 | 5 | 1,031,347 | 14,051,256 |
| `proc_creation_lnx_mal_shai_hulud_malicious_npm_package_installation.yml` | 1,093 | 3 | 597,872 | 217,626,138 |
| `proc_creation_win_mal_shai_hulud_malicious_npm_package_installation.yml` | 1,093 | 3 | 597,872 | 217,626,138 |

What it shares with the main code is the pySigma parse tree and the definition of an atom, so it tests the algorithm, not the parsing. The separate parser of
`revision/semantics/oracle.py` gives the same min|S| in 314 of 314 (`min_s_314.csv`).

## The excluded rule

`proc_creation_win_susp_service_tamper.yml` has 252 positive atoms. The main algorithm stops because it stores every minimal path and there are more than 20,000. Neither
measure needs that list: enumeration gives min|S| = 3, and the oracle gives cut|F| = 1. With the rule included, 3,452/3,757 = 0.9188 of the rules have cut|F| = 1, against 3,451/3,756 = 0.9188.

## The 111 rules with undecided compatibility

Their cuts: 108 rules have cut|F| = 1 and 3 have cut|F| = 2. Removing infeasible paths can only lower a cut, so at most 3 rules can move to 1:

- lower bound 3,451/3,756 = 0.9188; upper bound 3,454/3,756 = 0.9196.

This covers incompatible predicates only. Implication is a separate question (Section 3.1 of the paper).

## P2b by mechanism (498 rules, backend 1.2.4)

| Lost rules | Rules | E0 (exact interval) | E1 | E1+F |
|---|---:|---:|---:|---:|
| event only | 299 | 188/299 = 0.629 (0.571-0.684) | 197/299 = 0.659 (0.602-0.712) | 273/299 = 0.913 (0.875-0.942) |
| field and event | 125 | 0/125 = 0.000 (0.000-0.029) | 0/125 = 0.000 (0.000-0.029) | 122/125 = 0.976 (0.931-0.995) |
| field only | 8 | 0/8 = 0.000 (0.000-0.369) | 0/8 = 0.000 (0.000-0.369) | 7/8 = 0.875 (0.473-0.997) |
| NULL semantics | 2 | 0/2 = 0.000 (0.000-0.842) | 0/2 = 0.000 (0.000-0.842) | 0/2 = 0.000 (0.000-0.842) |
| field lost, with or without event | 133 | 0/133 = 0.000 (0.000-0.027) | 0/133 = 0.000 (0.000-0.027) | 129/133 = 0.970 (0.925-0.992) |
| all lost rules | 434 | 188/434 = 0.433 (0.386-0.481) | 197/434 = 0.454 (0.406-0.502) | 402/434 = 0.926 (0.898-0.949) |

The first four rows add up to the last. **Sections 3.7 and 5 say that metadata give 0.45 where the event arrives without the required field.** That is not
what 0.45 measures: it is the recall over all 434 lost rules. Where a field was lost, metadata find none.

## Filters and the active branch (18,601 deletions, 919 rules, backend 2.1.1)

| Deletions | Prediction | Recall | False positives |
|---|---|---:|---:|
| D-single | cuts | 8,940/9,884 = 0.9045 | 0 |
| D-single | cuts + null filters | 8,940/9,884 = 0.9045 | 0 |
| D-single | active branch | 9,849/9,884 = 0.9965 | 0 |
| D-single | active branch + null filters | 9,849/9,884 = 0.9965 | 0 |
| D-single | naive (any positive field) | 9,884/9,884 = 1.0000 | 3,927 |
| D-pair | cuts | 351/560 = 0.6268 | 0 |
| D-pair | cuts + null filters | 351/560 = 0.6268 | 0 |
| D-pair | active branch | 559/560 = 0.9982 | 0 |
| D-pair | active branch + null filters | 559/560 = 0.9982 | 0 |
| D-pair | naive (any positive field) | 560/560 = 1.0000 | 1,003 |
| D-cut | cuts | 577/577 = 1.0000 | 0 |
| D-cut | cuts + null filters | 577/577 = 1.0000 | 0 |
| D-cut | active branch | 577/577 = 1.0000 | 0 |
| D-cut | active branch + null filters | 577/577 = 1.0000 | 0 |
| D-cut | naive (any positive field) | 577/577 = 1.0000 | 0 |
| D-filter | cuts | 0/384 = 0.0000 | 0 |
| D-filter | cuts + null filters | 384/384 = 1.0000 | 0 |
| D-filter | active branch | 0/384 = 0.0000 | 0 |
| D-filter | active branch + null filters | 384/384 = 1.0000 | 0 |
| D-filter | naive (any positive field) | 0/384 = 0.0000 | 0 |
| all | cuts | 9,868/11,405 = 0.8652 | 0 |
| all | cuts + null filters | 10,252/11,405 = 0.8989 | 0 |
| all | active branch | 10,985/11,405 = 0.9632 | 0 |
| all | active branch + null filters | 11,369/11,405 = 0.9968 | 0 |
| all | naive (any positive field) | 11,021/11,405 = 0.9663 | 4,930 |

- *null filters*: the deleted field makes a `field: null` filter true. It is derived from the rule and the deleted field.
- *active branch*: only the paths that the event satisfies are used. **It needs the event itself**, so it is a diagnostic, not a prediction before
  deployment. Its evaluator was corrected after the first run (Supplementary S7), so it must not be called pre-registered.
- For 50 deletions the stored active-branch prediction is empty (it could not be computed); they count as "not predicted", and 33 of them silenced the rule.
- The 36 remaining misses: `proc_creation_win_susp_parent_execute_itself.yml` 20, `proc_creation_win_plink_port_forwarding.yml` 10, `net_connection_win_wscript_cscript_local_connection.yml` 3, `proc_creation_win_mshta_susp_pattern.yml` 3.

## Rule-level uncertainty of the cut prediction

| Deletions | Recall | Rules | Cluster bootstrap over rules | Rules with every silenced case predicted (exact interval) |
|---|---:|---:|---:|---:|
| D-single | 8,940/9,884 = 0.9045 | 900 | 0.887-0.920 | 692/900 = 0.7689 (0.740-0.796) |
| D-pair | 351/560 = 0.6268 | 58 | 0.489-0.766 | 38/58 = 0.6552 (0.519-0.775) |

10,000 resamples, seed 20261218; only silenced cases enter a recall, so only rules with at least one are counted.

## Cuts over atoms and over fields

| | atom-level minimum cut = 1 | atom-level minimum cut >= 2 |
|---|---:|---:|
| cut\|F\| = 1 | 2510 | 941 |
| cut\|F\| >= 2 | 0 | 219 |

The classical minimum cut set of the fault tree, taken over atoms, calls 941 rules (27.3% of the 3451) robust to any single failure, although the
loss of one field silences them. The zero is by construction: an atom common to all paths makes its field necessary. Per rule: `atom_vs_field_cut.csv`.

## Section 3.2: share of the five leading fields

51.02% (2720/5331) becomes 51.15% (2720/5318) if the 13 positive-`null` instances are removed. None of them is on the five fields.
