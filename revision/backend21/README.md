# The collection-profile results under the 2.x stack, by a real run

A check made during the revision of computers-4790162. The published profile results (Sections 3.6 and 3.7) were computed with SQLite backend 1.2.4, the field
deletion of Section 3.5 with 2.1.1. Here the profile experiment is run again on the 2.x stack.

**Comparable subset: 483 of 498 rules (97.0%).** The other 15 are too few to weaken the check much, but they are exactly the
rules whose P1 baseline the backend changes, so their effect shows only in views (ii) and (iii).

## Verdict of item 0: unchanged

On the 483 rules every quantity of the criterion has the same counts under both versions once the two rules of the NULL-semantics
group are set aside, and with them the only differences come from those two rules. 200 predictions are corrected in both versions.
**New errors: 0** in all three views. The readings of the criterion were written before the run (`CRITERION.md`).

| Quantity | 1.2.4, same 483 rules | 2.1.1 (this run) | difference |
|---|---:|---:|---:|
| rules | 483 | 483 | 0 |
| P1 firings | 16,634 | 16,634 | 0 |
| rules lost under P2 | 458/483 = 0.948 | 458/483 = 0.948 | 0 |
| rules lost under P3 | 50/483 = 0.104 | 50/483 = 0.104 | 0 |
| rules lost under P2b | 419/483 = 0.867 | 417/483 = 0.863 | -0.004 |
| firings lost under P2b | 15,059 | 15,041 | -18 |
| recall at E0 | 183/419 = 0.437 | 183/417 = 0.439 | +0.002 |
| recall at E1 | 192/419 = 0.458 | 192/417 = 0.460 | +0.002 |
| recall at E1+F | 392/419 = 0.936 | 392/417 = 0.940 | +0.004 |
| predictions corrected, E1 to E1+F | 200 | 200 | 0 |
| new errors | 0 | 0 | 0 |
| lost rules: field absent only | 8 | 8 | 0 |
| lost rules: field absent and event not collected | 123 | 123 | 0 |
| lost rules: event not collected only | 286 | 286 | 0 |
| lost rules: NULL semantics | 2 | 0 | -2 |

Without the two NULL-semantics rules (481 rules) the two columns are identical: recall at E1 192/417 = 0.460, at E1+F
392/417 = 0.940, lost 456/481 (P2), 417/481 (P2b), 50/481 (P3). The stricter reading of "identical P1 firings"
(all of D1-D3, not only the paired runs) leaves 482 rules and the same verdict.

**The check is against the whole 2.x stack** (pySigma, backend and both pipelines), not against the translation of `NOT` alone.

## What changes a statement of the paper

1. **Section 3.7, "All the lost firings under ... P3 (3498) are explained by the event not being collected" does not hold word for word under
   2.1.1.** In the full paired sample 3,659 of 3,663 lost firings have that cause and **4 do not** (6 of 5,416 in the full pool). All belong to
   `net_connection_win_office_outbound_non_local_ip.yml`. P1 removes the host names of Sysmon event 3 (`DnsLookup=False`) and P3 keeps
   them. With a null-safe `NOT` the rule fires under P1 because its filter cannot see the host name; under P3 the filter sees it and
   excludes the event. Checked on the rows (`check_office_hostnames.py`; the event numbers are its arguments): all six events go to `*.deploy.static.akamaitechnologies.com`, port 443,
   and the query returns them without the host name and returns none with it. The rule itself is kept under P3, so no rule count is affected.
2. **The "NULL semantics" group disappears** (2 rules, 18 firings). Both rules are **kept** under P2b, not lost by another mechanism:
   `proc_creation_win_powershell_susp_child_processes.yml` (fires on 17 of its 39 paired events) and `proc_creation_win_rundll32_parent_explorer.yml`
   (1 of 1).
3. No other conclusion changes. P2b loses 437/507 = 0.862 of the rules instead of 434/498 = 0.871, P3 107/919 = 0.116 of the full pool instead of 103/905 = 0.114.
   Section 4.4 says no recomputation was made for P3; item 2 is that recomputation. Its "28 rules, 23 of them only through NULL
   handling, 87.1 to 86.2%" is confirmed for P2b.

## 1. Full pool under P1

| Quantity | 1.2.4 (published) | Hand-wrapped estimate | 2.1.1 (this run) | difference, 2.1.1 - 1.2.4 |
|---|---:|---:|---:|---:|
| rules that fire | 905 | 915 | 919 | +14 |
| firings | 42,711 | 43,794 | 43,849 | +1,138 |
| rules firing only under this version | 0 | | 14 | |
| rules firing without any profile | 954 | | 968 | +14 |
| of these, silent under P1 | 49 = 0.051 | | 49 = 0.051 | +0 |

No rule fires only under 1.2.4. The 14 that fire only under 2.1.1:

| Rule | P1 firings | on paired runs | Cause |
|---|---:|---:|---|
| `create_remote_thread_win_powershell_generic.yml` | 194 | 89 | backend: wrapping of `NOT` only |
| `create_remote_thread_win_susp_uncommon_source_image.yml` | 1 | 1 | backend: wrapping of `NOT` only |
| `driver_load_win_vuln_drivers.yml` | 4 | 0 | backend: 1.2.4 query exceeds SQLite's expression depth, never evaluated |
| `image_load_dll_dbghelp_dbgcore_susp_load.yml` | 4 | 4 | backend: wrapping of `NOT` only |
| `image_load_dll_vss_ps_susp_load.yml` | 4 | 4 | backend: wrapping of `NOT` only |
| `image_load_wsman_provider_image_load.yml` | 27 | 22 | backend: wrapping of `NOT` only |
| `net_connection_win_adws_unusual_connection.yml` | 51 | 22 | backend: `Initiated=true` unquoted in 1.2.4 |
| `net_connection_win_python.yml` | 14 | 10 | backend: wrapping of `NOT` only |
| `net_connection_win_rundll32_net_connections.yml` | 12 | 5 | backend: wrapping of `NOT`; IPv6 ranges are also written differently, with no effect on the count |
| `net_connection_win_susp_initiated_uncommon_or_suspicious_locations.yml` | 48 | 7 | backend: wrapping of `NOT` only |
| `proc_access_win_lsass_uncommon_access_flag.yml` | 60 | 4 | backend: wrapping of `NOT` only |
| `proc_creation_win_susp_emoji_usage_in_cli_3.yml` | 1 | 1 | backend: 1.2.4 query exceeds SQLite's expression depth, never evaluated |
| `win_appxpackaging_server_full_trust_package_installation.yml` | 5 | 0 | backend: `HasFullTrust=true` unquoted in 1.2.4 |
| `win_mssql_failed_logon_from_external_network.yml` | 10 | 0 | backend: wrapping of `NOT` only |

**Against the hand-wrapped estimate.** All 10 named rules are confirmed, and all 25 affected rules (10 missing, 15 partly) have
exactly the estimated number of firings. The estimate differs from the real run in seven rules, none of them through NULL:
four enter (`win_appxpackaging_server_full_trust_package_installation` 5, `driver_load_win_vuln_drivers` 4,
`net_connection_win_adws_unusual_connection` 51, `proc_creation_win_susp_emoji_usage_in_cli_3` 1; +61) and three have two firings fewer each
(`image_load_side_load_vcruntime140`, `proc_creation_win_regsvr32_flags_anomaly`, `registry_delete_removal_com_hijacking_registry_key`; -6). Together +55 = 43,849 - 43,794.

The pool and every P1 firing equal those of the field-deletion experiment (Stage 4, 919 rules) as sets.

## 2. P3 on the full pool

| Quantity | 1.2.4 (published) | 2.1.1 (this run) | difference |
|---|---:|---:|---:|
| rules in the pool | 905 | 919 | +14 |
| rules lost under P3 | 103/905 = 0.114 | 107/919 = 0.116 | +0.003 |
| share lost, 95% Wilson interval | 11.4% (9.5-13.6) | 11.6% (9.7-13.9) |  |
| firings lost | 5,027 | 5,416 | +389 |
| recall at E0 and E1 | 43/103 = 0.417 | 47/107 = 0.439 | +0.022 |
| misses at E1, all partial collection | 60 | 60 | 0 |
| paired sample: rules lost | 52/498 = 0.104 | 56/507 = 0.110 | +0.006 |
| paired sample: misses at E1, all partial collection | 20 | 21 | +1 |
| rules / firings gained under P3 | 6 / 1,689 | 5 / 1,675 | -1 / -14 |

Four rules are lost in addition, all new to the pool: `image_load_dll_dbghelp_dbgcore_susp_load`, `image_load_dll_vss_ps_susp_load`,
`image_load_wsman_provider_image_load`, `proc_access_win_lsass_uncommon_access_flag`. No published loss is reversed. The published "20 misses" are those of the
paired sample; the full pool has 60 in both versions. Every miss is partial collection in both. **The conclusion of Section 3.7 on P3 does not
change**, apart from the wording in point 1 above.

## 3. P2b on the paired sample

### View (iii): the full paired sample

| Quantity | 1.2.4 (published) | 2.1.1 (this run) | difference |
|---|---:|---:|---:|
| rules | 498 | 507 | +9 |
| P1 firings | 16,915 | 17,341 | +426 |
| rules lost under P2b | 434/498 = 0.871 | 437/507 = 0.862 | -0.010 |
| firings lost under P2b | 15,340 | 15,651 | +311 |
| recall at E0 | 188/434 = 0.433 | 197/437 = 0.451 | +0.018 |
| recall at E1 | 197/434 = 0.454 | 206/437 = 0.471 | +0.017 |
| recall at E1+F | 402/434 = 0.926 | 411/437 = 0.941 | +0.014 |
| predictions corrected, E1 to E1+F | 205 | 205 | 0 |
| new errors | 0 | 0 | 0 |
| lost rules: field absent only | 8 | 8 | 0 |
| lost rules: field absent and event not collected | 125 | 128 | +3 |
| lost rules: event not collected only | 299 | 301 | +2 |
| lost rules: NULL semantics | 2 | 0 | -2 |

Exact McNemar test, E1 against E1+F: 205 / 0 discordant rules in both versions, p = 3.9 x 10^-62. E0 against E1: 9 / 0, p = 0.0039, in both.
The 205 are not the same rules: `proc_creation_win_regsvr32_flags_anomaly` left and `proc_creation_win_susp_emoji_usage_in_cli_3` entered. The split also moves: 7 / 122 / 76 under 1.2.4 and 7 / 124 / 74 under 2.1.1 (field absent only / both / event only).
Misses at E1+F: 32 under 1.2.4 and 26 under 2.1.1. The six that went are the six rules Supplementary S9 attributes to NULL semantics; all six are now
kept. No new miss appears. The 26 left: 18 value mismatches, 5 field absent, 3 older EventIDs. One rule moves between the first two
groups (`proc_creation_win_rundll32_uncommon_dll_extension`).

**507 equals the hand-wrapped figure by coincidence.** The estimate was 498 + 9. The real run is 498 - 2 + 11: the same nine enter, and also
`net_connection_win_adws_unusual_connection` (Boolean) and `proc_creation_win_susp_emoji_usage_in_cli_3` (expression depth), while
`image_load_side_load_vcruntime140` (Boolean) and `proc_creation_win_regsvr32_flags_anomaly` (parentheses) no longer fire on the paired runs.

### View (ii): the 498 published rules under 2.1.1

Two of the 498 do not fire under P1 with 2.1.1 (the last two named above), so a loss relative to P1 is undefined for them. The 2.1.1 column covers the other 496.

| Quantity | 1.2.4 (published) | 2.1.1 (this run) | difference |
|---|---:|---:|---:|
| rules | 498 | 496 | -2 |
| P1 firings | 16,915 | 17,172 | +257 |
| rules lost under P2 | 473/498 = 0.950 | 471/496 = 0.950 | <0.001 |
| rules lost under P3 | 52/498 = 0.104 | 51/496 = 0.103 | -0.002 |
| rules lost under P2b | 434/498 = 0.871 | 426/496 = 0.859 | -0.013 |
| firings lost under P2b | 15,340 | 15,482 | +142 |
| recall at E0 | 188/434 = 0.433 | 187/426 = 0.439 | +0.006 |
| recall at E1 | 197/434 = 0.454 | 196/426 = 0.460 | +0.006 |
| recall at E1+F | 402/434 = 0.926 | 400/426 = 0.939 | +0.013 |
| predictions corrected, E1 to E1+F | 205 | 204 | -1 |
| new errors | 0 | 0 | 0 |
| lost rules: field absent only | 8 | 8 | 0 |
| lost rules: field absent and event not collected | 125 | 128 | +3 |
| lost rules: event not collected only | 299 | 290 | -9 |
| lost rules: NULL semantics | 2 | 0 | -2 |

McNemar, E1 against E1+F: 205 / 0 against 204 / 0 (p = 7.8 x 10^-62); the missing one is `proc_creation_win_regsvr32_flags_anomaly`. Six rules change from lost to kept under P2b.

### Decomposition by mechanism, all views

| Lost rules under P2b | (i) 1.2.4 | (i) 2.1.1 | (ii) 1.2.4 | (ii) 2.1.1 | (iii) 2.1.1 |
|---|---:|---:|---:|---:|---:|
| field absent only | 8 | 8 | 8 | 8 | 8 |
| field absent and event not collected | 123 | 123 | 125 | 128 | 128 |
| event not collected only | 286 | 286 | 299 | 290 | 301 |
| NULL semantics | 2 | 0 | 2 | 0 | 0 |
| total | 419/483 | 417/483 | 434/498 | 426/496 | 437/507 |

The decomposition is taken from `loss_mechanism` in
`stage3b_outcomes.csv`, the source of the published table in Supplementary S9. `p2b_decomposition.csv` carries the backend in every row.

### The 15 of the 498 rules outside the comparable subset

| Rule | P1 paired, 1.2.4 | P1 paired, 2.1.1 | gained / lost | Cause |
|---|---:|---:|---:|---|
| `image_load_side_load_vcruntime140.yml` | 2 | 0 | +0 / -2 | backend: `Signed=true` unquoted in 1.2.4, `(Signed='true' OR Signed=1)` in 2.1.1 |
| `net_connection_win_office_outbound_non_local_ip.yml` | 1 | 17 | +16 / -0 | backend: wrapping of `NOT`; IPv6 ranges are also written differently, with no effect on the count |
| `posh_ps_web_request_cmd_and_cmdlets.yml` | 8 | 9 | +1 / -0 | backend: wrapping of `NOT` only |
| `proc_access_win_lsass_memdump.yml` | 8 | 116 | +108 / -0 | backend: wrapping of `NOT` only |
| `proc_creation_win_csc_susp_dynamic_compilation.yml` | 115 | 127 | +12 / -0 | backend: wrapping of `NOT` only |
| `proc_creation_win_powershell_script_engine_parent.yml` | 5 | 6 | +1 / -0 | backend: wrapping of `NOT` only |
| `proc_creation_win_regsvr32_flags_anomaly.yml` | 2 | 0 | +0 / -2 | backend: 1.2.4 writes the negated OR group without parentheses, so `NOT` covers only its first term |
| `proc_creation_win_rundll32_susp_activity.yml` | 9 | 10 | +1 / -0 | backend: wrapping of `NOT` only |
| `proc_creation_win_rundll32_uncommon_dll_extension.yml` | 3 | 4 | +1 / -0 | backend: wrapping of `NOT` only |
| `proc_creation_win_schtasks_creation.yml` | 8 | 11 | +3 / -0 | backend: wrapping of `NOT` only |
| `proc_creation_win_susp_parent_execute_itself.yml` | 21 | 96 | +75 / -0 | backend: wrapping of `NOT` only |
| `proc_creation_win_susp_shell_spawn_susp_program.yml` | 22 | 32 | +10 / -0 | backend: wrapping of `NOT` only |
| `proc_creation_win_wmic_recon_system_info.yml` | 39 | 63 | +24 / -0 | backend: wrapping of `NOT` only |
| `proc_creation_win_wmiprvse_spawning_process.yml` | 34 | 45 | +11 / -0 | backend: wrapping of `NOT` only |
| `registry_delete_removal_com_hijacking_registry_key.yml` | 4 | 2 | +0 / -2 | **pipeline**: Sysmon pipeline 3.0.0 adds `EventType='DeleteKey' OR EventType='DeleteValue'` |

## 4. Figure 7 and the headline numbers

Paired sample: 498 rules under 1.2.4, 507 under 2.1.1.

| Panel | Quantity | 1.2.4 (published) | 2.1.1 (this run) | difference |
|---|---|---:|---:|---:|
| 7a | P2: lost firings, event not collected | 15,660 | 16,086 | +426 |
| 7a | P2b: lost firings, event not collected | 14,058 | 14,347 | +289 |
| 7a | P2b: lost firings, field absent | 1,264 | 1,304 | +40 |
| 7a | P2b: lost firings, neither (not in the figure's shares) | 18 | 0 | -18 |
| 7a | P3: lost firings, event not collected | 3,498 | 3,659 | +161 |
| 7a | P3: lost firings, neither (not in the figure's shares) | 0 | 4 | +4 |
| 7b | P2: recall at E0 | 461/473 = 0.975 | 470/482 = 0.975 | <0.001 |
| 7b | P2: recall at E1 | 470/473 = 0.994 | 479/482 = 0.994 | <0.001 |
| 7b | P2b: recall at E0 | 188/434 = 0.433 | 197/437 = 0.451 | +0.018 |
| 7b | P2b: recall at E1 | 197/434 = 0.454 | 206/437 = 0.471 | +0.017 |
| 7b | P2b: recall at E1+F | 402/434 = 0.926 | 411/437 = 0.941 | +0.014 |
| 7b | P3: recall at E0 | 32/52 = 0.615 | 35/56 = 0.625 | +0.010 |
| 7b | P3: recall at E1 | 32/52 = 0.615 | 35/56 = 0.625 | +0.010 |
| text | P2: rules lost, 95% Wilson | 473/498: 95.0% (92.7-96.6) | 482/507: 95.1% (92.8-96.6) | +0.001 |
| text | P2b: rules lost, 95% Wilson | 434/498: 87.1% (83.9-89.8) | 437/507: 86.2% (82.9-88.9) | -0.010 |
| text | P3: rules lost, 95% Wilson | 52/498: 10.4% (8.1-13.4) | 56/507: 11.0% (8.6-14.1) | +0.006 |

False positives are 0 at every level, for every profile, in both versions.

## 5. Independent check of the counts

`independent_count.py` imports none of the project's code and counts from the raw query results (`raw_firings_211.csv`, not released). All 12 quantities are equal:

| Quantity | pipeline | independent |
|---|---:|---:|
| P1 rules | 919 | 919 |
| P1 firings | 43,849 | 43,849 |
| P3 rules lost, full pool | 107 | 107 |
| P3 firings lost, full pool | 5,416 | 5,416 |
| P1 rules, paired | 507 | 507 |
| P1 firings, paired | 17,341 | 17,341 |
| P2 rules lost, paired | 482 | 482 |
| P2 firings lost, paired | 16,086 | 16,086 |
| P2b rules lost, paired | 437 | 437 |
| P2b firings lost, paired | 15,651 | 15,651 |
| P3 rules lost, paired | 56 | 56 |
| P3 firings lost, paired | 3,663 | 3,663 |

**Control of the analysis.** The same analysis script, given the stored 1.2.4 firings, reproduces `stage3b_profile_types.csv`, `stage3b_rule_types.csv`,
`stage3b_predictions.csv` and `stage3b_outcomes.csv` of the release byte for byte (line endings aside). The differences above therefore come from the firings.

## Rules whose status differs between the backends

Status is membership in the pool and, per profile, lost or kept. 22 rules: 16 through the wrapping of `NOT`, 6 through another property of backend 1.2.4,
0 through the pipelines. Counting every rule with any changed firing, 34: 27, 6 and 1. The pipeline one changes firings but not status. Field names and the
renaming on 4688 differ in none of them. All 34 are in `rules_changed.csv`.

| Rule | Status, 1.2.4 -> 2.1.1 | Cause |
|---|---|---|
| `create_remote_thread_win_powershell_generic.yml` | P2 paired: not in pool -> lost; P2b paired: not in pool -> lost; P3 paired: not in pool -> kept; P3 all: not in pool -> kept | backend: wrapping of `NOT` only |
| `create_remote_thread_win_susp_uncommon_source_image.yml` | P2 paired: not in pool -> lost; P2b paired: not in pool -> lost; P3 paired: not in pool -> kept; P3 all: not in pool -> kept | backend: wrapping of `NOT` only |
| `driver_load_win_vuln_drivers.yml` | P3 all: not in pool -> kept | backend: 1.2.4 query exceeds SQLite's expression depth, never evaluated |
| `image_load_dll_dbghelp_dbgcore_susp_load.yml` | P2 paired: not in pool -> lost; P2b paired: not in pool -> lost; P3 paired: not in pool -> lost; P3 all: not in pool -> lost | backend: wrapping of `NOT` only |
| `image_load_dll_vss_ps_susp_load.yml` | P2 paired: not in pool -> lost; P2b paired: not in pool -> lost; P3 paired: not in pool -> lost; P3 all: not in pool -> lost | backend: wrapping of `NOT` only |
| `image_load_side_load_vcruntime140.yml` | P2 paired: lost -> not in pool; P2b paired: lost -> not in pool; P3 paired: lost -> not in pool | backend: `Signed=true` unquoted in 1.2.4, `(Signed='true' OR Signed=1)` in 2.1.1 |
| `image_load_wsman_provider_image_load.yml` | P2 paired: not in pool -> lost; P2b paired: not in pool -> lost; P3 paired: not in pool -> lost; P3 all: not in pool -> lost | backend: wrapping of `NOT` only |
| `net_connection_win_adws_unusual_connection.yml` | P2 paired: not in pool -> lost; P2b paired: not in pool -> lost; P3 paired: not in pool -> lost; P3 all: not in pool -> kept | backend: `Initiated=true` unquoted in 1.2.4 |
| `net_connection_win_python.yml` | P2 paired: not in pool -> lost; P2b paired: not in pool -> lost; P3 paired: not in pool -> kept; P3 all: not in pool -> kept | backend: wrapping of `NOT` only |
| `net_connection_win_rundll32_net_connections.yml` | P2 paired: not in pool -> lost; P2b paired: not in pool -> lost; P3 paired: not in pool -> kept; P3 all: not in pool -> kept | backend: wrapping of `NOT`; IPv6 ranges are also written differently, with no effect on the count |
| `net_connection_win_susp_initiated_uncommon_or_suspicious_locations.yml` | P2 paired: not in pool -> lost; P2b paired: not in pool -> lost; P3 paired: not in pool -> kept; P3 all: not in pool -> kept | backend: wrapping of `NOT` only |
| `proc_access_win_lsass_uncommon_access_flag.yml` | P2 paired: not in pool -> lost; P2b paired: not in pool -> lost; P3 paired: not in pool -> lost; P3 all: not in pool -> lost | backend: wrapping of `NOT` only |
| `proc_creation_win_powershell_script_engine_parent.yml` | P2b paired: lost -> kept | backend: wrapping of `NOT` only |
| `proc_creation_win_powershell_susp_child_processes.yml` | P2b paired: lost -> kept | backend: wrapping of `NOT` only |
| `proc_creation_win_regsvr32_flags_anomaly.yml` | P2 paired: lost -> not in pool; P2b paired: lost -> not in pool; P3 paired: kept -> not in pool | backend: 1.2.4 writes the negated OR group without parentheses, so `NOT` covers only its first term |
| `proc_creation_win_rundll32_parent_explorer.yml` | P2b paired: lost -> kept | backend: wrapping of `NOT` only |
| `proc_creation_win_susp_emoji_usage_in_cli_3.yml` | P2 paired: not in pool -> lost; P2b paired: not in pool -> lost; P3 paired: not in pool -> kept; P3 all: not in pool -> kept | backend: 1.2.4 query exceeds SQLite's expression depth, never evaluated |
| `proc_creation_win_susp_parent_execute_itself.yml` | P2b paired: lost -> kept | backend: wrapping of `NOT` only |
| `proc_creation_win_susp_shell_spawn_susp_program.yml` | P2b paired: lost -> kept | backend: wrapping of `NOT` only |
| `proc_creation_win_wmiprvse_spawning_process.yml` | P2b paired: lost -> kept | backend: wrapping of `NOT` only |
| `win_appxpackaging_server_full_trust_package_installation.yml` | P3 all: not in pool -> kept | backend: `HasFullTrust=true` unquoted in 1.2.4 |
| `win_mssql_failed_logon_from_external_network.yml` | P3 all: not in pool -> kept | backend: wrapping of `NOT` only |

The newer pipelines also bind five more rules to a channel (`win_iis_logging_etw_disabled`, `win_iis_logging_http_disabled`, `win_iis_module_added`,
`win_iis_module_removed`, `win_ldap_recon`): 2824 rules evaluated instead of 2819. None of them fires under P1. The 19 conversion errors are the same rules.
L(r) and P(r), derived from the 2.x pipelines, are identical for all 905 rules.

## Versions and method

- Corpus `da9bb07d642a2826e89702445d32c795209ec108`.
- 2.1.1 run: Python 3.13.15, pySigma 2.0.3, pySigma-backend-sqlite 2.1.1, pysigma-pipeline-sysmon
  3.0.0, pysigma-pipeline-windows 3.0.0, pyparsing 3.3.3, SQLite 3.50.4. Query errors: 0.
- Published run: pySigma 1.5.0, backend 1.2.4, pipelines sysmon 2.0.0 and windows 2.0.1, the same Python and SQLite.
- Analysis: the environment of Stages 1-3 in `paper1/telemetry/README.md` (pySigma 1.5.0), because minimal paths and cuts are Paper 1's measures. The queries, firings, L(r) and 4688 field names are
  from the 2.x stack. Version fields inside `data/analysis_211/stage3b_summary.json` name this analysis environment, not the run.
- Predictions were written and hashed before outcomes were read, as in Stage 3b.
- The earlier recount (`paper1/telemetry/stage3_backend2.py`) was not reused: it lacks D1 and the rules 1.2.4 could not evaluate.

## Files

| File | What it is |
|---|---|
| `CRITERION.md` | the criterion and its readings, written before the run |
| `run_211.py`, `analyse.py`, `independent_count.py`, `compare.py`, `check_office_hostnames.py` | the run, in this order; they need the datasets (`paper1/telemetry/README.md`) |
| `make_report.py` | writes this file and the two tables below; needs only released files |
| `p2b_decomposition.csv`, `rules_changed.csv` | the decomposition by mechanism; the 34 rules whose firings differ |
| `data/run_info.json` | versions and status of the run |
| `data/analysis_211/` | the per-rule results in the format of `paper1/telemetry/results/` |
| `data/compare.json`, `data/independent_count.json` | the comparison of the two versions; the independent count |

**Not released**, because it holds text derived from every Windows rule: `rules_211.json`, the 2.1.1 queries. `run_211.py` writes it to `--results`;
`analyse.py` and `compare.py` read it there, `check_office_hostnames.py` in `data/`. These three scripts are included for reading: they also need the
processed telemetry, which is available on request.

**Not released**, because they name individual events: `raw_firings_211.csv`, `p1_firings.csv` and `comparison.json`. `stage3b_profile_types.csv` is byte-identical to the
one in `paper1/telemetry/results/`, and so are the four tables of the 1.2.4 control, so they are not repeated here.
