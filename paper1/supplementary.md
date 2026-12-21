**Sections**

- S1. Null Models
- S2. Atom Identity and Calibration
- S3. Proof of Proposition 3
- S4. Measurement Details
- S5. Validation
- S6. Field Deletion on SigmaHQ Regression Events
- S7. Field Deletion on Independent Attack Telemetry
- S8. Collection Profiles
- S9. Predictions under the Collection Profiles

**Figure S1** is included in Section S1.

**Tables S1–S13** are provided as separate CSV files (UTF-8, comma-separated). Rows are counted without the header. Each table is also provided as a tab-separated copy (.tsv); check_tables.py verifies that the two agree.

| **Table** | **File** | **Content** | **Rows** |
|----|----|----|---:|
| Table S1 | Table_S1.csv | Model B: 12 values of p(AND), two bases, 100 replicates | 24 |
| Table S2 | Table_S2.csv | Field-deletion variants in Elasticsearch | 869 |
| Table S3 | Table_S3.csv | Single-field deletions in SQLite | 502 |
| Table S4 | Table_S4.csv | Prediction quality by dataset | 24 |
| Table S5 | Table_S5.csv | Splunk files missing from D3 | 20 |
| Table S6 | Table_S6.csv | Field deletion on the telemetry, by rule | 919 |
| Table S7 | Table_S7.csv | Profile definitions | 8 |
| Table S8 | Table_S8.csv | Configuration sources | 9 |
| Table S9 | Table_S9.csv | Event type labels | 457 |
| Table S10 | Table_S10.csv | Rules that do not fire under P1 | 49 |
| Table S11 | Table_S11.csv | Outcomes and predictions under the profiles, by rule | 905 |
| Table S12 | Table_S12.csv | Rules with different firing counts under the two backends | 28 |
| Table S13 | Table_S13.csv | Rules with different outcomes under the two backends | 22 |

# S1. Null Models

This section describes the null models of Section 3.3 and gives the full results for Model B. Every model was run for 100 replicates.

## Bases

Two bases are used.

- **3752 rules** have at least one positive atom. The other four of the 3756 evaluated rules contain no positive inclusion conditions. In this base 3451 rules (91.98%) have a unitary cut.
- **2234 rules** have positive atoms on two or more fields. Here 2012 rules (90.06%) have a unitary cut. This is the base of Section 3.3 and Figure 5.

The remaining 1518 rules of the larger base are 1425 rules on one field, 15 rules on one field and keywords, and 78 rules with keywords only. A rule whose positive atoms all test one field has a unitary cut under every model.

## Model A

Model A keeps the condition tree of each rule. The atoms are permuted at random across the leaves. Each atom keeps its field.

On the 2234 rules the mean share of unitary cuts is 82.02% (sd 0.37, range 81.15 to 83.35). The corpus share is higher by 8.04 percentage points. Model A has no conjunction parameter, so this difference does not depend on p(AND).

## Model A with blocks

A value list of one field is a disjunction of atoms on that field. Model A scatters such lists across fields. Model A with blocks treats every disjunction whose children are all atoms of one field as one unit. Keyword lists are also treated as units. The units and the remaining single atoms are permuted across the tree.

On the 2234 rules the mean share is 88.98% (sd 0.25, range 88.41 to 89.66). The corpus lies above the maximum of the 100 replicates. The difference from the corpus falls from 8.04 to 1.08 percentage points, or from 179.6 to 24.1 rules on average. Keeping the value lists together therefore accounts for 86.6% of the difference.

| **Outcome over 100 replicates** | **Model A** | **Model A with blocks** |
|----|---:|---:|
| unitary cut in every replicate, rules | 1624 | 1867 |
| unitary cut in no replicate, rules | 190 | 170 |
| outcome depends on the replicate, rules | 420 | 197 |
| mean difference from the corpus, rules | 179.6 | 24.1 |
| of these, in rules whose outcome depends on the replicate | 159.6 | 23.1 |

For Model A with blocks, 23.1 of the 24.1 rules come from the 197 rules whose outcome varies. One more rule has a unitary cut in the corpus and in none of the replicates. These values are differences between an observed count and a mean, not lists of particular rules.

The size of the residual is not a measure of authors' choices. Conjunctive links are rebuilt, which inflates the residual. Single-field disjunctions between blocks are also kept together, which deflates it. Single-field disjunctions make up 81.1% of the disjunctions with only atomic children in the corpus and 86.8% under Model A with blocks. After nested disjunctions are merged, the shares are 67.8% and 70.4%. The size of the two effects on the residual was not measured.

## Model B

Model B discards the tree of the rule and keeps its positive atoms, with their multiplicities and fields. The atoms are shuffled. A pair of adjacent entries is then chosen uniformly at random and replaced with a parent node. The node is a conjunction with probability p(AND) and a disjunction otherwise. The step is repeated until one node remains. A rule with n positive atoms yields a binary tree with n − 1 internal nodes. Negated parts of the condition are not used.

## Three measurements of the conjunction fraction

| **Measurement** | **Conjunctions** | **Disjunctions** | **p(AND)** |
|----|---:|---:|---:|
| over nodes that join two or more positive subtrees | 4015 | 4399 | 0.477 |
| over binary nodes | 5637 | 30,860 | 0.154 |
| over binary nodes, excluding value lists of one field joined by or | 5637 | 1921 | 0.746 |

In the second and third measurements, a node with k children counts as k − 1 binary nodes. The second value is 5637 / 36,497 = 0.154451, which rounds to 0.154. Value lists joined by or supply 28,939 of the 30,860 binary disjunctions, and the third measurement leaves them out. One list of 4432 values alone gives 4431 binary disjunctions. Value lists joined by and stay among the conjunctions.

## Results for Model B

**Table S1** (Table_S1.csv) gives the mean, standard deviation, minimum and maximum over 100 replicates for 12 values of p(AND) from 0.1 to 0.9, on both bases.

| **p(AND)** | **2234 rules: mean (sd), %** | **min to max, %** | **3752 rules: mean (sd), %** | **min to max, %** |
|---:|---:|---:|---:|---:|
| 0.100 | 13.39 (0.74) | 11.82–14.95 | 45.97 (0.44) | 45.02–46.91 |
| 0.154 | 20.97 (0.78) | 18.49–22.47 | 50.49 (0.47) | 49.01–51.39 |
| 0.200 | 27.13 (0.87) | 25.25–29.63 | 54.16 (0.51) | 53.07–55.62 |
| 0.300 | 40.48 (0.95) | 38.59–42.66 | 62.14 (0.57) | 61.01–63.41 |
| 0.400 | 53.07 (0.97) | 50.36–55.37 | 69.65 (0.58) | 68.10–71.03 |
| 0.477 | 61.85 (1.04) | 59.36–64.32 | 74.91 (0.62) | 73.43–76.39 |
| 0.500 | 64.31 (1.09) | 61.86–67.68 | 76.38 (0.65) | 74.92–78.41 |
| 0.600 | 74.52 (0.88) | 72.43–76.28 | 82.49 (0.53) | 81.29–83.56 |
| 0.700 | 83.02 (0.75) | 81.38–85.18 | 87.59 (0.45) | 86.62–88.81 |
| 0.746 | 86.41 (0.70) | 84.20–87.96 | 89.64 (0.41) | 88.33–90.57 |
| 0.800 | 89.95 (0.63) | 88.18–91.58 | 91.77 (0.38) | 90.67–92.75 |
| 0.900 | 95.61 (0.42) | 94.32–96.87 | 95.22 (0.25) | 94.51–95.92 |

At each of the three measured values of p(AND), all 100 replicates lie below the corpus share on both bases. At 0.8 the mean of Model B is slightly below the corpus share, and some replicates exceed it. At 0.9 all replicates exceed it.

<img src="media/rId9.png" style="width:6.29921in;height:6.6926in" alt="Model B as a function of the conjunction fraction p(AND) on both bases, with the individual replicates near the corpus share" />

**Figure S1.** Model B as a function of the conjunction fraction p(AND) on both bases, with the individual replicates near the corpus share. The vertical axis gives the share of rules with a unitary cut. (**a**) All 12 values of p(AND). Circles show the 2234 rules with positive atoms on two or more fields. Squares show the 3752 rules with at least one positive atom. Each point is the mean of 100 replicates, and bars show ± 1 standard deviation. Dashed lines show the corpus shares, 90.06% and 91.98%. Dotted lines mark the three measured values of p(AND). The shaded zone is enlarged in (**b**). (**b**) Every replicate at p(AND) = 0.7, 0.746, 0.8 and 0.9, on both bases. Black bars show the means. The values of p(AND) are evenly spaced on this axis, not to scale. Labels give the number of the 100 replicates above the corpus share of their base, and the number equal to it where there are any. The shaded zone lies above the highest measured value, 0.746.

# S2. Atom Identity and Calibration

## When two atoms are identical

Two atoms are identical if and only if they share three things:

1.  **The field name**, taken exactly as written in the rule. No mapping between log schemas is applied.
2.  **The comparison method.** Modifiers such as contains, startswith, endswith and re change the comparison, so they are part of the atom.
3.  **The canonical value**, taken after pySigma has applied the modifiers. Wildcards are kept.

A list of values under one field becomes several atoms joined by or. With the modifier all, they are joined by and. A regular expression is one indivisible atom. A keyword check has no field. It can be part of a path but cannot be part of a cut. The modifier fieldref compares two fields and occurs in five rules. Its atom is assigned to the field on the left.

pySigma supports 30 modifiers, and 13 of them occur in the corpus. The modifier re is used in 120 rules (3.2%).

Letter case and quotation marks around numbers are kept, so values that differ only in these respects are different atoms. Merging them changes the number of atoms or paths in 13 rules. It changes neither min|S| nor cut|F| of any rule, and it leaves the necessary fields and the condition form unchanged.

## Calibration of field extraction

Field extraction was compared with the field shares published by Uetz et al. for Windows process_creation rules. The comparison uses their repository commit, 12054544bbac415438b2207c08bd92633a51b116 of 4 February 2021. Their selection of 292 files was reproduced exactly. These files contain 304 rules, of which one could not be parsed. The shares are calculated over the 733 detection items, where an item is one field with its value or list of values.

| **Field** | **Published share, %** | **Reproduced share, %** | **Difference, percentage points** |
|----|---:|---:|---:|
| CommandLine | 45 | 43.38 | −1.62 |
| Image | 29 | 31.38 | +2.38 |
| ParentImage | 10 | 10.64 | +0.64 |

The largest absolute difference is 2.38 percentage points, or 2.4 after rounding. The sum of the absolute differences is 4.64 points. The publication does not fix the counting unit, so three other units were also tried. They give larger sums:

| **Counting unit**     | **Sum of absolute differences, percentage points** |
|-----------------------|---------------------------------------------------:|
| detection item (used) |                                               4.64 |
| value                 |                                               9.32 |
| rule                  |                                              10.85 |
| atom                  |                                              14.82 |

The calibration covers field extraction only. It does not test min|S| or cut|F|. The differences are deviations from published shares, not error rates.

# S3. Proof of Proposition 3

**Proposition 3.** Let r be a rule whose family of positive-support paths M(r) is non-empty, and let every path in M(r) contain at least one field-bound atom. Let k = min|S| and m = cut|F|. The paths of M(r) together contain at least m + k − 1 distinct atoms.

A positive-support path is a member of M(r): an inclusion-minimal set of positive atoms that is sufficient for the positive part of the condition. It is not a path in the syntax tree.

## Assumptions

1.  Every atom belongs to exactly one field, or to no field if it is a keyword check.
2.  Atoms are identified by field, comparison method and canonical value (Section S2). The same identity is used to build M(r) and to count atoms. Atoms on different fields are therefore different.
3.  A cut is a set of fields that intersects every path in M(r).

## Proof

M(r) is non-empty and every path contains a field-bound atom. The set of all fields in the paths is therefore a cut, so a cut T of minimum cardinality exists, with m = |T| ≥ 1. Every path contains an atom, so k ≥ 1.

**Step 1.** For each field v in T there is a path S<sub>v</sub> in M(r) whose fields intersect T only at v. Suppose there were no such path for some v. Every path that intersects T at v would then also intersect T \ {v}. Every other path already intersects T \ {v}. The set T \ {v} would then be a smaller cut, which contradicts the choice of T.

**Step 2.** Fix a field v in T. The path S<sub>v</sub> contains at least k atoms, because k is the cardinality of the smallest path. By Step 1, none of these atoms is on a field in T \ {v}.

**Step 3.** For each of the other m − 1 fields u in T, the path S<sub>u</sub> from Step 1 contains an atom a<sub>u</sub> on the field u. By Step 2 this atom is not in S<sub>v</sub>. The atoms a<sub>u</sub> are on different fields, so they are different from one another.

Steps 2 and 3 give at least k + (m − 1) distinct atoms. If m = 1, Step 3 adds no atoms and the bound is k. ∎

## The bound is attained

The bound is attained in each of these cases:

- one path of k atoms, where at least one is field-bound (m = 1);
- m paths of one atom each, on different fields (k = 1);
- the condition (A ∧ B) ∨ (A ∧ C) ∨ (B ∧ C) with three atoms on three different fields, where k = 2, m = 2 and there are three distinct atoms.

## Check on the corpus

The bound was checked on all 3670 rules with a defined cut. No rule has fewer than m + k − 1 distinct positive atoms. Equality holds in 1404 rules (38.3%), all with m = 1 or k = 1. Twelve rules have both k ≥ 2 and m ≥ 2, and none of them attains the bound.

## Scope

The proposition describes the text of a rule. It says nothing about how often the rule fires or how effective it is.

# S4. Measurement Details

## Building M(r)

M(r) is built bottom-up over the condition tree after the named blocks and the quantifiers have been expanded.

- The quantifier 1 of expands to a disjunction, and all of expands to a conjunction.
- A single atom gives one path that contains only this atom.
- At a disjunction, the paths of the children are collected together.
- At a conjunction, one path is taken from each child and the paths are united, for every combination of paths.
- A negated subtree adds no positive atoms and leaves the paths of the other conjuncts unchanged.

Each node keeps only inclusion-minimal sets of atoms. Supersets are discarded.

Each node, including the partial results of a conjunction, is limited to 20,000 minimal sets. The limit is applied after supersets are discarded. Among the evaluated rules, the largest final family M(r) has 6480 paths. One rule exceeded the limit, with 27,013 sets: proc_creation_win_susp_service_tamper.yml, a Windows process_creation rule. Its condition joins three long value lists by and. It was excluded from the computations, and no approximate value was substituted. Computed separately with the limit lifted, it has min|S| = 3 and cut|F| = 1; with it included, 3452 of the 3757 rules have a necessary field (91.88%), the same share as without it. The exclusion leaves 3756 of 3757 rules. They include 1416 Windows process_creation rules, while the full corpus contains 1417.

The minimum cut is found by testing sets of fields in order of increasing size. No evaluated rule has more than seven fields in its paths, so the search is exhaustive for every rule. Of the 3756 rules, 2399 have more than one path.

## Rules with an undefined cut

The cut is undefined for 86 of the 3756 rules:

| **Reason** | **Rules** |
|----|---:|
| every positive check is a keyword search with no field | 78 |
| no positive inclusion conditions | 4 |
| at least one path has only keyword checks, while field-bound checks also occur | 4 |
| **Total** | **86** |

## Potentially incompatible predicates

Predicates on the same field were checked within each path. Exact values and patterns that use only startswith, endswith or contains can be compared exactly, ignoring letter case. Pairs that involve regular expressions, the modifiers windash and base64offset, or wildcards inside a value were left undecided.

| **Result** | **Rules** |
|----|---:|
| no incompatible or undecided pair in any path | 3644 |
| at least one undecided pair, with no pair shown to be incompatible | 111 |
| at least one path shown to be unsatisfiable, but not all | 1 |
| **Total** | **3756** |

Of the 111 undecided rules, 37 use regular expressions. In another 53 the cause is a windash or base64offset modifier, and in 21 it is a wildcard inside a value. No rule was found in which every path is unsatisfiable.

Removing an unsatisfiable path cannot increase the minimum cut. The corpus share with a unitary cut is therefore a lower bound with respect to incompatibility.

## Implication between predicates

Positive string predicates on one field were compared in pairs. Predicate a implies predicate b if every value that matches a also matches b. Letter case was ignored. The test is sufficient but not complete. It does not cover regular expressions, network ranges, numbers, case-sensitive values or the modifiers windash and base64offset. The counts are therefore lower bounds.

| **Set of evaluated rules** | **Rules found** | **Reduction computed** |
|----|---:|---:|
| at least one one-way implication (a implies b, but b does not imply a) | 216 | 200 |
| only pairs that imply each other | 4 | 4 |
| **Total** | **220** | **204** |

The reduction was computed for rules with at most 300 paths. The 16 rules for which it was not computed have between 312 and 2180 paths. All 16 have a one-way implication.

In the reduction, a predicate implied by another predicate in the same path was removed. A path that implies another path was also removed, because the other path already covers it. This left cut|F| unchanged in all 204 rules. It lowered min|S| by one in 12 rules, all with a one-way implication:

| **Rule** | **min&#124;S&#124; before** | **min&#124;S&#124; after** | **cut&#124;F&#124;** |
|----|---:|---:|---:|
| zeek_smb_converted_win_susp_psexec.yml | 3 | 2 | 1 |
| win_esent_ntdsutil_abuse_susp_location.yml | 4 | 3 | 1 |
| posh_ps_cor_profiler.yml | 3 | 2 | 1 |
| posh_ps_wmi_unquoted_service_search.yml | 6 | 5 | 1 |
| proc_creation_win_netsh_fw_allow_program_in_susp_location.yml | 5 | 4 | 1 |
| proc_creation_win_netsh_fw_enable_group_rule.yml | 8 | 7 | 1 |
| proc_creation_win_rundll32_keymgr.yml | 3 | 2 | 1 |
| proc_creation_win_vscode_tunnel_service_install.yml | 4 | 3 | 1 |
| proc_creation_win_apt_apt31_judgement_panda.yml | 3 | 2 | 1 |
| web_cve_2022_44877_exploitation_attempt.yml | 4 | 3 | 1 |
| web_lnx_exploit_cve_2025_31324_sap_netviewer_webshell_uploaded.yml | 5 | 4 | 1 |
| proc_creation_win_malware_tanstack_supply_chain.yml | 3 | 2 | 1 |

# S5. Validation

The computation of the measures was checked in three ways.

## Unit tests

There are 96 unit tests. Fifty cover the condition grammar and the properties of the measures, and 46 cover modifiers. All 96 pass.

## Exhaustive enumeration

Two checks enumerate subsets directly and do not build M(r). They share the parser with the main algorithm.

**cut|F|.** Subsets of fields were tested against the rule condition. The size of the cut agrees with the main algorithm for all 3670 rules with a defined cut.

**min|S|.** Subsets of positive atoms were tested in order of increasing size. The enumeration was limited to rules with at most 18 atoms and to subsets of at most six atoms.

| **Result**                                                    | **Rules** |
|---------------------------------------------------------------|----------:|
| agrees with the main algorithm                                |      3442 |
| disagrees                                                     |         0 |
| outside the limits: more than 18 atoms                        |       292 |
| outside the limits: no sufficient subset of at most six atoms |        22 |
| **Evaluated rules**                                           |  **3756** |

The last two groups are the 314 rules outside the enumeration limits. For them, every subset smaller than the computed min|S| was checked, 4,253,442 subsets in all. None satisfies the rule, so the computed value is confirmed for all 3756 rules.

**Families of minimum cuts.** An independent evaluator with its own parser computed the family of minimum cuts under explicit absence semantics. It agrees with the main algorithm for 3660 of the 3670 rules with a defined cut. In the other ten the size of the cut agrees and the family differs. In eight of them the main algorithm counts a null field as necessary because of a positive field: null atom. The remaining two use field references.

## Metamorphic testing

Each of ten operators changes a rule in a known way and predicts how the measures should change. Each operator was applied to 25 rules, which gives 250 mutations. Operators O1 to O7 and their predictions were fixed before the first run. O6b, O8 and O8b were added later. In the table, escape is the number of distinct atoms under negation, and k is the length of the value list.

| **Operator** | **Change** | **Predicted result** | **Agreed** |
|----|----|----|---:|
| O1 | add a conjunct on a field the rule already uses | min&#124;S&#124; + 1; cut&#124;F&#124; = 1 | 25 of 25 |
| O2 | add a conjunct on a new field | min&#124;S&#124; + 1; cut&#124;F&#124; = 1 | 25 of 25 |
| O3 | change all of S* to 1 of S* when the blocks use different fields | min&#124;S&#124; decreases; cut&#124;F&#124; increases | 25 of 25 |
| O4 | add an alternative branch on a new field | cut&#124;F&#124; + 1 | 25 of 25 |
| O5 | add a filter of two atoms under negation | min&#124;S&#124; unchanged; escape + 2 | 25 of 25 |
| O6 | add a copy of an existing atom as a conjunct | both measures unchanged | 23 of 25 |
| O7 | add short paths through one field and a longer path that avoids it | cut&#124;F&#124; = 2; this field is not necessary | 25 of 25 |
| O6b | O6, only for atoms the condition already entails | both measures unchanged | 25 of 25 |
| O8 | change a value list to the modifier all | min&#124;S&#124; + (k − 1); cut&#124;F&#124; unchanged | 23 of 25 |
| O8b | O8, only when the new key does not already exist in the block | min&#124;S&#124; + (k − 1); cut&#124;F&#124; unchanged | 25 of 25 |
| **Total** |  |  | **246 of 250** |

Operators O1 to O7 agree in 173 of 175 cases. The three operators added later agree in 73 of 75.

The four disagreements come from the operators:

| **Operator** | **Rule** | **Result** | **Explanation** |
|----|----|----|----|
| O6 | proc_creation_win_hktl_certify.yml | cut&#124;F&#124; changes from 4 to 1; min&#124;S&#124; stays 1 | The copied atom is on one of 33 paths. As a conjunct it applies to every path, so its field becomes necessary. |
| O6 | proc_creation_win_pua_frp.yml | cut&#124;F&#124; changes from 3 to 1; min&#124;S&#124; stays 1 | The copied atom is not on every path. As a conjunct it applies to every path, so its field becomes necessary. |
| O8 | proc_creation_win_malware_socgholish_fakeupdates_activity.yml | min&#124;S&#124; changes from 7 to 8 instead of 12; cut&#124;F&#124; stays 1 | The new key is the same as an existing key, so one group of conditions is lost. The rule then has 10 positive atoms instead of 14. |
| O8 | proc_creation_lnx_bpf_kprob_tracing_enabled.yml | min&#124;S&#124; changes from 3 to 2 instead of 4; cut&#124;F&#124; stays 1 | The same key collision occurs. The rule then has two positive atoms instead of four. |

For all four changed rules, an independent check of the changed condition confirms the computed value of the measure. O6b and O8b exclude these two situations, and all their cases agree.

# S6. Field Deletion on SigmaHQ Regression Events

## Rules, events and variants

SigmaHQ provides regression tests for 205 rules. Elasticsearch could evaluate 202 of them. Two rules use fieldref, which could not be translated for Elasticsearch, and one has no test event in JSON format. Of the 202 rules, 201 fire on at least one of their own events. They form the basis of the analysis: 183 rules with cut|F| = 1 and 18 rules with cut|F| ≥ 2.

The 202 rules have 238 events. Each event was evaluated in its original form and after fields had been deleted. This gives 869 variants: 238 original events, 570 single-field deletions and 61 deletions of several fields. Rules fire on 223 of the 238 original events. For cut|F| ≥ 2, sets of positive fields with up to cut|F| fields were also deleted.

The analysis below uses events on which the rule fired before deletion. A variant is one such event with one field or set of fields deleted. One rule can therefore contribute several variants.

| **Single-field deletion in Elasticsearch** | **Variants** | **Rule fires** | **Rule silenced** |
|----|---:|---:|---:|
| necessary field | 257 | 0 | 257 |
| positive field that is not necessary | 246 | 238 | 8 |
| field used only in an exclusion filter | 33 | 32 | 1 |

The 257 deletions of a necessary field cover 183 rules and 199 rule–event pairs. The only silenced case in the last row has a filter of the form field: null. Deleting the field makes this filter true, so the exclusion blocks firing. The model gives no prediction for a positive field that is not necessary.

## One event per rule

In this comparison, each rule is represented by the first event on which it fires. Each positive field of that event is deleted in turn.

| **Group** | **Rules** | **Silenced by at least one deletion** | **Fires after every deletion** |
|----|---:|---:|---:|
| cut&#124;F&#124; = 1 | 183 | 183 | 0 |
| cut&#124;F&#124; ≥ 2 | 18 | 5 | 13 |

For rules with cut|F| = 1, deleting a necessary field silences every rule. Of these rules, 148 have min|S| ≥ 2. All 13 rules that still fire have min|S| = 1. A two-sided Fisher exact test on this table gives p < 10⁻¹⁵.

## Comparison of the engines

**Elasticsearch.** Queries were translated with pySigma 1.5.1 and the OpenSearch backend 2.0.3. The measures of the corpus were computed with pySigma 1.5.0 (Section 2.1 of the article). Translation is a separate step and does not change the measures. The queries ran as query_string requests in Elasticsearch 8.17.0. Field names and values were converted to lower case in both queries and documents. By default, Lucene matches a regular expression against the whole value, so each regular expression was enclosed in .*( ).*. Inline flags were removed.

**SQLite.** Events were stored in an in-memory table. A missing field was NULL, and text was compared without regard to letter case. The versions used in the original run were not recorded. The SQLite results in Table S3 were reproduced in full with pySigma 2.0.3 and the SQLite backend 2.1.1. They are not reproduced with pySigma 1.5.0 and backend 1.2.4. With the table name supplied, that combination changes the outcome of 23 single-field deletions.

SQLite used the first firing event of each rule. Both engines have outcomes for 492 single-field deletions, and all 492 outcomes agree. They include 225 deletions of positive fields that are not necessary. In eight of these, both engines report that the rule is silenced.

SQLite can also evaluate the two fieldref rules, so Table S3 covers 204 rules. One of these rules fires on none of its events. In the SQLite results, deleting a field used only in a filter silences the rule in three of 35 cases. All three cases involve a filter of the form field: null.

## Check of query execution

The same Lucene queries were evaluated on the same documents without a search engine. The check used the luqum library to parse the queries. The outcome agrees with Elasticsearch in 868 of 869 variants (99.88%).

The exception is proc_creation_win_hktl_wsass.yml after Hashes and Image have been deleted. The check reports that the rule fires, but Elasticsearch returns no match. A regular expression with a bounded quantifier exceeds Lucene's determinization threshold. In this case query_string returns an empty result without an error.

This check covers query execution. It does not test the translation from Sigma to Lucene.

## Tables

**Table S2** (Table_S2.csv) has one row for each of the 869 Elasticsearch variants. It lists the rule, event, deleted fields, role of the deleted fields, both measures, the outcome before and after deletion, the model prediction where one exists, and the SQLite outcome where available.

**Table S3** (Table_S3.csv) contains the single-field deletions in the SQLite run. It has 502 rows for 204 rules: 501 deletions and one row for the rule that fires on none of its events. In this row the status is baseline_no_match. The column event_min_drop gives the smallest number of positive fields whose deletion silences the rule on that event.

# S7. Field Deletion on Independent Attack Telemetry

## Datasets

|  | **Dataset** | **Commit** | **Files with events** | **Events** |
|----|----|----|---:|---:|
| D1 | EVTX-ATTACK-SAMPLES | 4ceed2f4706daf601c212a8f91c113dd85349a2c | 276 | 7840 |
| D2 | OTRF Security-Datasets | d9d40ef123d2c87d5d3df28c96bcab4f0faccc87 | 119 | 1,112,032 |
| D3 | Splunk attack_data | c8af10d015d392fca97f9eb65181e9f06bc18e40 | 768 | 1,048,774 |

For D3, 808 files were selected. The contents of 788 files were confirmed by their SHA-256 values. Files with the same content were read once, which leaves 780 files. Of these, 768 contain events used here.

The other 20 selected files are missing from D3. Eighteen were removed or altered after they were written, and two could not be written. **Table S5** (Table_S5.csv) lists their paths, sizes, SHA-256 values and the reason. The antivirus software on the computer is the likely cause. Together the files contain 266,476 bytes. Many of them are logs with attack commands, so the omission is not random. Rules that target these commands may fire less often on D3, or not at all.

## Rules and events

A rule is included if it fires on at least one event in D1 to D3 under profile P1 (Section S8). This gives 919 rules. The evaluation used SQLite, with pySigma 2.0.3 and the SQLite backend 2.1.1. A missing field was NULL. The profile experiment used backend 1.2.4 and has a pool of 905 rules. The present pool contains those 905 rules and 14 more. Ten of the 14 differ because of negation over NULL, two because of unquoted Boolean values, and two because of an SQLite limit on expression depth.

Up to 20 firing events were chosen at random for each rule, with a fixed seed. D1, D2 and D3 took turns while events remained. This gives 7175 rule–event pairs. For 741 rules, fewer than 20 firing events were available, and all of them were used.

A separate comparison uses one event per rule. This is the first firing event in the stored order D1, D2, D3. It is not necessarily the earliest event in time.

Two of the 919 rules have no positive checks and therefore no defined cut. They are used only for deletions of filter fields. The other 917 rules include 853 with cut|F| = 1 and 64 with cut|F| ≥ 2.

## Deletions and predictions

Only fields present in an event were deleted. No values were changed. Every rule fired on every selected event before deletion. The sample contains 18,601 deletions:

| **Deletion** | **Rules** | **Deletions** | **Rule silenced** |
|----|---:|---:|---:|
| one positive field | 917 | 13,811 | 9884 |
| every field of a minimum cut that is present, cut&#124;F&#124; ≥ 2 | 64 | 577 | 577 |
| a pair of positive fields, cut&#124;F&#124; ≥ 2 | 62 | 1563 | 560 |
| one field used only in an exclusion filter | 212 | 2650 | 384 |

Three predictions are compared. The cut prediction and the naive prediction were recorded before the queries were run. The cut prediction from rule text only was added later:

- **Cuts.** The rule is predicted to be silenced if every field of a minimum cut is missing and at least one of these fields was deleted. Fields missing from the original event also count as missing.
- **Cuts, rule text only.** The rule is predicted to be silenced if the deleted fields include a whole minimum cut. Fields missing from the original event are not taken into account.
- **Naive.** The rule is predicted to be silenced if any positive field is deleted.

After the first run, an error was corrected in the reference evaluator. It is used for an additional event-level prediction and to classify the missed predictions. The correction did not change the deletions, any of the three predictions above or the engine outcomes. The cut prediction from rule text only uses only the minimum cuts and the deleted fields. The engine outcomes were not used to calculate it.

## Main results

- Deleting a necessary field silences the rule in all 8876 cases. They cover all 853 rules with cut|F| = 1. Of these rules, 602 have min|S| ≥ 2.
- Deleting every field of a minimum cut that is present silences the rule in all 577 cases. They cover all 64 rules with cut|F| ≥ 2.
- Of these 64 rules, 17 still fire after every single-field deletion on all their selected events. None of the 853 rules with cut|F| = 1 does. A two-sided Fisher exact test gives p = 2.5 × 10⁻²¹.
- When only the first event is used, 25 of the 64 rules still fire after every single-field deletion. None of the 853 rules does (p = 7.6 × 10⁻³²).
- When a filter-only field is deleted, the rule still fires in 2266 of 2650 cases. The other 384 cases cover 37 rules. In all of them, the deletion makes a filter of the form field: null true.

## Prediction quality

**Table S4** (Table_S4.csv) gives TP, FP, FN, TN, precision, recall and accuracy for all three predictions. A positive outcome means that the rule is silenced. P, R and Acc below mean precision, recall and accuracy.

| **Single-field deletions** | **Deletions** | **Cuts: P / R / Acc** | **Cuts, rule text only: P / R / Acc** | **Naive: P / R / Acc** |
|----|---:|----|----|----|
| D1 | 1880 | 1.00 / 0.84 / 0.87 | 1.00 / 0.83 / 0.85 | 0.86 / 1.00 / 0.86 |
| D2 | 2665 | 1.00 / 0.93 / 0.95 | 1.00 / 0.93 / 0.94 | 0.79 / 1.00 / 0.79 |
| D3 | 9266 | 1.00 / 0.91 / 0.94 | 1.00 / 0.91 / 0.94 | 0.66 / 1.00 / 0.66 |
| All | 13,811 | 1.00 / 0.90 / 0.93 | 1.00 / 0.90 / 0.93 | 0.72 / 1.00 / 0.72 |

| **Deletions of pairs** | **Deletions** | **Cuts: P / R / Acc** | **Cuts, rule text only: P / R / Acc** | **Naive: P / R / Acc** |
|----|---:|----|----|----|
| D1 | 159 | 1.00 / 0.65 / 0.91 | 1.00 / 0.48 / 0.87 | 0.25 / 1.00 / 0.25 |
| D2 | 196 | 1.00 / 0.87 / 0.95 | 1.00 / 0.67 / 0.88 | 0.35 / 1.00 / 0.35 |
| D3 | 1208 | 1.00 / 0.59 / 0.85 | 1.00 / 0.55 / 0.83 | 0.37 / 1.00 / 0.37 |
| All | 1563 | 1.00 / 0.63 / 0.87 | 1.00 / 0.56 / 0.84 | 0.36 / 1.00 / 0.36 |

Using the rule text only, overall recall is 89.8% for single fields and 55.7% for pairs.

## Missed predictions

The cut prediction gives no false positives. It misses 1537 cases: 944 single-field deletions, 209 pair deletions and 384 filter-only deletions. Each case belongs to one group:

| **Reason** | **Cases** |
|----|---:|
| the event satisfies only paths affected by the deletion (active branch) | 1150 |
| a filter of the form field: null becomes true | 384 |
| other | 3 |
| **Total** | **1537** |

The three cases in the group "other" concern one rule and one event in D1. The rule is proc_creation_win_mshta_susp_pattern.yml, with cut|F| = 2. The deletions are CommandLine, ParentImage and both fields together. In M(r), the shorter path through Image removes a longer path from another branch. On this event, however, a filter blocks the branch with the shorter path, so the rule fires only through the longer path. The positive part of the condition does not capture this effect. NULL semantics in the backend does not explain these cases. All negations in the queries are written so that a missing field does not block firing. A separate check found no outcome that depended on NULL semantics. It could not be applied to 21 silenced deletions of another rule, which compares two fields.

Single-field deletions by cut size:

| **cut&#124;F&#124;** | **Rules** | **Deletions** | **Silenced** | **Not predicted** |
|--------------|----------:|--------------:|-------------:|------------------:|
| 1            |       853 |        12,305 |         9594 |               718 |
| 2            |        41 |           819 |  223 (27.2%) |               166 |
| ≥ 3          |        23 |           687 |    67 (9.8%) |                60 |

For cut|F| ≥ 2, the model does not predict 226 of 290 silenced cases. Of these 226 cases, 224 belong to the active-branch group. The other two are the two single-field deletions in the group "other".

The sample and the first events together contain 1548 missed predictions in 246 different rules. Counting a rule once for each reason gives 248. Two rules occur in two groups: proc_creation_win_regsvr32_uncommon_extension.yml and proc_creation_win_rundll32_uncommon_dll_extension.yml.

**Table S6** (Table_S6.csv) has one row for each of the 919 rules. It gives both measures, the number of deletions and silenced cases for each type of deletion, and the missed predictions by reason. Unless a column name says first event, the counts refer to the sample of up to 20 events per rule.

# S8. Collection Profiles

## Definitions

Each profile is a filter on the events of D1 to D3 (Section S7). It can remove whole events or fields from events. It does not change values. **Table S7** (Table_S7.csv) defines the four profiles:

| **Item** | **P1** | **P2** | **P2b** | **P3** |
|----|----|----|----|----|
| Security audit policy | Stronger Recommendation | Windows Default | Windows Default plus Process Creation (success) | as P1 |
| CommandLine in event 4688 | as collected in the datasets | event 4688 not collected | removed | as P1 |
| Sysmon | sysmon-modular, Excludes only | not installed | not installed | SwiftOnSecurity sysmon-config |
| Reverse DNS host names in Sysmon event 3 | removed (DnsLookup=False) | event not collected | event not collected | kept |
| PowerShell script block logging | Security Baseline: 4104 on; 4105 and 4106 off | off | off | as P1 |
| PowerShell module logging (4103, 800) | not set by the sources: as collected in the datasets | off | off | as P1 |
| Other channels | unchanged | unchanged | unchanged | unchanged |

P3 differs from P1 only in its Sysmon configuration. P3 is not a subset of P1, because it keeps some Sysmon events that P1 drops. Six rules therefore have firings under P3 that they do not have under P1. There are 1689 such firings over all runs and 470 over the paired runs. They are not counted as losses.

None of the sources of P1 enables recording of the command line in event 4688. P1 and P3 keep CommandLine as it appears in the datasets. P1 is thus a composite reference level. P2b differs from P2 in that it collects successful process creation events. The command line is absent from these events.

## How the profiles are applied

**Security.** An event is kept if its audit subcategory is enabled for its result, success or failure. If the result is unknown, the event is kept when the subcategory is enabled for at least one result. Domain controllers use the server tab of the recommendations, and other hosts use the client tab. A host is treated as a domain controller if it records event 4768, 4769 or 4771, or any event in the Directory Service log. This gives 8 domain controllers and 374 other hosts. Cells marked IF ("if needed") are treated as not enabled. Subcategories that the recommendations do not list are also treated as not enabled. Events 1100, 1102, 1104, 1105 and 1108 come from the event log service. They do not depend on the audit policy and are always kept.

**Sysmon.** The include and exclude filters of each configuration are applied to every event. Exclude filters take precedence. Events 4, 16 and 255 are not filtered. The documentation says that events 3 and 7 are disabled by default, so they are not collected if a configuration does not mention them. It does not give a default for the other types that a configuration omits, so these types are treated as collected. If they are treated as not collected in both profiles, 103 of 896 rules are lost under P3 (11.5%). In the main variant, 103 of 905 are lost (11.4%).

**PowerShell.** P1 and P3 use the Microsoft Security Baseline. P2 and P2b use the Windows defaults.

## Sources

**Table S8** (Table_S8.csv) lists all nine sources with their versions, commits where they exist, addresses, SHA-256 values, access dates and licences. All sources were accessed on 6 November 2026. SHA-256 values were checked before the profiles were applied. The main configuration sources are:

| **Source** | **Version** | **SHA-256** |
|----|----|----|
| sysmon-modular, Excludes only (Sysmon 15.21, schema 4.91) | release configs-a45dedb13a43 of 14 October 2026, commit a45dedb13a43c0d8ea1fc6b580a0ac396fa74457 | 4c7d27bc2847f7de816ddde90e7de37d5b9473461b27424882e9b93f00cd28a4 |
| SwiftOnSecurity sysmon-config (schema 4.50) | commit 1836897f12fbd6a0a473665ef6abc34a6b497e31 of 17 October 2021 | 055febc600e6d7448cdf3812307275912927a62b1f94d0d933b64b294bc87162 |
| Microsoft audit policy recommendations | commit 2205ce8e55001a9b5e8e0de43981baa8ad782562 | ca4ab3a868c080da87a3678b4e9bf6d19127e0c7bcc40162c17be6db9e325890 |
| Microsoft Security Baseline, Windows 10 version 22H2 | documentation of 18 October 2022 | cbda99d18339ed7445566447323bd1da40b3e31ab7a5fdba1dae024517a52e1a |
| Microsoft Security Baseline, Windows Server 2022 | documentation of 6 September 2021 | 49590cc694626d171fc934fafea6494f13ecd3843086704b7a5b98355909b8e0 |

### Bibliographic data

The Security Baseline has separate packages for Windows 10 and Windows Server 2022, so the four sources give five entries. They are references [22]–[26] in the article. Full commit hashes are given in the table above and in Table S8.

- [22] Hartong O (2026) Sysmon Modular: configuration "Excludes only", release configs-a45dedb13a43, commit a45dedb. https://github.com/olafhartong/sysmon-modular/releases/download/configs-a45dedb13a43/sysmonconfig-excludes-only.xml. Accessed 6 Nov 2026
- [23] Microsoft (2025) System Audit Policy recommendations, commit 2205ce8e55001a9b5e8e0de43981baa8ad782562. https://github.com/MicrosoftDocs/windowsserverdocs/blob/2205ce8e55001a9b5e8e0de43981baa8ad782562/WindowsServerDocs/identity/ad-ds/plan/security-best-practices/Audit-Policy-Recommendations.md. Accessed 6 Nov 2026
- [24] Microsoft (2022) Windows 10 version 22H2 Security Baseline. Security Compliance Toolkit. https://download.microsoft.com/download/8/5/c/85c25433-a1b0-4ffa-9429-7e023e7da8d8/Windows%2010%20version%2022H2%20Security%20Baseline.zip. Accessed 6 Nov 2026
- [25] Microsoft (2021) Windows Server 2022 Security Baseline. Security Compliance Toolkit. https://download.microsoft.com/download/8/5/c/85c25433-a1b0-4ffa-9429-7e023e7da8d8/Windows%20Server%202022%20Security%20Baseline.zip. Accessed 6 Nov 2026
- [26] SwiftOnSecurity (2021) sysmon-config, commit 1836897. https://github.com/SwiftOnSecurity/sysmon-config/tree/1836897. Accessed 6 Nov 2026

## Labels of event types

For the predictions, each event type (channel and EventID) is labelled for each profile. The labels use only the configurations and documentation, not the events in the datasets.

- **Collected:** the profile collects the type, and no filter in the configuration applies to it.
- **Partially collected:** a Sysmon filter applies to the type, or its Security subcategory is audited only on domain controllers.
- **Not collected:** the profile does not collect the type.

For Security events, a type counts as audited if its subcategory is enabled for at least one result. The label does not distinguish success from failure. **Table S9** (Table_S9.csv) gives the labels for 457 rows, the reason for each label and, where known, the audit subcategory. An asterisk means every EventID not listed for that channel. In the channel column, it means every other channel.

| **Channel** | **Rows** | **P1: collected / partial / not** | **P2** | **P2b** | **P3** |
|----|---:|----|----|----|----|
| Security | 413 | 107 / 18 / 288 | 60 / 0 / 353 | 62 / 0 / 351 | 107 / 18 / 288 |
| Sysmon | 31 | 14 / 16 / 1 | 0 / 0 / 31 | 0 / 0 / 31 | 14 / 14 / 3 |
| PowerShell/Operational | 5 | 3 / 0 / 2 | 1 / 0 / 4 | 1 / 0 / 4 | 3 / 0 / 2 |
| Windows PowerShell | 2 | 2 / 0 / 0 | 1 / 0 / 1 | 1 / 0 / 1 | 2 / 0 / 0 |
| PowerShellCore/Operational | 5 | 5 / 0 / 0 | 1 / 0 / 4 | 1 / 0 / 4 | 5 / 0 / 0 |
| All other channels | 1 | 1 / 0 / 0 | 1 / 0 / 0 | 1 / 0 / 0 | 1 / 0 / 0 |

The sources do not describe PowerShellCore/Operational, the PowerShell 7 log. D1 to D3 contain no events from this channel. Its labels are therefore an interpretation. The label affects predictions for PowerShell rules under P2 and P2b. If events 4103 to 4106 in this channel are treated as collected, E0 and E1 each miss 44 more lost rules under P2 and 44 more under P2b.

## Paired sample and full pool

A run is paired if it contains both Sysmon and Security events. There are 117 paired runs among the 119 runs of D2 and 88 among the 592 runs of D3. D1 has only 4 paired files among 276, with 60 events, so it is not used in the paired sample.

- **The full pool** contains 905 rules that fire under P1 on at least one event in D1 to D3. They have 42,711 firings.
- **The paired sample** contains 498 rules that fire under P1 on the paired runs. They have 16,915 firings.

Both pools were evaluated with pySigma 1.5.0 and the SQLite backend 1.2.4.

## Rules that do not fire under P1

Without a profile, 954 rules fire on D1 to D3. Under P1, 49 of them do not fire, so the full pool has 905 rules. The loss under P1 itself is 49 of 954 rules, or 5.1%.

| **Reason** | **Rules** |
|----|---:|
| Security: the audit subcategory is not enabled for the firing events | 34 |
| Sysmon: sysmon-modular excludes the firing events | 11 |
| Sysmon event 3: the events are kept without host names (DnsLookup=False) | 4 |
| **Total** | **49** |

P1 collects the seven Sysmon event types on which the last 15 rules fire, at least in part. One of the four rules in the third group fails to fire only because of NULL semantics in backend 1.2.4. It is net_connection_win_susp_initiated_uncommon_or_suspicious_locations.yml.

**Table S10** (Table_S10.csv) lists the 49 rules, their firing events and the reasons.

# S9. Predictions under the Collection Profiles

The profiles, event type labels, paired sample and full pool are described in Section S8. Unless stated otherwise, the results use pySigma 1.5.0 and the SQLite backend 1.2.4. All losses are relative to P1. A rule is lost if it fires under P1 and fires on no event under the other profile. A lost firing is a rule and event pair that fires under P1 but not under the other profile.

## Lost rules

| **Profile** | **Base** | **Rules lost** | **Share** | **95% Wilson interval** |
|----|----|---:|---:|----|
| P2 | paired sample, 498 rules | 473 | 95.0% | 92.7–96.6% |
| P2b | paired sample, 498 rules | 434 | 87.1% | 83.9–89.8% |
| P3 | paired sample, 498 rules | 52 | 10.4% | 8.1–13.4% |
| P3 | full pool, 905 rules | 103 | 11.4% | 9.5–13.6% |

Only P3 was compared on both bases. Profiles P2 and P2b were compared on the paired sample only.

## Lost firings

| **Profile** | **Base** | **P1 firings** | **Lost firings** | **Event not collected** | **Field absent** | **NULL semantics** |
|----|----|---:|---:|---:|---:|---:|
| P2 | paired sample | 16,915 | 15,660 | 15,660 | 0 | 0 |
| P2b | paired sample | 16,915 | 15,340 | 14,058 | 1264 | 18 |
| P3 | paired sample | 16,915 | 3498 | 3498 | 0 | 0 |
| P3 | full pool | 42,711 | 5027 | 5027 | 0 | 0 |

The values 15,660, 15,322 and 3498 in the article all use the paired sample. For P2b, 15,322 = 14,058 + 1264. It does not include the 18 firings lost only because of NULL semantics in the backend. Of the 15,322 firings, 91.8% are lost because the event is not collected and 8.2% because a field is absent. The field is CommandLine in event 4688 in every case. P2 and P2b have no result for the full pool.

The 434 rules lost under P2b have the following reasons for their lost firings:

| **Reasons**                            | **Rules** |
|----------------------------------------|----------:|
| event not collected only               |       299 |
| event not collected and field absent   |       125 |
| field absent only                      |         8 |
| event not collected and NULL semantics |         1 |
| NULL semantics only                    |         1 |
| **Total**                              |   **434** |

The 18 firings lost because of NULL semantics belong to the two rules in the fourth and fifth rows. They are proc_creation_win_powershell_susp_child_processes.yml with 17 firings and proc_creation_win_rundll32_parent_explorer.yml with one.

### Process creation rules under P2b

The paired sample has 273 process_creation rules. Under P2b, 234 are lost:

| **Reason** | **Rules** |
|----|---:|
| CommandLine is absent, with or without another field that event 4688 does not have | 187 |
| another field that event 4688 does not have | 18 |
| the query uses a field that no event 4688 has, only in a filter or an alternative branch | 17 |
| no event 4688 meets the rule condition | 12 |
| **Total** | **234** |

This table describes how each rule relates to event 4688. The previous table gives the reasons for lost firings, so its counts are not comparable.

## Predictions

Levels E0, E1 and E1+F are defined in Section 2.3. E1+F was computed only for P2b. The predictions were recorded before the outcomes were read. They use the labels in Table S9. A positive outcome means that the rule is lost. There are no false positives.

| **Profile, base** | **Level** | **TP** | **FP** | **FN** | **TN** | **Recall** |
|-------------------|-----------|-------:|-------:|-------:|-------:|-----------:|
| P2, 498           | E0        |    461 |      0 |     12 |     25 |      0.975 |
| P2, 498           | E1        |    470 |      0 |      3 |     25 |      0.994 |
| P2b, 498          | E0        |    188 |      0 |    246 |     64 |      0.433 |
| P2b, 498          | E1        |    197 |      0 |    237 |     64 |      0.454 |
| P2b, 498          | E1+F      |    402 |      0 |     32 |     64 |      0.926 |
| P3, 498           | E0 and E1 |     32 |      0 |     20 |    446 |      0.615 |
| P3, 905           | E0 and E1 |     43 |      0 |     60 |    802 |      0.417 |

For P2b, E1+F treats CommandLine and 19 fields that event 4688 does not have as absent from event 4688. No fields are treated as absent from other collected event types. EventID makes P(r) smaller than L(r) for 72 of the 905 rules, including 40 in the paired sample. All of them use a service without a category.

### Comparison of levels

The McNemar exact test is two-sided, and its unit is the rule.

| **Profile** | **Comparison** | **Only the first is wrong** | **Only the second is wrong** | **p** |
|----|----|---:|---:|---:|
| P2 | E0 and E1 | 9 | 0 | 0.0039 |
| P2b | E0 and E1 | 9 | 0 | 0.0039 |
| P2b | E1 and E1+F | 205 | 0 | 3.9 × 10⁻⁶² |

The same nine rules account for the difference between E0 and E1 under P2 and P2b. These are not two independent results. E0 and E1 give the same predictions for P3. No correction for multiple comparisons was made.

All 205 rules corrected by E1+F are process_creation rules:

| **Reasons for the lost firings**     | **Rules corrected by E1+F** |
|--------------------------------------|----------------------------:|
| event not collected and field absent |                         122 |
| field absent only                    |                           7 |
| event not collected only             |                          76 |
| **Total**                            |                     **205** |

The first two rows contain 129 rules. Many of the 205 rules depend on CommandLine, so their outcomes are not independent.

### Lost rules missed by E1+F under P2b

E1+F misses 32 lost rules. They fall into three groups.

**Events use a path through the absent field (4 rules).** Each rule has a path that avoids CommandLine, so its minimum cut is not removed. The events satisfied only a path through CommandLine:

proc_creation_win_malware_hermetic_wiper_activity.yml, proc_creation_win_pua_chisel.yml, proc_creation_win_susp_ntds.yml, proc_creation_win_wmiprvse_susp_child_processes.yml.

**Values do not match (19 rules).** Event 4688 contains the required fields, but no collected event meets the condition:

proc_creation_win_hktl_certify.yml, proc_creation_win_hktl_certipy.yml, proc_creation_win_hktl_localpotato.yml, proc_creation_win_hktl_relay_attacks_tools.yml, proc_creation_win_hktl_wce.yml, proc_creation_win_hktl_xordump.yml, proc_creation_win_java_susp_child_process_2.yml, proc_creation_win_msiexec_masquerading.yml, proc_creation_win_regsvr32_uncommon_extension.yml, proc_creation_win_remote_access_tools_anydesk.yml, proc_creation_win_remote_access_tools_anydesk_susp_exec.yml, proc_creation_win_remote_access_tools_screenconnect_webshell.yml, proc_creation_win_rundll32_uncommon_dll_extension.yml, proc_creation_win_susp_lolbin_exec_from_non_c_drive.yml, proc_creation_win_susp_progname.yml, proc_creation_win_susp_system_exe_anomaly.yml, proc_creation_win_svchost_masqueraded_execution.yml, proc_creation_win_svchost_uncommon_command_line_flags.yml, proc_creation_win_svchost_uncommon_parent_process.yml.

**Other reasons (9 rules).** NULL semantics in backend 1.2.4 explains six:

proc_creation_win_powershell_susp_child_processes.yml, proc_creation_win_rundll32_parent_explorer.yml, proc_creation_win_susp_parent_execute_itself.yml, proc_creation_win_powershell_script_engine_parent.yml, proc_creation_win_susp_shell_spawn_susp_program.yml, proc_creation_win_wmiprvse_spawning_process.yml.

The other three accept an older EventID (632, 633 or 634) as an alternative. These events are treated as collected but do not occur in the paired data:

win_security_member_added_security_enabled_global_group.yml, win_security_member_removed_security_enabled_global_group.yml, win_security_security_enabled_global_group_deleted.yml.

### Lost rules missed under P3

E0 and E1 miss 20 lost rules in the paired sample and 60 in the full pool. In every case, P3 partially collects the event type, but the SwiftOnSecurity filter removes every firing event. A prediction based on event types cannot detect this loss. The labels do not take field values in the filter into account.

## Labels and the event filter

Labels use the audit subcategory that Microsoft lists for an EventID. The event filter uses the task code in the event where its subcategory is known. On the paired runs under P2, the two methods disagree for 1180 of 1,243,691 events.

- **Event 4672, 1175 events.** The label is not collected, but the event filter keeps the events. Microsoft's list assigns event 4672 to Sensitive and Non Sensitive Privilege Use. The task code in the events gives Special Logon.
- **Events 4723 and 4724, 5 events.** The label is collected, but the event filter removes these failure events. The default policy audits only success.

The disagreement about 4672 does not change any prediction. No rule in the full pool lists 4672 in L(r) or P(r). L(r) includes every Security EventID for 45 rules with the service security. At E0, these rules are predicted to be kept because every profile collects other Security event types. At E1, P(r) contains only the EventIDs required by the rule paths, and 4672 is not among them.

## Recalculation with the newer backend

The comparison of P1 and P2b on the paired runs was repeated with pySigma 2.0.3 and the SQLite backend 2.1.1. The Sysmon and Windows field mappings were also newer. The measures were not recalculated. The predictions E0, E1 and E1+F and profile P3 were recalculated separately. On the 483 rules that fire identically under P1 on both stacks, E1+F corrects the same 200 predictions of E1 on both and makes none worse. Under P3, on the paired sample of 507 rules, 3659 of 3663 lost firings are due to events that were not collected. The other four belong to one rule whose exclusion filter matches the host names that P3 keeps and P1 removes.

|  | **Backend 1.2.4** | **Backend 2.1.1** |
|----|---:|---:|
| rules that fire under P1 | 498 | 507 |
| rules lost under P2b | 434 (87.1%) | 437 (86.2%) |
| firings under P1 | 16,915 | 17,341 |
| firings lost under P2b | 15,340 | 15,651 |
| of these, lost because of NULL semantics | 18 | 0 |

The number of firings under P1, or the number lost under P2b, changed for 28 rules. For 19 of them, the result for the rule also changed. Eleven enter the set of rules that fire under P1, and all are lost under P2b. Six change from lost to kept, and two leave that set. The other nine are lost in both runs. For 23 of the 28 rules, the only reason is that backend 1.2.4 does not treat a negated check on a NULL value as true. The reasons for the other five are:

- two rules: unquoted Boolean values in backend 1.2.4;
- one rule: a negated group written without parentheses in backend 1.2.4;
- one rule: the SQLite limit on expression depth with backend 1.2.4;
- one rule: the newer Sysmon field mapping adds a condition on EventType.

The two rules with the 18 firings listed above are among the 23. In some of the other 21 rules, NULL semantics also prevents firings under P1. The difference between the backends is therefore larger than 18 firings. **Table S12** (Table_S12.csv) lists all 28 rules with their firings and outcomes under both backends.

Across P2, P2b and P3, on the paired sample and, for P3, on the full pool, the outcome changed for 22 rules. Nineteen are the rules above. The other three fire under P1 only with the newer backend and only outside the paired runs. They enter the full pool and are kept under P3. For 16 of the 22 rules, the only reason is the negated check on a NULL value. The other six are three rules with unquoted Boolean values, two rules that exceed the SQLite limit on expression depth and one rule with a negated group without parentheses, all in backend 1.2.4. **Table S13** (Table_S13.csv) lists the 22 rules with their outcomes under both backends.

## Results by rule

**Table S11** (Table_S11.csv) has one row for each of the 905 rules. It gives the log source, both measures, the outcome under each profile and base, the predictions at each level, the reasons for lost firings and the reason for each missed prediction. The P2, P2b and paired P3 columns are empty for rules outside the paired sample. The log_source column contains the rule category or, if there is no category, the service.
