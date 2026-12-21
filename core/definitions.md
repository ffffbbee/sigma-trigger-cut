# Operational definitions — fixed BEFORE any counting

Status: D0–D3b were frozen at Step 1, before any counting. Two changes were made afterwards
and are marked in place rather than folded in silently, because the value of a
pre-registration is destroyed by editing it invisibly:

1. **D3a revised** — necessity re-quantified from the minimum-cardinality sets `M*` to the
   full ⊆-antichain `M`. A definitional correction, not a new hypothesis; it moved six
   reported figures, all listed at the end of D3a. The corpus was re-run.
2. **D3c added** — `cut|F|`, which did not exist at Step 1 and is explicitly *not*
   pre-registered.

Everything else stands as frozen. Any further change requires a re-run with the version
recorded.

Corpus: SigmaHQ/sigma at commit `da9bb07d642a2826e89702445d32c795209ec108` (2026-08-19).
Parser: `pysigma` 1.5.0.

---

## D0. Unit of analysis

A **rule** is one YAML document with a `detection` block and a `condition`. Sigma *correlation* rules are a distinct rule type and are counted separately (their event-support is > 1 by construction and is not comparable to per-event rules).

Sigma matching semantics are **per-event**: every named search identifier in `detection` is evaluated against the same single log event. Therefore the interesting quantity is not "how many events" but "how many attribute constraints within one event".

## D1. Atomic predicate

> **An atomic predicate is one constraint `(field, modifiers, value)`** — a single field/value pair as it appears in a detection item, after pysigma has applied modifiers. Keyword expressions with no field are atoms with `field = None`.
>
> A named selection/filter **block is NOT an atom**.

### Why this choice, and why the alternative is rejected

The alternative — atom = selection block — makes the metric **degenerate**. For the dominant Sigma idiom `selection and not filter`, it yields `min|S| = 1` *by construction*: one match of `selection` suffices, and `not filter` only narrows. A finding of the form "X % of rules have single-point dependency" would then be a restatement of the idiom, not a measurement, and a reviewer will say so immediately.

The positive justification is the threat model, not convenience: an adversary mutates **attributes** — a file name, a command-line flag, an argument — not abstract "selections". All five evasion types in Uetz et al. (USENIX Sec 2024) operate at attribute level. The attribute is therefore the correct unit of evasion cost.

**Consequence:** under D1, `min|S|` for `selection and not filter` equals the width of the narrowest conjunction inside `selection` — a quantity that genuinely varies across the corpus and is not known in advance. This is what makes the gate in Step 2 a real test rather than a formality.

### Atom identity (canonicalisation)

Two atoms are the same atom iff they have the same `(field, canonical_value)` where `canonical_value` is the pysigma value rendered deterministically (wildcards preserved). Rationale: an adversary who changes one attribute defeats every constraint on that same attribute/value simultaneously, so counting it twice would overstate the required evidence.

Modifiers (`contains`, `endswith`, `startswith`, `re`, `base64`, …) are recorded per atom for metric 5 but do **not** distinguish atom identity.

## D2. Treatment of `not`

> **A negated subtree contributes zero atoms to `min|S|`.**

A filter does not require positive evidence; it only has to be *not* satisfied, which costs the adversary nothing — indeed it is a documented escape hatch.

Filters are not discarded. They are measured by a separate quantity:

> **`escape_set(rule)` = the number of distinct atoms occurring under negation.**

This yields a result in its own right, stated as an asymmetry: **filters widen the evasion surface without changing `min|S|`.** It is the structural counterpart of Uetz's empirical evasions.

### Nested negation
`not (a and not b)` is normalised by pysigma's parse tree. Any atom whose path from the root passes through an **odd** number of `ConditionNOT` nodes is negated and contributes 0 to `min|S|`; an even number means it is positive. This is applied mechanically from the parse tree, never by inspecting rule prose.

## D3. `min|S|` — minimal detection-critical event set

Let φ(rule) be the boolean formula over atoms produced by pysigma's condition parser (with all named identifiers resolved inline).

> `min|S|(rule) = min { |S| : S is a set of positive atoms whose simultaneous truth makes φ satisfiable }`

Read operationally in both directions: the minimum number of attribute constraints an adversary must satisfy to be caught, and equivalently **the minimum number of attributes it suffices to change to be missed**.

**Single-point dependency:** `min|S| = 1`.

### Computation — exact, not greedy

The linear recursion sketched in the plan (`AND → union`, `OR → argmin by size`) is **not exact**: greedy argmin at an OR cannot see that a larger branch may share atoms with a sibling AND branch. Counter-example: `(A or B) and (A or C)` — greedy may return `{B, C}` (size 2) where `{A}` (size 1) suffices.

The implementation therefore computes, bottom-up, the **antichain of minimal satisfying atom sets** at each node:

```
minsets(ATOM a)      = { {a} }
minsets(NOT c)       = { {} }                                  # D2
minsets(AND c1..cn)  = minimalise{ s1 ∪ … ∪ sn : si ∈ minsets(ci) }
minsets(OR  c1..cn)  = minimalise( minsets(c1) ∪ … ∪ minsets(cn) )
min|S|               = min{ |s| : s ∈ minsets(root) }
```

where `minimalise` keeps only ⊆-minimal sets. This is exact for the monotone part of the formula, which is the whole of it once D2 zeroes the negated subtrees.

**Termination guard.** The antichain can blow up in principle. A cap on antichain cardinality is enforced per node; any rule that hits the cap is recorded and reported separately rather than silently approximated. The number of such rules must be stated in the paper.

## D3a. Carrying fields — necessary and possible (no tie-break)

> **Revision, post-Step-2.** The quantification in this section was corrected after the
> corpus run: necessity was originally taken over the minimum-*cardinality* sets, and is
> now taken over the full ⊆-antichain. See the note at the end of this section for what
> changed and why. The `min|S|` figures of D3 are unaffected.

Two collections must be distinguished, because "minimal" reads both ways:

> **M(rule)** — the full ⊆-minimal antichain of D3 (every satisfying path that contains no
> other satisfying path).
> **M\*(rule)** — the members of M of minimum cardinality, i.e. of size `min|S|`.

`M* ⊆ M`, usually strictly: a rule may fire through a cheap path and, independently,
through a costlier path that no cheap path subsumes.

`min|S|` is a cardinality and is unambiguous. The *identity* of the carrying atoms is
not: **2399 of 3756 rules (63.9 %) have more than one ⊆-minimal satisfying set** (2297,
61.2 %, have more than one even within `M*`), and 728 have ten or more. Reporting "the"
carrying set therefore requires choosing one of several equally minimal representatives.

Choosing one is not acceptable for a published metric. Ordering by hash is
irreproducible across runs; ordering canonically is reproducible but systematically
biased toward whichever atoms sort first, which measurably moves the numbers
(HHI 0.1064 vs 0.1161, `Image` 12.9 % vs 15.5 % on the same corpus). Neither is a
property of the corpus.

Field carriage is therefore defined over `M` — the **full** antichain, not `M*` — at
**field** level:

> - Field `f` is **necessary** iff *every* `S ∈ M` contains at least one atom on `f`.
> - Field `f` is **possible** iff *some* `S ∈ M` contains an atom on `f`.

Field level, not atom level, is the correct granularity: for `Image: a OR Image: b`
the two minimal sets are `{(Image,a)}` and `{(Image,b)}`, whose atom intersection is
empty even though the detection unconditionally hinges on `Image`. The necessary-field
definition captures that; an atom-level intersection would not.

Both quantities are computed directly from `M` and involve no choice of representative,
so they are invariant under any ordering. Reported metrics use them:

- **necessary** fields answer "which attributes must the adversary engage in every case"
  — the conservative, load-bearing measure;
- **possible** fields answer "which attributes could carry the detection" — the
  permissive upper bound.

A rule with an empty necessary set has no single field chokepoint: its minimal sets are
carried by disjoint fields. This is reported as its own count, not hidden.

The single canonical representative is retained in the per-rule CSV as `min_fields`
purely for traceability when inspecting an individual rule, and is not aggregated into
any published metric.

### Why `M` and not `M*` — the correction

The first implementation quantified necessity over `M*`. That is the natural reading of
"minimal", and it is wrong for this purpose. A field can lie in every *cheapest* path and
still not be one the rule cannot fire without: falsify it, and a costlier path may carry
the detection anyway. Calling such a field necessary asserts a chokepoint that does not
exist.

It also broke the equivalence of D3c below in one direction, on **28 rules (0.75 %)** —
for instance `proc_creation_win_renamed_cloudflared.yml`, whose 38 cheapest paths all rest
on `Hashes` while a longer `CommandLine` path survives falsifying it. The defect was found
by hand verification, not by the brute-force cross-check, which shares these definitions
and therefore cannot see them being wrong.

Effect of the correction on published figures: rules with no necessary field 277 → **305**
(7.4 % → 8.1 %); distinct necessary fields 304 → **300**; necessary-field HHI 0.0764 →
**0.0770**; `CommandLine` necessary in 1119 → **1117**; `Image` necessary in 693 → **681**,
possible in 1365 → **1404**. `min|S|`, `escape_set` and `cut|F|` are unchanged, since none
of them was ever computed over `M*`.

## D3b. Field-level support — `min|F|`

`min|S|` counts *atoms*. Two atoms can constrain the same attribute, in which case a
single attribute change defeats both and the count overstates robustness. A real
example found during hand verification
(`microsoft365_new_federated_domain_added_audit.yml`):

```yaml
selection_domain:    { Operation|contains: domain }
selection_operation: { Operation|contains: [add, new] }
condition: all of selection_*
```

`min|S| = 2`, but both atoms sit on `Operation`; one edit to that single field evades
the rule. This is not rare: **982 rules (26.1 % of the corpus) have `min|S| ≥ 2` with
every required atom on one field.**

A second quantity is therefore needed. The one first defined here was:

> ~~`min|F|(rule)` = the number of **distinct necessary fields** (D3a).~~ **Withdrawn.**

**`min|F|` is withdrawn and is not reported.** It was introduced as "the cost in
attributes" and described here as the better proxy for evasion cost. That reading is
backwards, and the error is worth recording rather than deleting. A necessary field lies in
*every* satisfying path, so each one is **independently sufficient** to defeat the rule:
counting them counts *chokepoints*, not obstacles. A rule with three necessary fields is
not three times harder to evade — it is three times easier to find a way in. Resistance
comes from having **no** necessary field, which `min|F| = 0` reports as the *weakest*
value on a scale where it is in fact the strongest.

The quantity that actually answers "how many attributes must an adversary alter" is a
minimum transversal, defined next.

## D3c. Evasion cost — `cut|F|` (added post-Step-2)

> **Provenance.** This section was added after the Step-2 corpus run and is therefore
> **not** part of the pre-registered definitions. It is recorded here, dated and marked,
> so the released artefact matches the published analysis; the pre-registered material is
> D0–D3b as revised above. `cut|F|` is a derived quantity computed from the same antichain
> `M` and required no re-parse.

> `cut|F|(rule)` = the least number of distinct fields such that falsifying every atom on
> those fields falsifies **every** `S ∈ M`.

`cut|F| = 1` is a **single-attribute chokepoint**. The quantification is over `M` and not
`M*`: evasion must kill every way the rule can fire, so a transversal computed over the
cheapest paths alone leaves costlier paths live and understates the cut. This was an actual
defect, caught by `verify_cutf.py`.

**Relation to D3a.** Because both range over `M`:

> **cut|F|(rule) = 1 ⟺ the rule has at least one necessary field.**

Proof both ways is immediate: a field in every `S ∈ M` is a 1-transversal, and a
1-transversal field is in every `S ∈ M`. The implementation asserts this per rule; the
corpus run reports 3451 rules with a necessary field, 3451 with `cut|F| = 1`, and 0
disagreements over all 3756. Under the withdrawn `M*` quantification the ⟸ direction
failed on 28 rules — which is how the defect was found.

**Boundary cases.** `cut|F| = 0` is returned when some `S ∈ M` is carried entirely by
fieldless keyword atoms: there is no field to falsify, and evasion acts at the substring
level instead. It is a separate category, **not** the bottom of the scale, and is reported
outside the ranked rows. The search is exhaustive, and so exact, for every rule whose
satisfying sets bind at most `CUT_EXACT_MAX_FIELDS = 20` distinct fields, which is every rule
of this corpus. `None` is kept for a rule above that universe that would need more than
`CUT_MAX_FIELDS = 4` attributes; none exists here. Until the exhaustive search was added,
eight rules needing five to seven attributes were reported as `None`.

| measure | rules | share |
|---|---:|---:|
| single-point by atoms (`min\|S\| = 1`) | 1311 | 34.9 % |
| single-attribute chokepoint (`cut\|F\| = 1`) | 3451 | 91.9 % |
| resistant (`cut\|F\| ≥ 2`) | 219 | 5.8 % |

## D4. `x of` quantifiers

`1 of X`, `all of X`, `N of X`, `1 of them`, `all of them` are expanded by pysigma into OR/AND trees before D3 is applied, so no special handling is required. This is verified by unit test rather than assumed.

## D5. Structural form (for stratification)

Each rule is assigned exactly one **condition shape** from the raw `condition` string plus the parse tree, used to stratify results and to run the Step-2 tautology gate:

- `S` — single identifier
- `S and not F` — one positive identifier, one or more negated
- `S1..Sn` — conjunction of positive identifiers
- `1 of S*` / `all of S*` / `N of S*`
- `top-level or` — two or more terms joined by `or` at the top level
- `nested` — anything with mixed/nested operators not matching the above
- `correlation` — Sigma correlation rule

**"Multi-component"** = the condition references ≥ 2 named search identifiers.

## D6. Corpus inclusion criteria

Included: `rules/`, `rules-emerging-threats/`, `rules-threat-hunting/`.
Excluded, counted and reported separately: `rules-compliance/` (3), `rules-placeholder/` (23), `deprecated/` (172), `unsupported/` (87).

Rationale: placeholders are not deployable, deprecated/unsupported are out of service, compliance rules are not detections. All exclusions are reported with counts so the slice is reconstructible.

Rules that fail to parse are **reported with the reason**, never silently dropped.
