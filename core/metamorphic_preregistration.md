# Metamorphic testing of min|S| and cut|F| — registered before the first run

Status: **fixed before any mutation was generated or scored.**

> **Correction, made after the run and recorded rather than applied silently.** The
> paragraph on mutation mechanics originally said the round trip used `ruamel.yaml`. The
> implementation does not: it loads with `yaml.safe_load_all`, deep-copies the document,
> composes the new selector and condition as data, and re-parses through pySigma. The
> claim that matters — that mutation is composition over the parsed document and that no
> regular expression rewrites a condition — describes the implementation correctly and is
> unchanged. No prediction, pool, seed or success criterion was touched. The wording is
> corrected here rather than left standing, because a registration that misdescribes its
> own method is worth less than one that records its own correction.

Nothing below was written after seeing a result. Deviations found by the run are reported
against this document as written, not by amending it.

## Why this is metamorphic testing and not a recall benchmark

A seeded-defect benchmark of the kind used for rule linters injects a defect and asks a
binary question: did the detector fire? That output is a rate, so a point estimate of
recall needs a sample, and the sample size per operator is what buys precision.

`min|S|` and `cut|F|` are not detectors. They are integers computed exactly over the full
⊆-antichain of satisfying atom sets, so for a given mutation the expected value is not
"something should change" but a specific number. A prediction of the form "`min|S|` rose by
exactly one and `cut|F|` is exactly 1" that holds on 25 rules out of 25 is stronger evidence
than a boolean detector firing on 50 out of 50, because each instance tests an equality
rather than an inequality. This is metamorphic testing: the metamorphic relation is the
predicted transformation of the measure under a semantics-changing edit of known shape.

Two consequences follow, and both are registered here as commitments.

1. **The binding constraint is the number of operators, not the sample per operator.**
   Repeating one operator over more rules adds little, because there is no sampling error
   to shrink; each additional operator extends the region of the perturbation space the
   validation covers at all. We therefore spend the budget on seven operators at 25 rules
   rather than on two operators at 90.
2. **No mean is reported.** A mean recall across operators would be a meaningless summary
   of deterministic predictions. Results are reported per operator, and every rule whose
   outcome departs from the prediction is named individually with its corpus path.

## Mutation is applied to the parse tree, never to the condition text

Mutations are constructed on the parsed detection block and composed with the parsed
condition, then re-parsed through the same parser the measurement uses before scoring. No
regular expression rewrites a condition string at any point.

This is a deliberate design constraint rather than an implementation convenience. A
regex-based condition rewriter is exactly what limits the comparable benchmark of
Tyagi (2026, https://doi.org/10.2139/ssrn.6823718),
whose `strip_filter_on_noisy` operator reaches 0.94 rather than 1.0 because the pattern
`\band\s+not\s+…` does not match a negation nested inside a disjunction, as in
`selection and ( ( not filter_folder ) or susp_flags or ( cmd_has_flags ) )`. That work
declines to embed a full condition-language parser in its benchmark, judging the gain at no
more than six percentage points. The parser is a precondition of this paper's measurement
and already handles polarity through nested groups (§3.3), so the limitation does not
transfer.

## Operators

Each operator applies one edit to a clean rule. `before` and `after` denote the measure on
the unmutated and mutated rule.

| # | Operator | Prediction | Kind | What it tests |
|---|---|---|---|---|
| O1 | Add a conjunct binding a field the rule already binds, with a fresh value | `min\|S\|` after = before + 1; `cut\|F\|` after = 1 | exact | §3.6; the 995-rule population that stacks constraints on one field |
| O2 | Add a conjunct binding a field disjoint from every field the rule binds | `min\|S\|` after = before + 1; `cut\|F\|` after = 1 | exact | §6.2 item 1, and the headline 99.1 % result |
| O3 | Rewrite `all of S*` as `1 of S*` where the selectors bind disjoint fields | `min\|S\|` after < before; `cut\|F\|` after > before | directional, exact value recorded | the tension between the two axes |
| O4 | Split one selection into a disjunction over two disjoint attribute groups | `cut\|F\|` after = 2 | exact | §5.3, the mechanism that produces resistance |
| O5 | Add a filter of k atoms under negation | `min\|S\|` after = before; `escape` after = before + k | exact | §3.3, the zero contribution of negated subtrees |
| O6 | Duplicate an existing atom (same field, same value) as a further conjunct | `min\|S\|` after = before; `cut\|F\|` after = before | exact | §3.2, atom identity |
| O7 | Graft an M/M\* shape: cheap paths carried by field f, plus one longer path that survives falsification of f | `cut\|F\|` after = 2; f is **not** a necessary field | exact | regression guard at corpus scale |

### O2 carries the headline result

O2 is the falsifiable form of this paper's strongest claim. If adding a conjunct on a
disjoint field does not leave `cut|F|` at 1, then a conjunct is not an independent
chokepoint and the 99.1 % figure of §5.3 does not mean what the paper says it means.

The sample for O2 is stratified deliberately: it draws from rules with `cut|F| = 1` **and**
from the 211 rules with `cut|F| ≥ 2`. The second stratum is the sharper test, because there
the prediction is that a single added conjunct *collapses* the measure to 1. Both strata
carry the same predicted value, so the stratification strengthens the test without changing
what is predicted.

### O7 answers a question the manual sample cannot

O7 reconstructs, on real corpus rules, the shape on which the single genuine defect in
these definitions was caught during development: quantifying over the minimum-cardinality
sets `M*` rather than the full antichain `M` reported 28 false violations of the §3.6
equivalence. Five unit tests already pin the properties that early implementations broke.
O7 asks the same question at corpus scale, and it is the answer to a reviewer who asks how
we know no further defect of that class remains — an answer the 30 hand-verified rules
cannot give, because they were not chosen adversarially.

## Pools, sampling and reporting

For each operator the **applicable pool** is the set of scored rules to which the edit can
be applied at all: the field or shape the operator needs is present, and the mutation does
not make the rule unsatisfiable. Pool size is reported beside N in every table, because
25 of 2 000 and 25 of 30 are different evidence and the reader cannot tell them apart
otherwise.

Sampling is deterministic: `random.Random(pins.SEED)` — 20260829 — over the pool in
sorted path order, the seed already used for the stratified verification sample. N = 25 per operator, or the
whole pool where it is smaller than 25.

Reporting, fixed in advance:

- one row per operator: operator, prediction, pool size, N, number of rules matching the
  prediction;
- every non-matching rule named by corpus path, with its before and after values, and a
  stated cause;
- no averaging across operators, and no aggregate recall figure.

## Registered falsification criterion

A prediction holds for an operator only if it holds for **every** sampled rule. One
counterexample falsifies the prediction for that operator; it is not absorbed into a rate.
Should O2 fail on any rule, §5.3 and §9 must be revised before submission rather than
after, and the failure is reported whether or not it is convenient.

---

# Addendum: O8, registered after the first run

**Status of this section.** Everything above was fixed before any mutation was generated and
is unchanged. This section is not: it was written after the seven registered operators had
been run and reported. It is therefore weaker evidence than they are, and it is kept
separate and labelled rather than folded into the registration, so that no reader has to
take on trust which predictions preceded which results. What it does keep is the discipline
that matters most here — the prediction, the pool, the sample and the falsification
criterion below were written down before O8 was implemented or run even once.

**Why an eighth operator at all.** The seven cover the four recursive clauses that define
`min|S|` and the choice of quantifier that distinguishes `cut|F|`, which is the argument
§4.3 gives for their number. They do not cover the value modifiers of §3.2, because a
modifier changes what an atom *means* rather than how the condition tree is shaped. One
modifier is an exception: `|all` turns a list-valued field from a disjunction over its
values into a conjunction, which does change the antichain. That is a perturbation of
exactly the registered kind, and it was reachable from the start; it was missed, not
excluded.

**O8 — flip a list-valued field from its default disjunction to `|all`.**

| # | Operator | Prediction | Kind | What it tests |
|---|---|---|---|---|
| O8 | Append `\|all` to one list-valued field of the positive selector | `min\|S\|` after = before + (k − 1), where k is the length of that list; `cut\|F\|` after = before | exact | §3.2, the conjunctive modifier; that `min\|S\|` counts atoms while `cut\|F\|` counts fields |

The two halves of the prediction are the point of the operator: k − 1 further atoms are
required, all of them on a field that was already bound, so `min|S|` must rise by exactly
k − 1 while `cut|F|` must not move at all. An operator that moved both would show the two
measures were not separating atoms from attributes as §3.6 claims.

**Applicability, stated so the prediction is well-posed.** As with O6b, the edit predicts an
exact value only under a condition that has to be imposed rather than assumed:

1. the condition's positive part is a single selector written as a **map**, not a list of
   maps — shapes `S` and `S and not F`, the negated part contributing nothing to `min|S|`
   by §3.3, which O5 pins independently;
2. the chosen field's value is a list of at least two scalars;
3. the field's modifier chain contains `contains` and does not already contain `all`.

Condition 3 is what keeps the mutated rule satisfiable, which the pool definition above
requires: several `contains` patterns can hold of one string, whereas several exact,
prefix or suffix patterns on one field generally cannot, and flipping those would
manufacture the dead paths §5.4 measures rather than test the measure. Where more than one
field qualifies, the first in document order is taken, so the edit is deterministic.

**Sample and reporting.** Unchanged from above: `random.Random(20260829)` over the pool in
sorted path order, N = 25 or the whole pool where smaller, pool size reported beside N, every
deviation named with its corpus path and its before and after values, no averaging.

**Falsification criterion.** As for every operator above: the prediction holds only if it
holds for every sampled rule, and one counterexample falsifies it for O8. Because this
operator is post-hoc, one further commitment applies. A failure here is reported and
diagnosed exactly as O3's and O6's were; it is not resolved by narrowing the applicability
condition until it passes. If the result requires a narrower operator, both are reported,
as O6 and O6b are.

## O8b, written after O8 was run and before O8b was

O8 held on 23 of 25. Both departures have one cause, and it is in the mutation rather than
in the measure: a Sigma selector may bind the same field under two keys that differ only in
their modifier chain — `CommandLine|contains|all` beside `CommandLine|contains` is an idiom
in the corpus — so renaming the second key to `…|contains|all` collides with the first, and
the map keeps one of them. The edit then deletes a group of atoms instead of conjoining a
list, which is not the registered edit and cannot be expected to satisfy its prediction.

O8b is O8 with exactly one further applicability condition, and no change to the prediction:
the renamed key must not already exist in the selector. Nothing else moves — same pool
definition, same seed, same N, same falsification criterion. O8 keeps its raw 23 of 25 with
the mechanism named; O8b is reported beside it, not in place of it, for the same reason O6
keeps its 24 of 25 beside O6b.
