# Algorithms

`definitions.md` says what the quantities *are*; this says how they are computed, where the
computation is bounded, and how each result is checked by something that does not share its
method. Written so the measurement can be reimplemented from this document without reading
the code, which is the test of whether it is reproducible.

Nothing here is approximate. Every bound below causes a rule to be reported as undetermined
rather than estimated, and the counts of such rules are published.

---

## 1. From a rule to a boolean formula

`pySigma 1.5.0` parses the rule and inlines the named selectors, giving a tree over
`AND`, `OR`, `NOT` and leaf expressions. We add no parsing of our own; the layer above the
tree is what this paper contributes.

Leaves become **atoms**, `(field, canonical value)`, with `field = None` for a fieldless
keyword. Modifier semantics matter and are pinned by test (§3.2 of the manuscript):

| Construct | Tree shape |
|---|---|
| `f\|mod: [a, b, c]` | `OR` over three atoms on `f` |
| `f\|mod\|all: [a, b, c]` | `AND` over three atoms on `f` |
| a selector written as a list of maps | `OR` of `AND`s, one branch per map |
| `\|windash`, `\|base64offset` | `OR` over the generated variants, one field |
| `\|re` | one opaque atom; the pattern is not decomposed |

Two atoms are the same atom iff field and canonical value agree, so a constraint repeated
across branches is counted once.

---

## 2. min|S| — the antichain of minimal satisfying sets

**Definition.** The ⊆-minimal sets of positive atoms whose simultaneous truth satisfies the
formula. `min|S|` is the smallest cardinality among them.

**Computation** (`minsupport.minsets`) is a bottom-up recursion returning the whole
antichain, not just its cheapest member:

```
M(atom a)        = { {a} }
M(¬c)            = { ∅ }                     negated subtrees contribute no positive atom
M(c₁ ∧ … ∧ cₙ)   = min⊆ { S₁ ∪ … ∪ Sₙ : Sᵢ ∈ M(cᵢ) }
M(c₁ ∨ … ∨ cₙ)   = min⊆ ( M(c₁) ∪ … ∪ M(cₙ) )
min|S|           = min { |S| : S ∈ M(root) }
```

The `AND` case is a cartesian product, so the antichain can grow multiplicatively. It is
minimalised at every node (`_minimalise`), which is what keeps it tractable: a set that is a
superset of another satisfying set is dropped immediately rather than at the end.

**Why the whole antichain and not the cheapest sets.** Everything downstream — necessary
fields, the cut, the §3.6 equivalence — quantifies over `M`. Restricting to the
minimum-cardinality members `M*` was an actual defect: a field can lie in every cheapest
path while a costlier path survives its falsification. It produced 28 false violations of
the equivalence and is now pinned by unit test.

**Bound.** `pins.ANTICHAIN_CAP = 20 000` sets at any single node. Exceeding it raises
`AntichainOverflow`; the rule is reported by name, never approximated. One corpus rule hits
it.

**Determinism.** Iterating a set of frozensets follows string hashing, which is randomised
per process. Ordering by cardinality alone therefore leaves ties broken differently every
run, so `|S|` stays stable while the *fields* attributed to it drift. `_sort_key` orders by
cardinality and then by the canonicalised atoms, pinning the choice. A regression test
covers it, and `run_core.py --check-determinism` re-runs the whole measurement under a second
`PYTHONHASHSEED` and asserts byte-identical output.

---

## 3. cut|F| — the minimum attribute transversal

**Definition.** The least number of distinct fields whose falsification defeats *every*
satisfying set.

**Computation** (`minsupport.cut_fields`): project each set of `M` onto its fields, then
search for a minimum hitting set by increasing size:

```
fsets = [ { field(a) : a ∈ S, field(a) ≠ None } for S ∈ M ]
limit = |universe|        if |universe| ≤ CUT_EXACT_MAX_FIELDS   (exhaustive: always returns)
        CUT_MAX_FIELDS    otherwise
for k = 1 … limit:
    for every k-subset c of the field universe:
        if c meets every member of fsets: return k
return None
```

**Direction, which is counter-intuitive.** A necessary field lies in every minimal set, so
each one is *independently sufficient* to defeat the rule. More necessary fields therefore
mean more single-attribute chokepoints, not more obstacles. Resistance comes from having
none — from satisfying sets carried by attributes that do not intersect.

**Boundary values.** `0` when some minimal set is carried entirely by fieldless keyword
atoms: no field exists to falsify. The manuscript reports those rules as *n/a* rather than
as 0, because the cut is undefined for them rather than cheap. `None` only for a rule whose
sets bind more than `pins.CUT_EXACT_MAX_FIELDS = 20` fields and that needs more than
`pins.CUT_MAX_FIELDS = 4` of them; no corpus rule does. Eight rules need five to seven
attributes and were reported as undetermined until the search was made exhaustive below
that universe; they are now reported with their exact value.

**Complexity.** Exponential in the field universe, which is why the bound exists: twenty
fields is about a million subsets. In practice the universe per rule is small and the search
terminates at k = 1 for 91.9 % of the corpus.

---

## 4. filter-cut — the second route to suppression

**Why it exists.** `cut|F|` ranges over `M`, which holds positive atoms only, so it prices
one way of silencing a rule: break the positive requirement. Entering a filter is the other,
and §3.3 of the manuscript names it without pricing it. For a rule already at `cut|F| = 1`
no second route can be cheaper, so the quantity is computed for the `cut|F| ≥ 2` stratum,
which is where the two routes can disagree at all.

**Definition.** The least number of distinct fields whose *setting* — as against
falsification — makes some negated subtree true and the whole condition false.

**State model.** The rule is firing. Every positive atom therefore holds and every escape
atom does not; the adversary turns some collection `T` of escape atoms true and changes
nothing else. An atom occurring both positively and under negation is taken as true, the
state a firing rule puts it in; one corpus rule in this stratum is of that kind.

**Computation** (`filter_cut.suppression_sets`) is the recursion of §2 run over both
polarities at once, so De Morgan is applied by the traversal rather than by rewriting the
tree first. Writing `T(c)` for the ⊆-minimal `T` that make `c` true and `F(c)` for those
that make it false:

```
T(a) = { ∅ }      F(a) = ∅            a positive atom: true whatever T is
T(a) = { {a} }    F(a) = { ∅ }        an escape atom: true exactly when a ∈ T
T(¬c) = F(c)      F(¬c) = T(c)
T(c₁ ∧ … ∧ cₙ) = min⊆ { T₁ ∪ … ∪ Tₙ }        F(c₁ ∧ … ∧ cₙ) = min⊆ ( F(c₁) ∪ … ∪ F(cₙ) )
T(c₁ ∨ … ∨ cₙ) = min⊆ ( T(c₁) ∪ … ∪ T(cₙ) )  F(c₁ ∨ … ∨ cₙ) = min⊆ { F₁ ∪ … ∪ Fₙ }

filter-cut = min { |{ field(a) : a ∈ T, field(a) ≠ None }| : T ∈ F(root) }
```

The two empty values are different and the distinction carries the result. `{ ∅ }` is the
antichain whose one member is the empty set — satisfied at no cost. `∅` is the empty
antichain — not satisfiable at all.

**Undefined is a real value.** `F(root) = ∅` means no `T` silences the rule, and the entry
is left blank rather than filled with a number. It is not a degenerate case: a filter under
one branch of a top-level disjunction silences that branch while the other goes on firing,
and 12 of the 219 rules in the stratum are exactly that. Reporting them as some large
number would err in the opposite direction to reporting them as 1.

**Effective cost.** `min(cut|F|, filter-cut)` where both are defined, `cut|F|` otherwise.
This is what the second table of §5.7 restates the shape column against.

**Bound.** The same `pins.ANTICHAIN_CAP` at every node, for the same reason as §2: the
conjunctive cases are cartesian products. No rule in the stratum reaches it, and one that
did would be reported rather than approximated.

**Boundary value.** A `T` carried entirely by fieldless atoms would suppress by injecting a
substring rather than by setting an attribute. §5.3 declines to score that as an attribute
edit, so it is recorded in its own column instead of counted as a cut of 1; no rule in this
stratum has one, so the question does not arise in the reported figures.

**Check.** `filter_cut_resistant.py` recomputes `cut|F|` from the parse tree for every rule it
prices and asserts agreement with `results.csv`, so a divergence between the two
implementations of the first route would surface here rather than pass unnoticed. Two rules
were additionally read by hand against their YAML, one from each outcome — a collapsing rule
and an undefined one — because a recursion of this shape is the kind of thing that can be
self-consistently wrong.

---

## 5. Null models for cut|F| = 1

**Why.** 91.88 % means nothing without a baseline: if formulas of this size generically have
a transversal of size one, the figure restates combinatorics rather than authoring practice.

**Two arms, differing in how much of the rule they hold constant.** *A* keeps each parse
tree exactly and permutes only which atom sits at which leaf, so it has no tunable parameter
at all. *B* discards the tree and rebuilds it at random over the same atom multiset, which
needs a mixing probability for AND against OR; it is run at 0.5 and at the corpus's own
0.545 over internal nodes. Matching the shape distribution as well would close the null on
the very property under test.

**The test is the equivalence, not the antichain.** By §3.6, `cut|F| = 1` exactly when some
field is necessary, and a field is necessary exactly when falsifying every atom on it
defeats the formula. So the arms ask:

```
sat(t, F)      evaluate t with every atom on a field in F false, all other atoms true
cut|F| = 1  ⟺  ¬sat(t, all fields)  ∧  ∃ f : ¬sat(t, {f})
```

One evaluation per candidate field, linear in the tree, against an antichain that is
exponential. This is not an optimisation but the difference between a computation that
finishes and one that does not: real Sigma conditions stay small enough for the antichain,
random trees over the same atoms do not, and building one to answer a yes/no question made
the random arm intractable before the test was changed. `verify_cutf.py` applies the same
equivalence to the corpus, so the two agree by construction; they were also checked to agree
numerically, the fast path reproducing both the observed 91.88 % and arm A's 86.80 %.

**Determinism and reporting.** Seeded from `pins.SEED`; ten replicates per arm; the spread
across replicates is reported beside every mean, and so is the count of draws that exceeded
the antichain cap — zero in every arm, so no share is computed on a surviving subsample.

**What the arms do not settle.** `B` holds each rule's atom multiset and field count fixed,
and both are authoring decisions. Its baseline is therefore conditional on the corpus's own
atom budget, which §7 states. The ordering the arms establish is robust to that; the point
estimate is not.

---

## 6. Cost of the rewrite §6.2 recommends

**Why.** §6.2 recommends trading a conjunction for a disjunction over disjoint attributes,
and §6.1 concedes that the conjunction is a rational answer to false-positive pressure. The
recommendation is normative and one side of its ledger was unpriced. This prices the side
that the corpus can price.

**Structure, exact.** Each of the 612 `all of S*` rules is reparsed, its top-level
conjuncts taken as the blocks, and the tree rebuilt as a disjunction over the same blocks.
`min|S|` and the antichain size are recomputed on both, by the same recursion as §2. No
assumption enters: this is the triggering cost the rewrite gives away.

**The obvious volume proxy does not work.** The count of minimal paths grows for 314 rules,
shrinks for 258, and its median does not move. What the rewrite changes is the cost of the
cheapest path, not the number of paths, so the antichain size is reported and then set
aside.

**Volume, parametric.** Alert volume needs a per-block match probability, which no public
artefact supplies. Rather than invent one, the multiplier is a closed form in it: under
independence a conjunction of *n* blocks each matching with probability *p* fires with
`p**n`, the disjunction with `1 - (1-p)**n`, so

```
multiplier(p, n) = (1 - (1 - p)**n) / p**n   ~   1 / p**(n-1)   for small p
```

reported across three decades of *p* so the reader supplies the operating point. Independence
is the assumption that makes this arithmetic rather than measurement, and it flatters the
result: correlated blocks make the conjunction fire more often than `p**n` and shrink the
multiplier. The table is an upper bound under the stated model, not an estimate.

The structural half is in `../paper1/rewrite_cost.csv`; the multiplier cells follow from the
closed form.

---

## 7. Necessary and possible fields

`necessary = ⋂ fields(S) over S ∈ M`, `possible = ⋃ fields(S)`. Both quantify over the full
antichain, for the reason in §2.

**Asserted invariant.** `cut|F| = 1` ⟺ at least one necessary field exists. The proof is a
one-line set identity, and it holds only when both sides range over the same collection —
which is exactly what the M/M\* defect broke. `analyse_yaml_doc` asserts it per rule, on
every run, rather than trusting it.

---

## 8. Co-satisfiability of a minimal set

`cosat.py` asks whether the atoms of a minimal set can hold in one event, since a set that
cannot is not a real detection path. Each atom's value is reduced to a match shape — exact,
prefix, suffix, infix — and pairs on the same field are tested for compatibility. A pair
involving any other value — a regex, an expansion (`|windash`, `|base64offset`), an interior
`*` or any `?` — is **undecided**, not assumed satisfiable: 111 rules land there and are
reported as such rather than counted either way. Of the 74 that contain no regex, 53 are
undecided through an expansion and 21 through an interior wildcard.

---

## 9. Independent re-computation

Two checkers share the parse tree with the primary implementation and nothing else, so
agreement is evidence about the implementation rather than about the definitions.

`verify_bruteforce.py` searches subsets of the positive atoms in increasing size under an
explicit truth assignment. Exponential, so bounded at `pins.BRUTEFORCE_MAX_ATOMS = 18` and
k ≤ 6; 3 442 rules are cross-checked with zero mismatches, 314 exceed the budget.

`verify_cutf.py` never builds an antichain at all. It falsifies every atom on a candidate
field set, leaves every other positive atom true — the formula is monotone in the positive
atoms, so this is the most favourable case for the rule firing — treats negated subtrees as
unsatisfied, and evaluates the condition. If it no longer fires, that field set defeats the
rule. This is the checker that caught the M/M\* defect.

Neither can catch a definition that is internally consistent but wrong, which is why the
manual passes of §4.3 exist and why the metamorphic operators of `metamorphic.py` predict
exact values rather than directions.

---

## 10. Condition-shape classification

`minsupport.condition_shape` classifies on the top-level AND/OR skeleton with parentheses
respected, not by substring matching. This matters: the dominant idiom
`selection and not 1 of filter_*` contains ` of `, and a substring test would divert it into
`nested`. Nine shapes occur in the corpus; the taxonomy is enumerated dynamically from the
data rather than from a fixed list, so a new shape cannot be silently dropped.

---

## 11. Software

| | |
|---|---|
| Parser | pySigma 1.5.0 |
| Python | 3.13.9 |
| Environment | `requirements.txt`; exact installed sets in `environment/pip-freeze-*.txt` |
| Platform of record | `environment/platform.json` |

**Figures.** Every format of a figure comes from one figure object. After drawing, the plotted
values are read back off the axes — each bar's geometry and each data label's string, taken
from the object about to be rasterised rather than from the arrays that built it — and
written to `../paper1/figures/figure_data.json`. `../figures_en/make_figures_en.py` recomputes both
series from `results.csv` and compares before it draws. Reading the numbers out of the rendered files instead would be
stronger still and is not possible here: matplotlib emits text as Type 3 glyph procedures,
so no number survives as a string in the PDF, and a PDF parser is a dependency
this environment does not pin.

`environment/pip-freeze-verify.txt` is the one to reproduce from: 30 packages installed from
`requirements.txt` alone, and the run made in it produced a `results.csv` byte-identical to
the working environment's. `pip-freeze-verify-20260907.txt` records a second such
environment, built the same way a week later; the directly pinned packages are unchanged and
three transitive ones moved, which reproduced the data byte for byte and the figures not at
all. The working environment's own freeze is recorded too, at 412
packages, because that is what actually produced the published artefacts.
