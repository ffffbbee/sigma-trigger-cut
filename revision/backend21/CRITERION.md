# Readings fixed before the 2.1.1 run

Written before any result of this run was read. The criterion itself:

> **Comparable subset.** Among the 498 rules of the published paired sample, take those whose set of P1 firings is identical under
> 1.2.4 and 2.1.1. On this subset the profile contrast is measured against the same baseline in both versions. [...]
> The profile results count as **unchanged under 2.1.1** if, on this subset: recall at E1 and at E1+F under P2b, the share of rules lost
> under each profile, and the counts of the decomposition by mechanism (field absent only; field absent and event not collected; event
> not collected only) are the same under both versions, a difference being allowed only for rules of the NULL-semantics group. The
> number of predictions corrected from E1 to E1+F (published 205) must also be the same. Separately, and on its own: **new errors must
> remain 0** (no rule predicted lost at E1+F that is kept, no rule correctly predicted at E1 that E1+F misses).

The points below are the readings this text leaves open.

1. **Identical set of P1 firings** = the same set of (dataset, event) pairs on the paired runs, the
   baseline every paired-sample quantity uses. The stricter reading (the same set on all of D1-D3) is
   reported beside it and does not decide the verdict.
2. **Same values** = the same counts, not the same rounded shares.
3. **A difference allowed only for the NULL-semantics group** = the two rules with a firing lost through NULL
   semantics under 1.2.4 (`loss_mechanism` containing `other` in `stage3b_outcomes.csv`). The
   quantities are compared once on the whole subset and once without these rules; the second comparison
   must be exact.
4. **Corrected predictions** = wrong at E1, right at E1+F. No allowance is made for this count.
5. **New errors** = predicted lost at E1+F and kept, or right at E1 and wrong at E1+F. Checked in all three views.
