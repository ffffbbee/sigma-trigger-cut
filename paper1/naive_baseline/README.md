# Stage 3 P2b prediction against naive baselines

The Stage 3 prediction (`paper1/telemetry/stage3_analyse.py`, `prediction`) has precision 1.0 by
construction: if every field of a minimum cut is absent, no set of M(r) can be satisfied. This
check asks what the measure adds over predictions that need no measure, on the same universe:
P2b against P1, paired runs, the same 1 584 firings, the same 18 mechanism-B firings left out.

| Predictor | The firing is predicted lost if … |
|---|---|
| `cut` | every field of some minimum cut is absent (Paper 1; `stage3_analyse.predicted`) |
| `nec` | a necessary field (in every set of M(r)) is removed |
| `pos` | a removed field occurs in any set of M(r) |
| `any` | the rule names a removed field anywhere in its detection, filters included |

    python paper1/naive_baseline/naive_baseline.py . --data <datasets folder> --results <results folder> --corpus <checkout>

Inputs: the Stage 3 intermediate files in `data/external/stage3/` and the Stage 2 profiles,
as for `stage3_analyse.py`; environment `.venv-telemetry` (pySigma 1.5.0, backend 1.2.4,
pyparsing 3.3.2, PyYAML 6.0.3). Run 2026-11-09; the `cut` row reproduces the matrix in
`telemetry/results/stage3_operability.json` (1 244 / 0 / 20 / 320).

`naive_baseline.json`: the four matrices; the rules where `cut` differs from `pos` or `any`,
with firings by outcome; the rules where `cut` differs from `nec`, with the removed fields and
the minimum cuts. Interpretation: `paper1/provenance.md`, "Where the SQLite field-deletion
results came from".
