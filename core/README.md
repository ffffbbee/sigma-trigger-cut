# The measurement

What this directory holds is the measurement itself: the parser, both measures, the
verification apparatus, and what they produce. The paper's tables, figures and
report live in `../paper1/`. Nothing here reads a manuscript.

## Corpus

    SigmaHQ/sigma @ da9bb07d642a2826e89702445d32c795209ec108   (19 August 2026)

```sh
git clone https://github.com/SigmaHQ/sigma.git ../corpus/sigma-corpus
git -C ../corpus/sigma-corpus checkout da9bb07d642a2826e89702445d32c795209ec108
```

Use a **full clone**. A `--depth 1` clone cannot check the pinned commit out, and running
against a later HEAD will not reproduce the paper's numbers — `run_core.py` reports the
commit it actually finds rather than proceeding.

Included: `rules/`, `rules-emerging-threats/`, `rules-threat-hunting/`.
Excluded and reported with counts: `rules-compliance/`, `rules-placeholder/`, `deprecated/`,
`unsupported/`.

**The corpus must be at `corpus/sigma-corpus` inside the repository** (`../corpus/sigma-corpus` from this folder).
With `--corpus` pointing outside it, step 10/10 of `run_core.py` fails: `metamorphic_results.md` then records an
absolute path, and that step allows none in a released file. The measurements are not affected.

## Environment

    python -m venv .venv && . .venv/bin/activate      # or your preferred tool
    pip install -r requirements.txt

Python 3.13.9, pySigma 1.5.0, pytest 8.4.2; exact pins in `requirements.txt`, and the
`pip freeze` of each environment used under `environment/`.

## Run

    python run_core.py                      # ten steps, from the tests to the path scan
    python run_core.py --check-determinism  # additionally proves the output is stable
    python run_core.py --pin                # deliberately re-pin the artefacts below

Outputs: `results.csv` (one row per rule), `construct_counts.json`,
`metamorphic_results.md` with its per-rule CSV, and `METRICS.md`, which states what the
measures are and holds no table of results.

Then `../paper1/run.py`, which reads this directory.

## Corrected counts of necessary fields

`results.csv` gives **300** distinct necessary fields in **5331** rule–field instances. The paper reports
**298** and **5318**. The difference is a correction for positive `field: null` atoms: such an atom is true
when the field is absent, so deleting the field cannot stop the rule, and the field is not necessary. The
main measurement treats the atom as an ordinary check. The correction touches eight rules, 13 instances and
two fields (`DeviceDetail.trusttype`, `errorCode`); cut\|F\| changes in no rule. It is computed in
`../revision/semantics/` from the repository root, with the corpus checkout in place:

    python revision/semantics/compare.py      # -> revision/semantics/compare.json: 298 and 5318

`results.csv` itself is left as measured.

The HHI of **0.1161** over 318 fields that `run_core.py` prints is another quantity: it refers to the fields of the
carrying set, one minimal set per rule. The HHI of **0.0774** over 298 fields in the paper refers to the necessary
fields after the correction (0.0770 over 300 before it).

## What each file does

| File | Role |
|---|---|
| `definitions.md` | **Operational definitions, fixed before measurement.** Read first. |
| `METRICS.md` | The measures in short form — min\|S\|, necessary and possible fields, cut\|F\| with the equivalence, filter-cut, escape\_set. Generated, and carrying no table of results, so that a definition is stated once. |
| `minsupport.py` | The measure: condition parsing (via pySigma), min\|S\| antichains, carrying fields, cut\|F\|. |
| `filter_cut.py` | The second suppression route: the least number of attributes whose *setting* makes a filter true and the whole condition false. The paper's table over the cut\|F\| ≥ 2 stratum is computed from it, there. |
| `run_corpus.py` | Runs the measure over the corpus, writes `results.csv`. |
| `cosat.py` | Whether minimal sets are realisable by one event (pattern co-satisfiability). |
| `construct_counts.py` | Which detection constructs the corpus uses, and in how many rules. |
| `test_minsupport.py`, `test_cutf.py`, `test_modifiers.py` | 96 tests: one per grammar construct, the synthetic cases pinning cut\|F\| and three regressions for defects found during development, and one per value modifier pySigma knows, pinning that a modifier which changes the comparison changes the atom. |
| `verify_bruteforce.py` | Independent check of min\|S\| by subset search over an explicit truth assignment. Shares only the parse tree with the primary implementation. |
| `verify_cutf.py` | Independent check of cut\|F\| by evaluating the formula under falsified fields. Never builds an antichain. |
| `metamorphic.py`, `metamorphic_preregistration.md` | Metamorphic testing of the measures: operators with exact predicted values, registered before the run. |
| `metamorphic_sample.json` | The rules each operator is applied to, pinned. `metamorphic.py` reads it instead of drawing again, stops if a pinned rule has left its operator's pool, and rewrites it only on `--redraw`. |
| `fetch_2021.py` | Measures the field distribution on the 2021 checkout and on the pinned one, into `calibration.json`. Outside `run_core.py`: it needs the corpus at a second commit. The comparison against published figures is `../paper1/calibrate_2021.py`; the 2021 → 2026 drift is printed in `../paper1/METRICS.md`. |
| `make_definitions.py` | Generates `METRICS.md`. |
| `report_format.py` | Table and number formatting for the report generator: alignment, a percentage that states its base, thousands as the manuscript writes them, and a truncated ranking that closes on its own total. It knows about no particular table. |
| `pins.py` | Every commit, version, seed and budget in one place. |
| `pinned.sha256` | The digest of each artefact nothing can re-derive: the measurement and the 2021 calibration. Step 3 of `run_core.py` fails on any disagreement. |
| `MANIFEST.sha256` | Size and SHA-256 of every file this directory and the repository root release. `../paper1/MANIFEST.sha256` covers the rest. |
| `step3_metrics.py` | Supporting metrics and the optional external comparison. It prints a stratified verification sample and writes it to `validation_sample.csv` only with `--write-sample`. |
| `manual_check_30.txt` | The 30 rules read by hand against their YAML. |
| `ALGORITHMS.md` | How every quantity is computed, where the computation is bounded, and what checks each one. Written so the measurement can be reimplemented without reading the code. |
| `environment/` | `pip freeze` of each environment used, and the platform of record. |

## Determinism

- `PYTHONHASHSEED` is pinned by `run_core.py`; directory traversal is sorted; the sampling
  step takes a fixed seed.
- Minimal-set selection uses a canonical order, not hash order. Without it, `min()` returns a
  different — though equally minimal — carrying set per process, so |S| stays stable while the
  *fields* attributed to it drift between runs.
- `run_core.py --check-determinism` runs the measurement twice under different hash seeds and
  requires byte-identical per-rule output.
- The digests in `pinned.sha256` are compared on every run, so a measurement that changes
  without anyone meaning it to fails rather than passing quietly.

## Not part of `run_core.py`

Two analyses need a second checkout, so each is excluded and its output committed:

- the 2021 calibration (`fetch_2021.py`), which needs the corpus at commit `12054544`;
- the structural profile of the rule set Uetz et al. analysed (`step3_metrics.py --amides`),
  which needs the AMIDES repository.
