"""Every value that could drift, in one place, so a reader can check them without reading code.

Three kinds of thing live here, and they are different in kind:

*Commits and versions* fix what was measured. Change one and the numbers change, legitimately.

*Seeds* fix which rules a sampling step draws. They are recorded, not chosen for a
flattering result: replacing a fixed seed with a random one would make the sample
irreproducible, which is the opposite of the point.

*Budgets and caps* bound exact computations that are otherwise unbounded. They are the one
class here that can silently change a reported figure without any input changing, because a
rule that exceeds a budget is reported as undetermined rather than approximated. They are
therefore stated in the manuscript, not only here.

Nothing in this file is a tuning parameter. No value was chosen after seeing a result.
"""

from __future__ import annotations

# --------------------------------------------------------------------------- corpora
# SigmaHQ at the commit every figure in the paper is measured on.
SIGMAHQ_COMMIT = "da9bb07d642a2826e89702445d32c795209ec108"
SIGMAHQ_DATE = "2026-08-19"
INCLUDED_DIRS = ("rules", "rules-emerging-threats", "rules-threat-hunting")
EXCLUDED_DIRS = ("rules-compliance", "rules-placeholder", "deprecated", "unsupported")

# The commit Uetz et al. measured, used for the external calibration of §4.4. Their figures
# are compared against our extractor on their own tree, never against our 2026 slice.
CALIBRATION_2021_COMMIT = "12054544bbac415438b2207c08bd92633a51b116"
CALIBRATION_2021_DATE = "2021-02-04"

# --------------------------------------------------------------------------- versions
PYSIGMA_VERSION = "1.5.0"
PYTHON_VERSION = "3.13.9"

# --------------------------------------------------------------------------- seeds
# One seed, used by every sampling step, so there is nothing to choose between.
SEED = 20260829

# --------------------------------------------------------------------------- budgets
# Cap on the antichain cardinality at any single node. A rule that exceeds it is reported,
# never approximated (definitions.md, D3).
ANTICHAIN_CAP = 20_000

# cut|F| is exact wherever the field universe of a rule can be enumerated: up to this many
# distinct fields, every subset size is tried in increasing order, so the first transversal
# found is a minimum one and the search always returns a number. 2**20 subsets is about a
# million, which is seconds; every rule of the corpus is far below it.
CUT_EXACT_MAX_FIELDS = 20

# Beyond that universe the search stops at this many attributes, and a rule needing more is
# reported as undetermined rather than given a number (definitions.md, D3c). Until the exact
# search above was added this was the only bound, and eight corpus rules exceeded it.
CUT_MAX_FIELDS = 4

# The independent brute-force re-computation searches subsets of the positive atoms, so it
# is exponential and bounded separately from the primary implementation.
BRUTEFORCE_MAX_ATOMS = 18
BRUTEFORCE_MAX_K = 6

# --------------------------------------------------------------------------- metamorphic run
METAMORPHIC_N_PER_OPERATOR = 25

# --------------------------------------------------------------------------- figure output
# matplotlib stamps the current time into the PDF and EPS it writes (%%CreationDate, and
# /CreationDate in the document info dictionary). Nothing else in those files varies between
# runs -- the graphics are byte-identical -- but the timestamp alone changes four hashes in
# MANIFEST.sha256, so a reader re-running the pipeline sees the released figures fail to
# verify for a reason that has nothing to do with the measurement. matplotlib takes the date
# from SOURCE_DATE_EPOCH when it is set, so it is pinned here. The value is the corpus
# commit date, 19 August 2026, since that is what the figures depict.
FIGURE_SOURCE_DATE_EPOCH = "1787097600"

# Resolution of every raster the figures are written in, recorded in the file. The journal
# asks for 600 dpi; one value for PNG and TIFF keeps the two rasters the same image.
FIG_DPI = 600
