"""Figures 3-7 of the English manuscript (Sigma_paper_EN_final).

The drawing code, the data and every check are those of ../figures_ru/make_figures_ru.py;
only what the English text writes differently is set here. From the repository root:

    python figures_en/make_figures_en.py --out <folder>                              # Figures 3-5
    python figures_en/make_figures_en.py --out <folder> --telemetry <results folder>  # Figures 3-7

The options are described in ../figures_ru/make_figures_ru.py. The released figures are beside
this file.
"""

from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "figures_ru"))
import make_figures_ru as figures  # noqa: E402

figures.OUT = HERE
figures.W = 16.0                                # cm: the width of the figures in the file
figures.THOUSANDS = ","                         # 12,345, but 1900: MDPI does not
figures.GROUP_FROM = 10000                      # group four-digit numbers
figures.REQUIREMENT = "Firing requirement"      # the term of Section 2.2
figures.MODEL_B = "Model B"

if __name__ == "__main__":
    figures.main()
