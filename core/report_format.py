"""Table and number formatting for the report generator.

This module is deliberately ignorant of every table in the paper: it knows how to align a
column, how to write a percentage, and how to make a truncated ranking close on its own
total, not what any particular table holds. It is separate from paper1/make_report.py because
it is also used by an extension not included in this release.

The house rules it enforces, rather than leaves to each caller:

  * A truncated table closes. `ranked` prints the rows it shows, then the subtotal of what is
    shown, then a remainder row naming what is not, then the total. A reader who adds the
    visible rows and finds they miss the total is reading a table that lost its discipline,
    and that has happened here before.
  * A percentage states its base. `pc` takes the numerator and the denominator rather than a
    ratio, so a share whose base is empty prints an em dash instead of a division by zero
    dressed up as 0 %.
  * Thousands are separated the way the manuscripts separate them, with a thin space, so a
    figure copied from a report into a paper needs no reformatting.
"""

from __future__ import annotations

import statistics

THIN = " "


def thousands(n: float | int, decimals: int = 0) -> str:
    """A number as the manuscripts write it: thin space between thousands."""
    s = f"{n:,.{decimals}f}"
    return s.replace(",", THIN)


def pc(a: float, b: float, d: int = 1) -> str:
    """A share as a percentage of a stated base; an em dash when the base is empty."""
    return f"{a / b:.{d}%}" if b else "—"


def quartiles(xs) -> tuple[float, float, float]:
    """First quartile, median, third quartile — by the same convention everywhere."""
    s = sorted(xs)
    n = len(s)
    if n == 0:
        return 0, 0, 0
    q1 = statistics.median(s[: n // 2]) if n > 1 else s[0]
    q3 = statistics.median(s[(n + 1) // 2:]) if n > 1 else s[0]
    return q1, statistics.median(s), q3


def row(cells: list[str]) -> str:
    return "| " + " | ".join(str(c) for c in cells) + " |"


def header(cells: list[str], align: str = "") -> list[str]:
    """A header row and its separator. `align` is one character per column: l, c or r."""
    align = (align or "l" * len(cells)).ljust(len(cells), "l")
    rule = {"l": "---", "c": ":-:", "r": "---:"}
    return [row(cells), "|" + "|".join(rule[a] for a in align) + "|"]


def table(head: list[str], rows: list[list[str]], align: str = "") -> list[str]:
    return header(head, align) + [row(r) for r in rows] + [""]


def ranked(head: list[str], rows: list[list[str]], shown: int, totals: list[str],
           remainder_label: str, align: str = "") -> list[str]:
    """A ranking truncated to `shown` rows, closing on its own total.

    Three lines follow the visible rows, and none of them is optional: the subtotal of what
    is shown, a remainder row saying how many rows are not shown and what they hold, and the
    total. The rule is the author's, and it applies to a generated report exactly as it
    applies to a manuscript: a table that is cut off without saying so invites the reader to
    add up what they can see and conclude the numbers do not add up.
    """
    if shown >= len(rows):
        return table(head, rows + [totals], align)
    visible = rows[:shown]
    out = header(head, align) + [row(r) for r in visible]
    out.append(row([f"*{remainder_label}: {len(rows) - shown} more*"]
                   + [""] * (len(head) - 1)))
    out.append(row(totals))
    out.append("")
    return out
