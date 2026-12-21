#!/usr/bin/env python3
"""Check that every supplementary table loads consistently.

For each Table_SN this verifies that

  * the CSV parses as RFC 4180 and every row has the header's column count;
  * no field contains a tab, so the tab-separated copy needs no quoting;
  * the TSV, read by a plain split on tab, gives exactly the same values.

The CSV files are the originals. Several of them carry commas inside quoted
description fields, which a reader that ignores quoting will split in the wrong
place; the TSV copies hold the same values and load correctly in any tool.

Usage:  python3 check_tables.py [directory]
Exit status is 0 when every table passes.
"""
import csv, glob, os, sys


def main(directory):
    passed = True
    files = sorted(glob.glob(os.path.join(directory, "Table_S*.csv")),
                   key=lambda p: int("".join(c for c in os.path.basename(p) if c.isdigit())))
    if not files:
        print("no Table_S*.csv found in", directory)
        return 1
    for path in files:
        name = os.path.basename(path)[:-4]
        with open(path, newline="", encoding="utf-8-sig") as fh:
            rows = list(csv.reader(fh))
        ncol = len(rows[0])
        problems = []
        widths = {len(r) for r in rows}
        if widths != {ncol}:
            problems.append("ragged CSV: row widths %s" % sorted(widths))
        if any("\t" in c for r in rows for c in r):
            problems.append("a field contains a tab")
        tsv = os.path.join(directory, name + ".tsv")
        if not os.path.exists(tsv):
            problems.append("TSV missing")
        else:
            with open(tsv, encoding="utf-8") as fh:
                back = [line.rstrip("\r\n").split("\t") for line in fh]
            if back != rows:
                problems.append("TSV differs from CSV")
        print("%-12s %5d rows %3d cols  %s" %
              (name, len(rows), ncol, "ok" if not problems else "; ".join(problems)))
        passed = passed and not problems
    print("\nall tables pass" if passed else "\nsome tables failed")
    return 0 if passed else 1


if __name__ == "__main__":
    where = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.abspath(__file__))
    sys.exit(main(where))
