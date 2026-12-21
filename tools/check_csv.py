"""Check that CSV files load reliably with standard tools.

    python tools/check_csv.py [--strict] FILE_OR_FOLDER [...]

A folder is searched recursively for *.csv. Each file is checked for:

  utf-8        decodes as UTF-8, without a byte-order mark;
  eol          one line ending throughout (all CRLF or all LF);
  parse        Python's csv module, strict mode, reads it with comma as delimiter;
  columns      every row has the header's number of fields, header names non-empty and unique;
  delimiter    no semicolon or tab outside quotes, so a reader that guesses the delimiter
               cannot take one of them for it;
  comments     lines starting with '#' (a reader must be told to skip them; with --strict
               they are an error);
  quoting      with --strict: every field quoted, i.e. the file is exactly what
               csv.writer(quoting=QUOTE_ALL) writes for its own rows;
  pandas       if pandas is installed: read_csv with sep=',' and with the delimiter guessed
               (sep=None) both return the same cells as the csv module.

Without --strict a comment line is a warning. Exit code 1 if any file fails a check.
Standard library only; pandas is used when it is importable and skipped otherwise.
"""
from __future__ import annotations

import argparse
import csv
import io
import sys
from pathlib import Path

try:
    import pandas as pd
except ImportError:  # the check runs without it
    pd = None


def outside_quotes(text: str, chars: str) -> int:
    """Count occurrences of chars outside double-quoted fields."""
    n, quoted = 0, False
    for ch in text:
        if ch == '"':
            quoted = not quoted
        elif not quoted and ch in chars:
            n += 1
    return n


def check(path: Path, strict: bool) -> tuple[list[str], list[str]]:
    errors, warnings = [], []
    raw = path.read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"):
        errors.append("byte-order mark")
        raw = raw[3:]
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as e:
        return [f"not UTF-8: {e}"], warnings

    crlf, lf = raw.count(b"\r\n"), raw.count(b"\n")
    if crlf and crlf != lf:
        errors.append(f"mixed line endings ({crlf} CRLF of {lf})")
    eol = "\r\n" if crlf else "\n"

    lines = text.split(eol)
    comments = [i + 1 for i, s in enumerate(lines) if s.startswith("#")]
    if comments:
        msg = f"{len(comments)} comment line(s) starting with '#' (lines {comments[:5]}{'…' if len(comments) > 5 else ''})"
        (errors if strict else warnings).append(msg)
    body = eol.join(s for s in lines if not s.startswith("#"))

    try:
        rows = list(csv.reader(io.StringIO(body, newline=""), strict=True))
    except csv.Error as e:
        return errors + [f"csv parse: {e}"], warnings
    rows = [r for r in rows if r]
    if not rows:
        return errors + ["no rows"], warnings
    header, width = rows[0], len(rows[0])
    bad = [i + 1 for i, r in enumerate(rows) if len(r) != width]
    if bad:
        errors.append(f"{len(bad)} row(s) without {width} fields (first: data row {bad[0]})")
    if any(not h.strip() for h in header):
        errors.append("empty column name in header")
    if len(set(header)) != len(header):
        errors.append("duplicate column names in header")

    loose = outside_quotes(body, ";\t")
    if loose:
        errors.append(f"{loose} semicolon(s)/tab(s) outside quotes: a delimiter-guessing reader may split on them")

    if strict:
        out = io.StringIO()
        csv.writer(out, quoting=csv.QUOTE_ALL, lineterminator=eol).writerows(rows)
        if out.getvalue() != body:
            errors.append("not every field is quoted (file differs from its QUOTE_ALL form)")

    if pd is not None and not bad:
        kw = dict(dtype=str, keep_default_na=False, encoding="utf-8")
        if comments:
            kw["comment"] = "#"
        want = [list(r) for r in rows[1:]]
        for label, extra in (("sep=','", dict(sep=",")), ("sep=None (guessed)", dict(sep=None, engine="python"))):
            try:
                df = pd.read_csv(path, **extra, **kw)
                got = df.values.tolist()
                if list(df.columns) != header or got != want:
                    errors.append(f"pandas {label}: cells differ from the csv module "
                                  f"({df.shape[0]}x{df.shape[1]} against {len(want)}x{width})")
            except Exception as e:  # noqa: BLE001  any failure to load is the finding
                errors.append(f"pandas {label}: {type(e).__name__}: {str(e)[:100]}")
    return errors, warnings


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("paths", nargs="+", type=Path)
    ap.add_argument("--strict", action="store_true",
                    help="require every field quoted and no comment lines (for the Supplementary tables)")
    a = ap.parse_args()
    files = []
    for p in a.paths:
        files += sorted(p.rglob("*.csv")) if p.is_dir() else [p]
    failed = warned = 0
    for f in files:
        errors, warnings = check(f, a.strict)
        status = "FAIL" if errors else ("warn" if warnings else "ok  ")
        print(f"{status}  {f.as_posix()}")
        for m in errors:
            print(f"        error: {m}")
        for m in warnings:
            print(f"        warning: {m}")
        failed += bool(errors)
        warned += bool(warnings) and not errors
    print(f"\n{len(files)} file(s): {len(files) - failed - warned} ok, {warned} with warnings, {failed} failed"
          f"; pandas {'%s used' % pd.__version__ if pd else 'not installed, skipped'}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
