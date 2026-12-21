"""Compute and check the values of the data figures, from results.csv and null_model.csv.

It draws them in the layout of an earlier version of the manuscript and writes the values read
back off the axes to figure_data.json. The drawings are not released: the figures of the paper
come from ../figures_en/make_figures_en.py, which imports this file and checks its own values
against figure_data.json.

Same discipline as make_report.py: every value is read from the data, nothing is
drawn by hand. Outputs vector PDF (for submission) and PNG (for preview).

Figures 3 and 4 are drawn from the measurement. Figure S1, the sensitivity of Null B to
p(AND), is drawn from the released null model, so it is produced by the same generator
and verified by the same step of the runner as the other two.

Design notes, following the data-viz procedure:
  * Form first. Both figures answer a magnitude question over an ordinal or
    categorical axis, so both are bars.
  * NO dual axes. Figure 2 compares two measures across the same shapes; they are
    shown as two panels sharing the categorical axis, never as two y-scales on one
    plot.
  * One measure per panel means one series, so no legend is needed and no
    categorical palette is in play. Colour carries emphasis only; the accent is
    slot 1 of the reference palette (#2a78d6), a documented pre-validated value.
    Every panel remains readable in greyscale, which print requires.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import sys
from collections import Counter, defaultdict
from pathlib import Path

# pins.py is core's: every commit, seed and budget lives in one place, and the figures are
# pinned to the same SOURCE_DATE_EPOCH so a re-run reproduces the released hashes.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "core"))
from pins import FIG_DPI, FIGURE_SOURCE_DATE_EPOCH  # noqa: E402

# Set before matplotlib is imported: the PDF and PS backends read it when they stamp the
# creation date, and without it every run rewrites four files that are otherwise identical.
os.environ.setdefault("SOURCE_DATE_EPOCH", FIGURE_SOURCE_DATE_EPOCH)

import matplotlib
matplotlib.use("Agg")
from PIL import Image
import matplotlib.pyplot as plt
import statistics

ACCENT = "#2a78d6"       # reference palette, categorical slot 1
MUTED = "#b9b9b4"        # recessive fill for the contextual measure
INK = "#0b0b0b"
INK2 = "#52514e"
GRID = "#e4e4e0"

CM = 1 / 2.54

# MDPI accepts EPS and TIFF for production. EPS is the primary deliverable here because
# both figures are vector art and lose nothing; the TIFF is supplied for the same reason a
# raster fallback usually is. 500 dpi is the MDPI threshold for combination art and 600
# clears it; 1000 exhausts memory at this figure size and buys nothing over the EPS. The
# value is FIG_DPI in pins.py, and the PNG is written at it too, since JCP takes PNG.
#
# The TIFF is written uncompressed on purpose. Every libtiff compressor available through
# Pillow here -- tiff_lzw, tiff_deflate, tiff_adobe_deflate, packbits -- terminates the
# interpreter outright rather than raising, so there is nothing to catch. Uncompressed is
# the only writable form, at the cost of file size.

# What each figure actually drew, read back off the axes and released beside the figures
# so the artwork can be compared against the data rather than only checked for
# existence.
SERIES: dict[str, dict] = {}


def readback(fig, spec: dict) -> dict:
    """Read the plotted values back off the figure, not off the variables that made it.

    The check on figures used to assert only that four files existed and were non-empty, so
    a figure drawn from stale data would have passed. Closing that needs the values a reader
    actually sees. The rendered formats cannot supply them - matplotlib emits text as Type 3
    glyph procedures, so no number survives as a string in the EPS or the PDF, and parsing
    either would mean a dependency this environment does not pin.

    What can be read is the figure object itself. Every bar is a Rectangle whose geometry is
    what will be rasterised, and every data label is a Text whose string is what will be
    drawn. Taking the numbers from there rather than from the arrays passed to `bar()` means
    a figure plotted from one series and dumped from another cannot agree with itself: the
    readback and the artwork have the same source.

    `spec` maps a series name to (axes, orientation). Bars are returned in the order they
    were added, which is the order of the category axis.
    """
    out: dict[str, object] = {}
    for name, (ax, orient) in spec.items():
        bars = [p for p in ax.patches if p.__class__.__name__ == "Rectangle"]
        vals = [round(b.get_width() if orient == "h" else b.get_height(), 6) for b in bars]
        out[name] = vals
        out[name + "_labels"] = [t.get_text() for t in ax.texts]
    return out

def readback_lines(ax, series: str) -> dict:
    """Read a point-and-whisker series back off the artists, as `readback` does for bars.

    The central values come from the Line2D's own data, and the whisker extents from the
    LineCollection matplotlib builds for the error bars: each whisker is one two-point
    segment, so its half-length is the sd actually drawn rather than the sd passed in.
    """
    out: dict[str, object] = {}
    main = next(ln for ln in ax.lines if len(ln.get_xydata()) > 2)
    xy = main.get_xydata()
    out[series + "_p"] = [round(float(x), 6) for x, _ in xy]
    out[series + "_share"] = [round(float(y), 6) for _, y in xy]
    bars = []
    for coll in ax.collections:
        for seg in coll.get_segments():
            if len(seg) == 2:
                bars.append(round(float(abs(seg[1][1] - seg[0][1])) / 2.0, 6))
    out[series + "_sd_drawn"] = bars
    out[series + "_labels"] = [t.get_text() for t in ax.texts]
    return out


def save(fig, out: Path) -> None:
    """Write one figure in every format the paper and the publisher need.

    PDF and PNG are the working formats used while writing; TIFF and EPS are what MDPI
    accepts for production. All four come from the same figure object, so they cannot drift
    apart the way separately exported files do.
    """
    fig.savefig(out.with_suffix(".pdf"), dpi=FIG_DPI, bbox_inches="tight")
    fig.savefig(out.with_suffix(".eps"), dpi=FIG_DPI, bbox_inches="tight")
    # The rasters are rendered through memory rather than written and re-read. matplotlib
    # hands Pillow an RGBA buffer, and an alpha channel in a file headed for print is at best
    # ignored and at worst composited against something other than paper; flattening it
    # onto white also drops a quarter of the uncompressed size. Going via a buffer means
    # each file is written exactly once, with no overwrite of a handle still in use, and the
    # PNG and the TIFF are the same pixels.
    buf = io.BytesIO()
    fig.savefig(buf, format="png", dpi=FIG_DPI, bbox_inches="tight")
    buf.seek(0)
    with Image.open(buf) as im:
        flat = Image.new("RGB", im.size, "white")
        flat.paste(im, mask=im.split()[3] if im.mode == "RGBA" else None)
    flat.save(out.with_suffix(".png"), format="PNG", dpi=(FIG_DPI, FIG_DPI))
    flat.save(out.with_suffix(".tif"), format="TIFF", dpi=(FIG_DPI, FIG_DPI))


def load(csv_path: Path):
    rows = [r for r in csv.DictReader(csv_path.open(encoding="utf-8"))
            if not r["error"] and r["min_s"]]
    for r in rows:
        r["min_s"] = int(r["min_s"])
        r["cut_f"] = int(r["cut_f"]) if r["cut_f"] else None
    return rows


def style(ax):
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    for sp in ("left", "bottom"):
        ax.spines[sp].set_color(GRID)
    ax.tick_params(colors=INK2, length=0, labelsize=8)
    ax.set_axisbelow(True)


# ---------------------------------------------------------------- figure 1
def figure1(rows, out: Path):
    """Resistance to single-attribute evasion, by triggering cost.

    One measure on an ordinal axis, so a bar chart with a single series and no
    legend. n is carried in the tick label rather than as free text, which is what
    made the labels collide in the first draft.
    """
    buckets = defaultdict(list)
    for r in rows:
        # Denominator is every rule at that min|S|, matching the Results tables:
        # nothing is dropped, and a truncated transversal simply cannot count as
        # resistant.
        k = r["min_s"] if r["min_s"] <= 6 else 7
        buckets[k].append(r["cut_f"])
    ks = sorted(k for k in buckets if k >= 1)
    shares = [sum(1 for c in buckets[k] if c is not None and c >= 2) / len(buckets[k]) * 100
              for k in ks]
    ns = [len(buckets[k]) for k in ks]

    fig, ax = plt.subplots(figsize=(12.5 * CM, 7 * CM))
    xs = list(range(len(ks)))
    ax.bar(xs, shares, width=0.6, color=ACCENT, zorder=3)
    for x, sh in zip(xs, shares):
        ax.text(x, sh + max(shares) * 0.028, f"{sh:.1f}%", ha="center", va="bottom",
                fontsize=8, color=INK)

    ax.set_xticks(xs)
    ax.set_xticklabels([(f"{k if k < 7 else '≥7'}" + chr(10) + f"n={n:,}").replace(",", " ")
                        for k, n in zip(ks, ns)], fontsize=7.5)
    ax.set_ylim(0, max(shares) * 1.22)
    ax.yaxis.grid(True, color=GRID, lw=0.7, zorder=0)
    ax.set_xlabel("min|S|: positive checks required to fire the rule",
                  fontsize=8.5, color=INK2, labelpad=8)
    # Structural wording, not operational. The axis names the measure the text defines --
    # a transversal over the support paths -- rather than what an adversary would do with
    # it, so the figure and §3 speak the same language.
    ax.set_ylabel("require cut|F| ≥ 2 (%)", fontsize=8.5, color=INK2)
    # No title inside the artwork. MDPI carries the claim in the caption, and a title in
    # the graphic either duplicates the caption or, once one of the two is edited, quietly
    # contradicts it -- which is how this one came to say "evidence" after the text had
    # stopped saying it. The claim belongs in the caption, where §5 can keep it in step.
    style(ax)
    SERIES["figure1"] = readback(fig, {"share_ge2": (ax, "v")})
    SERIES["figure1"]["categories"] = [(str(k) if k < 7 else ">=7") for k in ks]
    SERIES["figure1"]["n"] = ns
    save(fig, out)
    plt.close(fig)
    print("figure 1 ->", out.name, dict(zip(ks, [round(x, 1) for x in shares])))


# ---------------------------------------------------------------- figure 2
def figure2(rows, out: Path):
    """Condition shape moves the two measures in opposite directions.

    Two panels share the categorical axis. Two y-scales on one plot would be the
    canonical dual-axis error, so the measures are separated instead.
    """
    by = defaultdict(list)
    for r in rows:
        by[r["shape"]].append(r)
    keep = {k: v for k, v in by.items() if len(v) >= 30 and k != "not F only"}

    def resist(rs):
        return sum(1 for r in rs if r["cut_f"] is not None and r["cut_f"] >= 2) / len(rs) * 100

    order = sorted(keep, key=lambda k: resist(keep[k]))
    res = [resist(keep[k]) for k in order]
    med = [statistics.median([r["min_s"] for r in keep[k]]) for k in order]
    ns = [len(keep[k]) for k in order]

    fig, (a1, a2) = plt.subplots(1, 2, figsize=(17 * CM, 7.2 * CM), sharey=True)
    y = list(range(len(order)))

    a1.barh(y, med, height=0.58, color=MUTED, zorder=3)
    for i, (v, n) in enumerate(zip(med, ns)):
        a1.text(v + 0.07, i, f"{v:.0f}", va="center", fontsize=8, color=INK)
        a1.text(v + 0.42, i, f"n={n:,}".replace(",", " "), va="center", fontsize=7,
                color=INK2)
    # One unit past the longest bar: room for the value and the n beside it, and no more.
    a1.set_xlim(0, max(med) + 1)
    a1.set_title("(a) triggering requirement: median min|S|", fontsize=8.5, color=INK,
                 loc="left", pad=6)

    a2.barh(y, res, height=0.58, color=ACCENT, zorder=3)
    for i, v in enumerate(res):
        a2.text(v + max(res) * 0.02, i, f"{v:.1f}%", va="center", fontsize=8, color=INK)
    a2.set_xlim(0, max(res) * 1.24)
    # The unit of the x axis is stated here, since the axis itself carries no label.
    a2.set_title("(b) field cut: share with cut|F| ≥ 2 (%)", fontsize=8.5,
                 color=INK, loc="left", pad=6)

    a1.set_yticks(y)
    a1.set_yticklabels(order, fontsize=8, color=INK)
    for ax in (a1, a2):
        ax.xaxis.grid(True, color=GRID, lw=0.7, zorder=0)
        ax.tick_params(axis="x", labelsize=7.5)
        style(ax)
    # No figure-level title, for the reason given in figure1(). The panel titles stay:
    # they label the two panels of one figure rather than asserting a finding.
    fig.tight_layout()
    SERIES["figure2"] = readback(fig, {"median_min_s": (a1, "h"), "share_ge2": (a2, "h")})
    SERIES["figure2"]["shapes"] = list(order)
    SERIES["figure2"]["n"] = ns
    save(fig, out)
    plt.close(fig)
    print("figure 2 ->", out.name)
    for k, m, r in zip(order, med, res):
        print(f"    {k:<24} median min|S|={m:.0f}  resist={r:.1f}%")


# --------------------------------------------------------------- figure A1
# Figure S1 is drawn over the population §3.3 compares the null models on: the rules whose
# positive atoms bind two or more distinct fields. Over `all` (3 752 rules) the series
# carries the 1 425 single-field rules, which keep cut|F| = 1 under every arm by
# construction, so its level is not the one the text reports.
FIGURE_S1_POPULATION = "two or more fields"


def load_null(path: Path, population: str = FIGURE_S1_POPULATION):
    """Null B's arms over one population from the released summary, and the summary's notes."""
    head, arms, meta = None, [], {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        r = next(csv.reader([line]))
        if r[0].startswith("#"):
            meta[r[0].lstrip("# ").strip()] = r
        elif r[0] == "arm_id":
            head = r
        else:
            rec = dict(zip(head, r))
            # Null B's arms are the ones named B_…. Having a p is not the test: the
            # own-tree arm has one and is not Null B.
            if rec["population"] == population and rec["arm_id"].startswith("B_"):
                arms.append(rec)
    return arms, meta


def load_null_high(path: Path, population: str = FIGURE_S1_POPULATION):
    """Null B at p(AND) = 0.746, 0.8 and 0.9 (revision/null_b_high_p_and.py), in the
    summary's own field names so the two sources form one series."""
    arms = []
    with path.open(encoding="utf-8", newline="") as fh:
        for rec in csv.DictReader(fh):
            if rec["population"] != population:
                continue
            arms.append({"arm_id": rec["arm_id"], "p": rec["p"], "n": rec["n"],
                         "mean": rec["null_mean"], "sd": rec["null_sd"],
                         "replicates": rec["replicates"], "population": population,
                         "observed": rec["observed_share"]})
    return arms


def load_p_binary_no_lists(path: Path) -> float:
    """The corpus AND share over binary nodes once the value lists of one field are left out:
    every binary AND node over the binary OR nodes that are not a value list
    (revision/r20_binary_node_composition.csv)."""
    with path.open(encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    n_and = sum(int(r["binary_nodes"]) for r in rows if r["kind"] == "and")
    n_or = sum(int(r["binary_nodes"]) for r in rows
               if r["kind"] == "or" and r["beneath"] != "value list")
    return n_and / (n_and + n_or)


def figureA1(arms, meta, p_binary_no_lists: float, out: Path):
    """Null B against its mixing parameter: the level is the parameter's, not the corpus's.

    One series over a continuous axis, so points and whiskers rather than bars. The three
    readings of the corpus AND:OR ratio are marked, because where Null B sits depends on
    which of them it is run at.
    """
    sens = sorted((float(r["p"]), float(r["mean"]), float(r["sd"])) for r in arms)
    assert len({p for p, _, _ in sens}) == len(sens), "two arms at one p"
    xs, ys, es = (list(v) for v in zip(*sens))
    reps = {int(r["replicates"]) for r in arms}
    ns = {int(r["n"]) for r in arms}
    assert len(reps) == 1 and len(ns) == 1, "the sweep mixes replicate counts or populations"
    reps, n = reps.pop(), ns.pop()
    # The observed share on the population drawn, carried on every arm's row; both sources
    # must agree on it, or they were computed over different rules.
    obs = {float(r["observed"]) for r in arms}
    assert len(obs) == 1, "the arms disagree on the observed share"
    observed = obs.pop()
    population = arms[0]["population"]
    p_corpus = float(meta["p_corpus"][2])
    p_binary = float(meta["p_binary_nodes"][2])
    # The arm run at the ratio over binary nodes without value lists; the ratio itself is
    # read from the node census, and the arm has to be the one it rounds to.
    near = [p for p in xs if abs(p - p_binary_no_lists) < 5e-4]
    assert len(near) == 1, f"no arm at p(AND) = {p_binary_no_lists:.4f}"
    p_nolists = near[0]

    fig, ax = plt.subplots(figsize=(14.0 * CM, 8.5 * CM))
    style(ax)
    ax.grid(axis="y", color=GRID, linewidth=0.6)
    ax.set_xlim(0.0, 1.0)
    # Below the lowest whisker, rounded down to a multiple of five, with room for the
    # label that sits under the lowest point.
    y_low = 5.0 * ((min(m - s for m, s in zip(ys, es))) // 5.0) - 7.0
    ax.set_ylim(y_low, 97.5)

    # The observed share first, so the markers sit above it.
    ax.axhline(observed, color=INK, linewidth=0.9, linestyle=(0, (4, 2)), zorder=1)
    # At the left end: the series rises to the line on the right, where the labels of the
    # highest points already sit.
    ax.text(0.015, observed + 0.6, f"observed {observed:.2f} %", color=INK,
            fontsize=7.5, va="bottom", ha="left", zorder=4,
            bbox=dict(facecolor="white", edgecolor="none", pad=0.6))

    # Vertical lines mark only the readings of the corpus AND:OR ratio. p = 0.5 is a point
    # of the sweep and nothing more, so it has no line. Each label sits in a row of its own
    # above the axes, one row per reading, so none can run into another.
    row = 0.075 * (97.5 - y_low)
    ax.axvline(p_corpus, color=MUTED, linewidth=0.9, zorder=1)
    ax.text(p_corpus - 0.008, 97.9, f"p = {p_corpus:.3f} (corpus AND:OR)",
            color=INK2, fontsize=7.5, va="bottom", ha="right")
    # The same ratio counted over binary nodes, the unit the generator draws a label for.
    ax.axvline(p_binary, color=MUTED, linewidth=0.9, zorder=1)
    ax.text(p_binary + 0.008, 97.9 + row,
            f"p = {p_binary:.3f} (corpus AND:OR over binary nodes)",
            color=INK2, fontsize=7.5, va="bottom", ha="left")
    # Over binary nodes with the value lists of one field left out. The line is drawn at the
    # arm that was run for it, so it passes through that arm's point; the label is the short
    # form, ending at its line, because the full one is wider than the axes.
    ax.axvline(p_nolists, color=MUTED, linewidth=0.9, zorder=1)
    ax.text(p_nolists - 0.008, 97.9 + 2 * row,
            f"p = {p_nolists:.3f} (binary nodes, value lists excluded)",
            color=INK2, fontsize=7.5, va="bottom", ha="right")

    ax.errorbar(xs, ys, yerr=es, color=ACCENT, ecolor=ACCENT, elinewidth=1.0,
                capsize=2.5, capthick=1.0, marker="o", markersize=4.0,
                linewidth=1.2, zorder=3)
    # A white ground under each value label, so a reference line crossing it does not run
    # through the digits.
    LABEL_BOX = dict(facecolor="white", edgecolor="none", pad=0.6)
    # Below and to the right of each marker, the one quadrant no segment of a rising
    # series passes through. A point with a neighbour less than 0.05 to its right would
    # have its label under that neighbour's, so it is labelled above and to the left.
    for i, (p, m, s_) in enumerate(zip(xs, ys, es)):
        if i + 1 < len(xs) and xs[i + 1] - p < 0.05:
            ax.text(p - 0.016, m + s_ + 0.8, f"{m:.2f}", color=INK, fontsize=7.5,
                    ha="right", va="bottom", zorder=4, bbox=LABEL_BOX)
            continue
        ax.text(p + 0.016, m - s_ - 0.8, f"{m:.2f}", color=INK, fontsize=7.5,
                ha="left", va="top", zorder=4, bbox=LABEL_BOX)

    ax.set_xticks([0.0, 0.2, 0.4, 0.6, 0.8, 1.0])
    ax.set_xlabel("p(AND): probability that an internal node of the random tree is a conjunction",
                  fontsize=8, color=INK)
    ax.set_ylabel(f"rules with cut|F| = 1 under Null B  (%, {n} rules)",
                  fontsize=8, color=INK)
    # No title in the artwork, for the reason given in figure1(); the padding leaves room
    # for the three rows of reference labels above the axes.
    ax.set_title("", pad=46)

    SERIES["figureA1"] = {"observed": observed, "population": population,
                          "p_corpus": p_corpus, "p_binary_nodes": p_binary,
                          "p_binary_nodes_no_value_lists": p_binary_no_lists,
                          "replicates": reps, "n": n,
                          **readback_lines(ax, "figureA1")}
    save(fig, out)
    plt.close(fig)
    print("figure A1 ->", out.name)
    for p, m, s_ in zip(xs, ys, es):
        print(f"    p(AND) = {p:<9.6g} mean {m:6.2f} %   sd {s_:4.2f}")


def main() -> None:
    # Both paths are arguments rather than fixed relative ones. The measurement is core's
    # single output and the figures belong to this paper, so they no longer sit in the same
    # directory, and a path relative to the working directory would make the result depend
    # on where the command was typed.
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default=str(Path(__file__).resolve().parent.parent
                                             / "core" / "results.csv"))
    ap.add_argument("--null", default=str(Path(__file__).resolve().parent / "null_model.csv"),
                    help="the released null-model summary, which Figure A1 is drawn from")
    ap.add_argument("--null-high", default=str(Path(__file__).resolve().parent.parent
                                               / "revision" / "null_b_high_p_and.csv"),
                    help="Null B at p(AND) = 0.746, 0.8 and 0.9, the rest of Figure A1")
    ap.add_argument("--node-census", default=str(Path(__file__).resolve().parent.parent
                                                 / "revision" / "r20_binary_node_composition.csv"),
                    help="binary node composition, for the third reading of p(AND)")
    ap.add_argument("--out", default=str(Path(__file__).resolve().parent / "figures"))
    args = ap.parse_args()

    rows = load(Path(args.results))
    outdir = Path(args.out)
    outdir.mkdir(exist_ok=True)
    figure1(rows, outdir / "figure3_resistance_vs_evidence")
    figure2(rows, outdir / "figure4_shape_tradeoff")
    arms, meta = load_null(Path(args.null))
    arms += load_null_high(Path(args.null_high))
    figureA1(arms, meta, load_p_binary_no_lists(Path(args.node_census)),
             outdir / "figureS1_null_model_p_sensitivity")
    # Released rather than kept in memory: a figure drawn from stale data would pass a check
    # asserting only that the files exist.
    sidecar = outdir / "figure_data.json"
    sidecar.write_text(json.dumps(SERIES, ensure_ascii=False, indent=2,
                                  sort_keys=True) + chr(10), encoding="utf-8")
    print("figure data ->", sidecar.name)


if __name__ == "__main__":
    style(plt.gca())
    plt.close("all")
    main()
