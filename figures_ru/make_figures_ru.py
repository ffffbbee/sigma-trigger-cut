"""Figures 3-7 of the Russian manuscript, in one style and from the released data.

Each figure is computed from row-level data, compared with a second source before it is
drawn, and the drawn bars and points are read back off the axes and compared with the data
again. Any disagreement stops the run before any file is written. The English figures are drawn by
../figures_en/make_figures_en.py, which imports this file. Options:

    --repo DIR       the root of this repository (default: the folder above this file)
    --telemetry DIR  the folder with stage4_outcomes.csv, stage4_predictions.csv, stage4_summary.json,
                     lost_firings.csv and stage3_operability.json, as paper1/telemetry/ writes them.
                     They hold event-level records and are not released, so without this option
                     only Figures 3-5 are drawn.
    --out DIR        where the figures are written (default: beside the script that is run)

Sources (and what each is compared with):
  3, 4  core/results.csv                              (paper1/figures/figure_data.json)
  5     paper1/null_model.csv, revision/null_b_high_p_and.csv
                                                      (the per-replicate files of both)
  6     paper1/field_deletion/Table_S2_*.csv, telemetry/results/stage4_*.csv
                                                      (its SQLite column; stage4_summary.json)
  7     telemetry/results/lost_firings.csv, stage3b_outcomes.csv
                                                      (stage3_operability.json, stage3b_summary.json)

Figure 7 uses the paired sample (498 rules, paired runs) for all three profiles.
lost_firings.csv lists P3 over all runs. Every P3 loss in the paired runs is also a P2 loss,
so the paired P3 losses are the (rule, event) pairs the two share; their number has to equal
`P3 vs P1, paired` in stage3_operability.json.
"""

from __future__ import annotations

import argparse
import csv
import json
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = Path(__file__).resolve().parent
TELEMETRY = None                            # --telemetry
sys.path.insert(0, str(ROOT / "paper1"))
import make_figures as mf  # noqa: E402  (sets the backend and SOURCE_DATE_EPOCH)

import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import Patch, Rectangle  # noqa: E402

# Both ship with matplotlib, so the figures do not depend on the fonts of the machine.
plt.rcParams.update({"font.family": "STIXGeneral", "mathtext.fontset": "stix",
                     "hatch.linewidth": 0.8})

# What ../figures_en/make_figures_en.py sets differently for the English manuscript.
W = 15.24                                   # cm: the text width of the manuscript
THOUSANDS = "\u00a0"
GROUP_FROM = 1000                           # the smallest number that gets a separator
REQUIREMENT = "Triggering requirement"
MODEL_B = "model B"

BAND, FRAME, INK = "#c5dcf5", "#c3c9d1", "#16213a"      # sampled from Figures 1 and 2
INK2, GRID, AXIS = "#4a5160", "#e2e4e8", "#4a5160"
BLUE, GREY = "#1668d6", "#b5bac2"
SILENCED, KEPT = "#eb6834", BLUE            # Figure 6
NOEVENT, NOFIELD = "#6a4ce2", "#f2a600"     # Figure 7a: both are losses
LEVELS = {"E0": "#84b9f3", "E1": "#257de0", "E1F": "#0f4a96"}                # Figure 7b
TITLE, LABEL, TICK, VALUE, NOTE = 9.5, 9, 8.5, 9, 8.5
BOX = dict(facecolor="white", edgecolor="none", pad=0.6)


# ---------------------------------------------------------------- helpers

def source(path):
    """A path of the working repository: telemetry/results/ is read from --telemetry, and what
    is not there from the released per-rule results in paper1/telemetry/results/."""
    if path.startswith("telemetry/results/"):
        name = path.rsplit("/", 1)[1]
        if (TELEMETRY / name).exists():
            return TELEMETRY / name
        return ROOT / "paper1" / "telemetry" / "results" / name
    return ROOT / path


def rows(path):
    with source(path).open(encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def load_json(path):
    return json.loads(source(path).read_text(encoding="utf-8"))


def same(what, got, want, tol=0.0):
    """Stop the run unless the two agree."""
    def eq(a, b):
        if isinstance(a, (list, tuple)) and isinstance(b, (list, tuple)):
            return len(a) == len(b) and all(eq(x, y) for x, y in zip(a, b))
        if isinstance(a, (int, float)) and isinstance(b, (int, float)):
            return abs(a - b) <= tol
        return a == b
    if not eq(got, want):
        sys.exit(f"MISMATCH {what}: {got} / {want}")
    print(f"  ok  {what}")


def spaced(n):
    return f"{n:,}".replace(",", THOUSANDS) if abs(n) >= GROUP_FROM else str(n)


def panel(fig, x0, x1, y0, y1, title=None):
    """A square-cornered frame, with a title band when there is a title; cm."""
    H = fig.get_figheight() * 2.54

    def rect(x, y, w, h, **kw):
        fig.add_artist(Rectangle((x / W, y / H), w / W, h / H,
                                 transform=fig.transFigure, **kw))

    if title:
        band = 0.72
        rect(x0, y1 - band, x1 - x0, band, facecolor=BAND, edgecolor="none", zorder=0)
        fig.text((x0 + 0.25) / W, (y1 - band / 2) / H, title, fontsize=TITLE,
                 fontweight="bold", color=INK, ha="left", va="center")
    rect(x0, y0, x1 - x0, y1 - y0, facecolor="none", edgecolor=FRAME, linewidth=0.9,
         joinstyle="miter", zorder=1)


def axes(fig, x0, x1, y0, y1, grid):
    H = fig.get_figheight() * 2.54
    ax = fig.add_axes([x0 / W, y0 / H, (x1 - x0) / W, (y1 - y0) / H])
    ax.patch.set_alpha(0)
    (ax.xaxis if grid == "x" else ax.yaxis).grid(True, color=GRID, linewidth=0.6)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set(linewidth=0.7, color=AXIS)
    ax.tick_params(labelsize=TICK, width=0.7, length=2.5, color=AXIS, labelcolor=INK)
    ax.tick_params(axis="y" if grid == "x" else "x", length=0)
    return ax


def new(height):
    return plt.figure(figsize=(W / 2.54, height / 2.54), facecolor="white")


def label(ax, text, axis):
    (ax.set_xlabel if axis == "x" else ax.set_ylabel)(text, fontsize=LABEL, color=INK,
                                                      labelpad=4)


# ---------------------------------------------------------------- figures 3 and 4

def share_ge2(rs):
    return 100 * sum(1 for r in rs if r["cut_f"] is not None and r["cut_f"] >= 2) / len(rs)


def figure3(corpus, ref):
    print("Figure 3")
    by = defaultdict(list)
    for r in corpus:
        if r["min_s"] >= 1:
            by[min(r["min_s"], 7)].append(r)
    ks = sorted(by)
    ns, vs = [len(by[k]) for k in ks], [share_ge2(by[k]) for k in ks]
    same("n against figure_data.json", ns, ref["figure1"]["n"])
    same("shares against figure_data.json", vs, ref["figure1"]["share_ge2"], 1e-6)

    fig = new(7.6)
    panel(fig, 0.05, W - 0.05, 0.05, 7.55)
    ax = axes(fig, 1.7, W - 0.4, 1.75, 7.2, "y")
    bars = ax.bar(range(len(ks)), vs, width=0.62, color=BLUE)
    for i, v in enumerate(vs):
        ax.text(i, v + 0.25, f"{v:.1f}%", fontsize=VALUE, fontweight="bold", color=INK,
                ha="center", va="bottom", bbox=BOX)
    ax.set_xticks(range(len(ks)), [f"{k if k < 7 else '≥7'}\n$n$ = {spaced(n)}"
                                   for k, n in zip(ks, ns)])
    ax.set_xlim(-0.55, len(ks) - 0.45)
    ax.set_ylim(0, 17.5)
    ax.set_yticks([0, 5, 10, 15])
    label(ax, r"min|$S$|: positive checks required to fire the rule", "x")
    label(ax, r"Rules with cut|$F$| ≥ 2 (%)", "y")
    same("drawn bar heights", [b.get_height() for b in bars], vs, 1e-9)
    return fig


def figure4(corpus, ref):
    print("Figure 4")
    by = defaultdict(list)
    for r in corpus:
        by[r["shape"]].append(r)
    keep = {k: v for k, v in by.items() if len(v) >= 30 and k != "not F only"}
    order = sorted(keep, key=lambda k: share_ge2(keep[k]))
    ns = [len(keep[k]) for k in order]
    med = [float(statistics.median(r["min_s"] for r in keep[k])) for k in order]
    vs = [share_ge2(keep[k]) for k in order]
    ref = ref["figure2"]
    same("shapes against figure_data.json", order, ref["shapes"])
    same("n against figure_data.json", ns, ref["n"])
    same("medians against figure_data.json", med, ref["median_min_s"])
    same("shares against figure_data.json", vs, ref["share_ge2"], 1e-6)

    fig = new(7.6)
    y = range(len(order))
    panel(fig, 0.05, 8.2, 0.05, 7.55, rf"(a) {REQUIREMENT}: median min|$\bfit{{S}}$|")
    a = axes(fig, 2.95, 7.95, 1.3, 6.65, "x")
    ba = a.barh(y, med, height=0.62, color=GREY)
    for i, (m, n) in enumerate(zip(med, ns)):
        a.text(m + 0.08, i, f"{m:g}", fontsize=VALUE, fontweight="bold", color=INK,
               va="center", bbox=BOX)
        a.text(m + 0.34, i, f"$n$ = {spaced(n)}", fontsize=NOTE, color=INK2,
               va="center", bbox=BOX)
    a.set_yticks(y, order)
    a.set_xlim(0, 4.2)
    a.set_xticks(range(5))
    label(a, r"Median min|$S$|", "x")

    panel(fig, 8.35, W - 0.05, 0.05, 7.55, r"(b) Field cut: share with cut|$\bfit{F}$| ≥ 2")
    b = axes(fig, 8.75, W - 0.45, 1.3, 6.65, "x")
    bb = b.barh(y, vs, height=0.62, color=BLUE)
    for i, v in enumerate(vs):
        b.text(v + 0.8, i, f"{v:.1f}%", fontsize=VALUE, fontweight="bold", color=INK,
               va="center", bbox=BOX)
    b.set_yticks([])
    b.set_xlim(0, 42)
    b.set_xticks(range(0, 41, 10))
    label(b, r"Rules with cut|$F$| ≥ 2 (%)", "x")
    for ax in (a, b):
        ax.set_ylim(-0.6, len(order) - 0.4)
    same("drawn bar lengths", [r.get_width() for r in (*ba, *bb)], med + vs, 1e-9)
    return fig


# ---------------------------------------------------------------- figure 5

def figure5():
    print("Figure 5")
    pop = mf.FIGURE_S1_POPULATION
    arms, meta = mf.load_null(ROOT / "paper1" / "null_model.csv")
    high = mf.load_null_high(ROOT / "revision" / "null_b_high_p_and.csv")
    pts = sorted((float(r["p"]), float(r["mean"]), float(r["sd"]), r["arm_id"])
                 for r in arms + high)
    xs, ms, sds = ([p[i] for p in pts] for i in range(3))
    n, = {int(r["n"]) for r in arms + high}
    observed, = {float(r["observed"]) for r in arms + high}
    same("replicates per point", {int(r["replicates"]) for r in arms + high}, {100})

    reps = defaultdict(list)
    with (ROOT / "paper1" / "null_model_per_replicate.csv").open(encoding="utf-8",
                                                                 newline="") as fh:
        for r in csv.reader(fh):
            # arm, label, p, replicate, n, share, population; the label holds a comma.
            if len(r) == 7 and r[6] == pop:
                reps[r[0]].append(float(r[5]))
    for r in rows("revision/null_b_high_p_and_per_replicate.csv"):
        reps[r["arm_id"]].append(float(r[pop]))
    same("means against the replicates", ms,
         [statistics.mean(reps[p[3]]) for p in pts], 0.0051)

    p_nodes = float(meta["p_corpus"][2])
    p_binary = float(meta["p_binary_nodes"][2])
    p_nolists = mf.load_p_binary_no_lists(ROOT / "revision" / "r20_binary_node_composition.csv")
    drawn, = [p for p in xs if abs(p - p_nolists) < 5e-4]
    same("p(AND) to three decimals", [f"{p:.3f}" for p in (p_binary, p_nodes, drawn)],
         ["0.154", "0.477", "0.746"])

    fig = new(9.4)
    panel(fig, 0.05, W - 0.05, 0.05, 9.35)
    ax = axes(fig, 1.7, W - 0.4, 1.35, 7.75, "y")
    for p, text in ((p_binary, "binary nodes"), (p_nodes, "nodes"),
                    (drawn, "binary nodes,\nvalue lists excluded")):
        ax.axvline(p, color="#9aa1ad", linewidth=0.9, zorder=1)
        ax.text(p, 101.5, f"{text}\n$p$ = {p:.3f}", fontsize=NOTE, color=INK2,
                ha="center", va="bottom", linespacing=1.15)
    ax.axhline(observed, color=INK, linewidth=0.9, linestyle=(0, (4, 2)), zorder=1)
    ax.text(p_binary + 0.012, observed - 1.4, f"corpus: {observed:.2f}%", fontsize=VALUE, color=INK,
            ha="left", va="top", zorder=4, bbox=BOX)
    line, _, _ = ax.errorbar(xs, ms, yerr=sds, color=BLUE, marker="o", markersize=4,
                             linewidth=1.2, elinewidth=1, capsize=2.5, zorder=3)
    for i, (p, m, s) in enumerate(zip(xs, ms, sds)):
        # Below and to the right, except: the last point, where that would cover the corpus
        # line, is labelled level with the point; the first, and any with a close neighbour
        # on its right, above and to the left.
        if i + 1 == len(xs):
            x, y, ha, va = p + 0.016, m, "left", "center"
        elif i == 0 or xs[i + 1] - p < 0.05:
            x, y, ha, va = p - 0.013, m + s + 0.6, "right", "bottom"
        else:
            x, y, ha, va = p + 0.013, m - s - 0.8, "left", "top"
        ax.text(x, y, f"{m:.2f}", fontsize=NOTE, color=INK, ha=ha, va=va, zorder=4,
                bbox=BOX)
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 100)
    ax.set_xticks([0, 0.2, 0.4, 0.6, 0.8, 1])
    ax.set_yticks(range(0, 101, 20))
    label(ax, r"$p$(AND): probability that an internal node is a conjunction", "x")
    label(ax, rf"Rules with cut|$F$| = 1, {MODEL_B} (%, $n$ = {spaced(n)})", "y")
    same("drawn points", [list(line.get_xdata()), list(line.get_ydata())], [xs, ms], 1e-9)
    return fig


# ---------------------------------------------------------------- figure 6

def regression(column):
    """First firing event of each rule: (cut = 1 n, silenced), (cut >= 2 n, silenced)."""
    table = rows("paper1/field_deletion/Table_S2_field_deletion_per_variant.csv")
    first = {}
    for r in table:
        if r["variant"] == "orig" and r["original_event_fires_es"] == "True":
            e = int(r["event"])
            first[r["rule_id"]] = min(e, first.get(r["rule_id"], e))
    runs = {1: defaultdict(list), 2: defaultdict(list)}
    for r in table:
        if first.get(r["rule_id"]) != int(r["event"]) or r["n_dropped"] != "1":
            continue
        cut = min(int(float(r["cut_f"])), 2)
        if r["field_role"] in (("necessary",) if cut == 1 else ("necessary", "positive")):
            if r[column] not in ("True", "False"):
                sys.exit(f"no outcome in {column}: {r['rule_id']} {r['variant']}")
            runs[cut][r["rule_id"]].append(r[column] == "False")
    return [(len(runs[1]), sum(all(v) for v in runs[1].values())),
            (len(runs[2]), sum(any(v) for v in runs[2].values()))]


def laboratory():
    outcome = {r["pid"]: r["silenced"] == "1"
               for r in rows("telemetry/results/stage4_outcomes.csv")}
    runs = {1: defaultdict(list), 2: defaultdict(list)}
    for r in rows("telemetry/results/stage4_predictions.csv"):
        if r["dtype"] != "D-single" or r["is_first"] != "1" or r["cut_f"] in ("", "n/a"):
            continue
        cut = min(int(float(r["cut_f"])), 2)
        if cut == 2 or r["pred_necessary"] == "1":
            runs[cut][r["rule_id"]].append(outcome[r["pid"]])
    return [(len(runs[1]), sum(all(v) for v in runs[1].values())),
            (len(runs[2]), sum(any(v) for v in runs[2].values()))]


def figure6():
    print("Figure 6")
    reg, lab = regression("fires_elasticsearch"), laboratory()
    same("regression: Elasticsearch against SQLite", reg, regression("fires_sqlite"))
    s = load_json("telemetry/results/stage4_summary.json")["first_event"]
    one, two = s["necessary_single"], s["single_deletion_survival"]["cut>=2"]
    same("laboratory against stage4_summary.json", lab,
         [(one["rules"], one["rules_silenced_on_every_deletion"]),
          (two["rules"], two["rules"] - two["kept_after_every_single"])])

    fig = new(8.0)
    names = ["SigmaHQ regression events", "Laboratory attack telemetry"]
    titles = [r"(a) cut|$\bfit{F}$| = 1: a necessary field deleted",
              r"(b) cut|$\bfit{F}$| ≥ 2: each positive field deleted in turn"]
    for k, (y0, y1) in enumerate(((4.45, 7.95), (0.75, 4.25))):
        panel(fig, 0.05, W - 0.05, y0, y1, titles[k])
        ax = axes(fig, 4.5, W - 1.9, y0 + 0.65, y1 - 0.9, "x")
        for i, (n, silenced) in enumerate((reg[k], lab[k])):
            kept, left = n - silenced, 0.0
            for count, colour, word in ((silenced, SILENCED, "silenced"),
                                        (kept, KEPT, "kept firing")):
                if not count:
                    continue
                share = 100 * count / n
                bar, = ax.barh(i, share, left=left, height=0.62, color=colour,
                               edgecolor="white", linewidth=0.8)
                same(f"drawn share, {names[i]}, {word}", bar.get_width(), share, 1e-9)
                ax.text(left + share / 2, i, f"{count} {word}", fontsize=VALUE,
                        fontweight="bold", color=INK if colour == SILENCED else "white",
                        ha="center", va="center")
                left += share
            ax.text(102, i, f"$n$ = {n}", fontsize=NOTE, color=INK2, va="center")
        ax.set_yticks([0, 1], names)
        ax.set_ylim(1.5, -0.5)
        ax.set_xlim(0, 100)
        ax.set_xticks(range(0, 101, 25), [f"{t}%" for t in range(0, 101, 25)])
    fig.legend(handles=[Patch(color=SILENCED, label="rule silenced"),
                        Patch(color=KEPT, label="rule kept firing")],
               loc="center", bbox_to_anchor=(0.5, 0.38 / 8.0), ncol=2, frameon=False,
               fontsize=NOTE, labelcolor=INK, handlelength=1.3, handleheight=0.8)
    return fig


# ---------------------------------------------------------------- figure 7

def figure7():
    print("Figure 7")
    profiles = ("P2", "P2b", "P3")
    lost = {p: {} for p in profiles}
    for r in rows("telemetry/results/lost_firings.csv"):
        if r["observed"] == "1":
            lost[r["profile"]][r["rule_id"], r["event_ref"]] = r["cause"]
    lost["P3"] = {k: c for k, c in lost["P3"].items() if k in lost["P2"]}
    causes = {p: Counter(lost[p].values()) for p in profiles}
    oper = load_json("telemetry/results/stage3_operability.json")["comparisons"]
    for p in profiles:
        same(f"{p}: paired lost firings by cause against stage3_operability.json",
             dict(causes[p]), oper[f"{p} vs P1, paired"]["causes"])
        same(f"{p}: pool", oper[f"{p} vs P1, paired"]["pool"], 498)

    # recall = rules predicted lost / rules observed lost; E1+F was computed for P2b only.
    summary = load_json("telemetry/results/stage3b_summary.json")["measures"]
    outcomes = [r for r in rows("telemetry/results/stage3b_outcomes.csv")
                if r["scope"] == "paired" and r["observed"] == "lost"]
    recall, n_rules = {}, {}
    for p in profiles:
        rs = [r for r in outcomes if r["profile"] == p]
        n_rules[p] = len(rs)
        for e in (("E0", "E1", "E1F") if p == "P2b" else ("E0", "E1")):
            recall[p, e] = sum(r[e] == "lost" for r in rs) / len(rs)
            same(f"{p} {e}: recall against stage3b_summary.json", recall[p, e],
                 summary[f"{p} paired"][e]["all"]["recall"], 5.1e-5)
        same(f"{p}: lost rules", n_rules[p], oper[f"{p} vs P1, paired"]["rules_lost"])

    fig = new(7.4)
    names = ["P2\ndefault audit policy", "P2b\n+ process creation,\nno command line",
             "P3\nSysmon, SwiftOnSecurity"]
    panel(fig, 0.05, 8.1, 0.05, 7.35, "(a) Lost firings by cause")
    a = axes(fig, 3.6, 6.2, 1.95, 6.4, "x")
    for i, p in enumerate(profiles):
        # `other` (18 firings of P2b, NULL semantics of the backend) is not a profile loss.
        parts = [causes[p]["event_not_collected"], causes[p]["field_unavailable"]]
        n, left = sum(parts), 0.0
        for count, colour, hatch in zip(parts, (NOEVENT, NOFIELD), (None, "////")):
            if not count:
                continue
            share = 100 * count / n
            bar, = a.barh(i, share, left=left, height=0.56, color=colour, hatch=hatch,
                          edgecolor="white", linewidth=0.8)
            same(f"drawn share, {p}", bar.get_width(), share, 1e-9)
            if hatch is None:
                a.text(left + share / 2, i, f"{share:.1f}%", fontsize=VALUE,
                       fontweight="bold", color="white", ha="center", va="center")
            else:
                a.text(102.5, i - 0.14, f"{share:.1f}%", fontsize=VALUE,
                       fontweight="bold", color=INK, va="center")
            left += share
        a.text(102.5, i + (0.16 if parts[1] else 0), f"$n$ = {spaced(n)}", fontsize=NOTE,
               color=INK2, va="center")
        print(f"      {p}: n = {n}, {parts}")
    a.set_yticks(range(3), names)
    a.set_ylim(2.5, -0.5)
    a.set_xlim(0, 100)
    a.set_xticks([0, 50, 100], ["0%", "50%", "100%"])
    fig.legend(handles=[Patch(facecolor=NOEVENT, label="event not collected"),
                        Patch(facecolor=NOFIELD, hatch="////", edgecolor="white",
                              label="field unavailable")],
               loc="center", bbox_to_anchor=(4.08 / W, 0.55 / 7.4), ncol=2, frameon=False,
               fontsize=NOTE, labelcolor=INK, handlelength=1.3, handleheight=0.8,
               columnspacing=1.2)

    panel(fig, 8.25, W - 0.05, 0.05, 7.35, "(b) Prediction recall by level")
    b = axes(fig, 9.05, W - 0.25, 1.95, 6.4, "y")
    width = 0.28
    for i, p in enumerate(profiles):
        levels = [e for e in LEVELS if (p, e) in recall]
        for j, e in enumerate(levels):
            x = i + (j - (len(levels) - 1) / 2) * (width + 0.03)
            bar, = b.bar(x, recall[p, e], width=width, color=LEVELS[e])
            same(f"drawn recall, {p} {e}", bar.get_height(), recall[p, e], 1e-9)
            b.text(x, recall[p, e] + 0.015, f"{recall[p, e]:.2f}", fontsize=7.5, color=INK,
                   ha="center", va="bottom")
    b.set_xticks(range(3), [f"{p}\n$n$ = {n_rules[p]}" for p in profiles])
    b.set_xlim(-0.5, 2.5)
    b.set_ylim(0, 1.1)
    b.set_yticks([0, 0.5, 1], ["0", "0.5", "1"])
    fig.legend(handles=[Patch(color=c, label=e.replace("E1F", "E1+F"))
                        for e, c in LEVELS.items()],
               loc="center", bbox_to_anchor=((8.25 + W - 0.05) / 2 / W, 0.55 / 7.4), ncol=3, frameon=False,
               fontsize=NOTE, labelcolor=INK, handlelength=1.3, handleheight=0.8,
               columnspacing=1.2)
    return fig


def main():
    global ROOT, OUT, TELEMETRY
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", type=Path, default=ROOT)
    ap.add_argument("--telemetry", type=Path)
    ap.add_argument("--out", type=Path, default=OUT)
    args = ap.parse_args()
    ROOT, OUT, TELEMETRY = args.repo.resolve(), args.out.resolve(), args.telemetry
    OUT.mkdir(parents=True, exist_ok=True)
    corpus = mf.load(ROOT / "core" / "results.csv")
    ref = load_json("paper1/figures/figure_data.json")
    figures = {"figure3_cut_by_min_s": figure3(corpus, ref),
               "figure4_shapes": figure4(corpus, ref),
               "figure5_null_model_b": figure5()}
    if TELEMETRY is None:
        print("Figures 6 and 7 not drawn: they need event-level files (--telemetry)")
    else:
        figures["figure6_field_deletion"] = figure6()
        figures["figure7_profiles"] = figure7()
    # Written only after every check has passed. No bbox_inches="tight": it would change
    # the width, and the frames are placed in figure coordinates.
    for name, fig in figures.items():
        fig.savefig(OUT / f"{name}.png", dpi=mf.FIG_DPI, facecolor="white")
        fig.savefig(OUT / f"{name}.pdf", facecolor="white")
        print("written:", name)


if __name__ == "__main__":
    main()
