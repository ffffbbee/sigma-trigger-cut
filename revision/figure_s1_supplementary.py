"""Figure S1 of the Supplementary Materials: Model B against p(AND), in two panels.

(a) the 12 grid values of p(AND), full scale, both bases (2,234 rules with positive atoms
    on two or more fields; 3,752 rules with at least one positive atom), mean +- 1 sd,
    with the three measured values of p(AND) marked.
(b) the crossing zone, p(AND) = 0.7, 0.746, 0.8 and 0.9: every one of the 100 replicates
    as a point, both bases, with the corpus share of each base and the number of
    replicates above it.

Panel (a) differs from Figure 5 of the paper by the second base; panel (b) shows what
neither Figure 5 nor Table S1 can show: where the replicates lie relative to the corpus.

Nothing is recomputed. The replicates are read from the released null-model run and from
the run at high p(AND):
    paper1/null_model_per_replicate.csv           (p = 0.1 ... 0.7, 0.477, 0.5)
    revision/null_b_high_p_and_per_replicate.csv  (p = 0.746, 0.8, 0.9)
Every mean, sd, min and max is checked against supplementary/Table_S1.csv before drawing,
and the replicate counts printed in panel (b) are computed here from the same shares.

    python revision/figure_s1_supplementary.py --out <folder>

--repo DIR is the root of this repository (default: the folder above this file); --out DIR is
where Figure_S1.png and Figure_S1.pdf are written (default: supplementary/, over the released
files). The positions of the text labels depend on the FreeType that matplotlib was built with:
the released files are from core/requirements.txt installed with pip (matplotlib 3.10.6 with its
own FreeType 2.6.1, Pillow 12.3.0). A conda build has another FreeType and shifts some labels.
"""
import argparse
import csv
import os
import random
import statistics as st
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path

os.environ["SOURCE_DATE_EPOCH"] = "0"
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "supplementary"

BASES = [  # key in this script, population label in the runs, n, corpus count, colour, marker
    ("mf", "two or more fields", 2234, 2012, "#1668d6", "o",
     "rules with two or more fields"),
    ("all", "all", 3752, 3451, "#eb6834", "s", "rules with a positive atom"),
]
MEASURED = ((0.154, "binary nodes"), (0.477, "nodes"),
            (0.746, "binary nodes without\nsingle-field value lists"))
ZOOM = (0.7, 0.746, 0.8, 0.9)


def load_replicates():
    rep = {}
    with open(ROOT / "paper1" / "null_model_per_replicate.csv", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            if not r["arm_id"].startswith("B_"):
                continue
            for key, pop, *_ in BASES:
                if r["population"] == pop:
                    rep.setdefault((round(float(r["p"]), 3), key), []).append(float(r["share"]))
    with open(ROOT / "revision" / "null_b_high_p_and_per_replicate.csv", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            p = round(float(r["p"]), 3)
            rep.setdefault((p, "mf"), []).append(float(r["two or more fields"]))
            rep.setdefault((p, "all"), []).append(float(r["all"]))
    return rep


def r2(x: float, n: int) -> Decimal:
    """Round a share to two decimals half-up, through its integer count of rules."""
    count = round(x * n / 100)
    return (Decimal(count) * 100 / Decimal(n)).quantize(Decimal("0.01"), ROUND_HALF_UP)


def check_against_table_s1(rep):
    with open(ROOT / "supplementary" / "Table_S1.csv", encoding="utf-8") as fh:
        table = list(csv.DictReader(fh))
    label = {b[6]: b for b in BASES}
    grid = set()
    for t in table:
        key, _, n, obs, *_ = label[t["base"]]
        p = round(float(t["p_and"]), 3)
        grid.add(p)
        v = rep[(p, key)]
        assert len(v) == 100 == int(t["replicates"]), (p, key, len(v))
        assert abs(st.mean(v) - float(t["mean_pct"])) < 0.0051, (p, key, "mean")
        assert abs(st.stdev(v) - float(t["sd_pp"])) < 0.0051, (p, key, "sd")
        assert r2(min(v), n) == Decimal(t["min_pct"]), (p, key, "min")
        assert r2(max(v), n) == Decimal(t["max_pct"]), (p, key, "max")
        assert r2(obs * 100 / n, n) == Decimal(t["observed_corpus_pct"]), (key, "corpus")
    assert len(grid) == 12 and len(table) == 24
    return sorted(grid)


def mdpi(n: int) -> str:
    """MDPI style: a thousands comma only from five digits up (2234, but 20,000)."""
    return f"{n:,}" if n >= 10000 else str(n)


def counts(v, n, obs):
    c = [round(x * n / 100) for x in v]
    return sum(k > obs for k in c), sum(k == obs for k in c), sum(k < obs for k in c)


def main():
    global ROOT, OUT
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", type=Path, default=ROOT)
    ap.add_argument("--out", type=Path)
    args = ap.parse_args()
    ROOT = args.repo.resolve()
    OUT = (args.out or ROOT / "supplementary").resolve()
    OUT.mkdir(parents=True, exist_ok=True)
    rep = load_replicates()
    grid = check_against_table_s1(rep)

    plt.rcParams.update({"font.family": "STIXGeneral", "mathtext.fontset": "stix",
                         "font.size": 9})
    fig, (ax, bx) = plt.subplots(2, 1, figsize=(16 / 2.54, 17 / 2.54),
                                 gridspec_kw={"height_ratios": [1, 0.92], "hspace": 0.42})

    # (a) full grid, both bases
    for key, _, n, obs, col, mk, name in BASES:
        ys = [st.mean(rep[(p, key)]) for p in grid]
        sd = [st.stdev(rep[(p, key)]) for p in grid]
        ax.errorbar(grid, ys, yerr=sd, color=col, marker=mk, ms=4.5, lw=1.4, capsize=2.5,
                    elinewidth=1, label=f"Model B, {name} (n = {mdpi(n)})")
        ax.axhline(100 * obs / n, color=col, ls="--", lw=1,
                   label=f"Corpus, {name}: {100 * obs / n:.2f}%")
    for x, what in MEASURED:
        ax.axvline(x, color="#4a5160", ls=":", lw=1, zorder=0)
        ax.text(x + 0.006, 3, f"{x:.3f}\n{what}", fontsize=8, color="#4a5160",
                va="bottom", ha="left")
    ax.axvspan(0.69, 0.91, color="#e9ebef", zorder=-1, lw=0)  # the zone shown in (b)
    ax.set(xlim=(0.05, 0.95), ylim=(0, 100), xticks=[i / 10 for i in range(1, 10)],
           xlabel=r"Conjunction fraction $p$(AND)",
           ylabel=r"Rules with $\mathrm{cut}|F| = 1$ (%)")
    ax.legend(loc="lower center", bbox_to_anchor=(0.5, 1.02), ncol=2, frameon=False,
              fontsize=8)
    ax.set_title("(a)", loc="left", fontsize=10, x=-0.08, y=1.0)

    # (b) the crossing zone, every replicate
    rng = random.Random(0)
    off = {"mf": -0.18, "all": 0.18}
    bx.axvspan(1.5, 3.5, color="#e9ebef", zorder=-1, lw=0)
    bx.text(3.45, 80.4, "above the highest measured p(AND)", fontsize=8, color="#4a5160",
            ha="right", va="bottom")
    for key, _, n, obs, col, mk, name in BASES:
        corpus = 100 * obs / n
        bx.axhline(corpus, color=col, ls="--", lw=1)
        for i, p in enumerate(ZOOM):
            v = rep[(p, key)]
            xs = [i + off[key] + rng.uniform(-0.09, 0.09) for _ in v]
            bx.scatter(xs, v, s=6, color=col, marker=mk, alpha=0.55, lw=0, zorder=3)
            bx.plot([i + off[key] - 0.12, i + off[key] + 0.12], [st.mean(v)] * 2,
                    color="#20242c", lw=1.2, zorder=4)
            up, eq, down = counts(v, n, obs)
            txt = f"{up} above" + (f"\n{eq} equal" if eq else "")
            top = max(v)
            bx.text(i + off[key], top + 0.35, txt, fontsize=7.5, color=col,
                    ha="center", va="bottom")
            print(f"p={p:.3f} n={n}: {up} above, {eq} equal, {down} below the corpus "
                  f"({corpus:.2f}%)")
    bx.set_xticks(range(len(ZOOM)),
                  ["0.700", "0.746\nhighest measured", "0.800", "0.900"])
    bx.set(xlim=(-0.5, len(ZOOM) - 0.5), ylim=(80, 99),
           xlabel=r"Conjunction fraction $p$(AND)",
           ylabel=r"Rules with $\mathrm{cut}|F| = 1$ (%)")
    bx.set_title("(b)", loc="left", fontsize=10, x=-0.08, y=1.0)

    for a in (ax, bx):
        a.grid(axis="y", color="#e2e4e8", lw=0.7)
        a.set_axisbelow(True)
        for s in ("top", "right"):
            a.spines[s].set_visible(False)
    fig.subplots_adjust(left=0.09, right=0.985, bottom=0.08, top=0.9)
    fig.savefig(OUT / "Figure_S1.png", dpi=600, metadata={"Software": None})
    fig.savefig(OUT / "Figure_S1.pdf",
                metadata={"CreationDate": None, "Producer": None, "Creator": None})
    print("wrote", OUT / "Figure_S1.png", "and .pdf")


if __name__ == "__main__":
    main()
