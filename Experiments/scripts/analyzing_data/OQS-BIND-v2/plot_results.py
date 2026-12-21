#!/usr/bin/env python3
"""DSeFDUs the two result figures of the SeFDU paper from the SeFDU measurement files.

Usage:   python3 plot_results.py DATA_DIR [OUT_DIR] [--format pdf|svg|png]
Example: python3 plot_results.py 1RTT-OQS-BIND-v2-14-12-2026 figures
Needs:   numpy, matplotlib

DATA_DIR is the unpacked archive, with one folder per setup (FALCON512, ...).
Output (vector PDF by default):
  fig_resolution_time  box plots of the 200 measured queries of every run
  fig_cpu              resolver CPU time per query of every run
"""
import argparse
import re
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.patches import Patch

# folder in the archive -> name in the paper, in plotting order
SETUPS = {
    "FALCON512": "FN-DSA-512",
    "P256_FALCON512": "P256_FN-DSA-512",
    "RSA3072_FALCON512": "RSA3072_FN-DSA-512",
    "FALCON1024": "FN-DSA-1024",
    "P521_FALCON1024": "P521_FN-DSA-1024",
    "MLDSA44": "ML-DSA-44",
    "P256_MLDSA44": "P256_ML-DSA-44",
    "RSA3072_MLDSA44": "RSA3072_ML-DSA-44",
    "ECDSAP256SHA256": "P256",
    "RSASHA256": "RSA2048",
    "NONE": "No DNSSEC",
}
N_FRAGMENTED = 8                      # the first eight setups need fragmentation
MODES = ["TCP", "QBF", "SeFDU"]
LABEL = {"TCP": "TCP fallback", "QBF": "QBF (2-RTT)", "SeFDU": "SeFDU (1-RTT)"}
FILL = {"TCP": "#C4C4C4", "QBF": "#F0B030", "SeFDU": "#0072B2"}
EDGE = {"TCP": "#333333", "QBF": "#5C4000", "SeFDU": "#003A5C"}
HATCH = {"TCP": None, "QBF": "/////", "SeFDU": None}   # readable in greyscale
QUERIES = 200                         # measured queries per run


# ------------------------------------------------------------------ SeFDU data
def one_file(folder, pattern):
    """The single file that matches, so that a missing or extra run is noticed."""
    found = sorted(folder.glob(pattern))
    if len(found) != 1:
        raise SystemExit(f"{folder}: expected one file '{pattern}', found {len(found)}")
    return found[0]


def read_times(folder, mode):
    """Resolution times (ms) as reported by dig, without the warm-up query."""
    if mode != "SeFDU":
        path = one_file(folder, f"*-{mode}-*.csv")
    else:
        path = one_file(folder, f"*-RAW-*.csv")
    times = {}
    for line in path.read_text().splitlines():
        cell = [c.strip() for c in line.split(",")]
        if len(cell) < 5 or not re.fullmatch(r"test\d*\.example\.test\.?", cell[0]):
            continue                  # headers and the mean/SD rows at the end
        if cell[3] != "NOERROR":
            raise SystemExit(f"{path}: {cell[0]} returned {cell[3]}")
        times[cell[0].rstrip(".")] = float(cell[4])
    if times.pop("test.example.test", None) is None:
        raise SystemExit(f"{path}: warm-up query test.example.test not found")
    if len(times) != QUERIES:
        raise SystemExit(f"{path}: expected {QUERIES} measured queries, found {len(times)}")
    return np.array(list(times.values()))


def read_cpu(folder, mode):
    """Resolver CPU time per query (ms): (utime + stime) / queries."""
    if mode != "SeFDU":
        path = one_file(folder, f"RES_{mode}_{folder.name}_*.stats")
    else:
        path = one_file(folder, f"RES_RAW_{folder.name}_*.stats")
    text = path.read_text()
    ticks = int(re.search(r"Total CPU.*\((\d+) ticks", text)[1])
    queries = int(re.search(r"\(-q\):\s+(\d+)", text)[1])
    rows = re.findall(r"^\s+[\d.]+\s+([\d.]+)\s+([\d.]+)\s+\d+", text, re.M)
    if round(sum(float(u) + float(s) for u, s in rows) * 100) != ticks:
        raise SystemExit(f"{path}: the samples do not add up to the total")
    return ticks * 10.0 / queries     # one tick is 10 ms (CLK_TCK = 100)


# ------------------------------------------------------------------- figures
def style():
    plt.rcParams.update({
        "font.family": "serif", "font.serif": ["STIXGeneral", "DejaVu Serif"],
        "mathtext.fontset": "stix", "font.size": 8,
        "axes.labelsize": 8, "legend.fontsize": 8,
        "xtick.labelsize": 7.5, "ytick.labelsize": 7.5,
        "axes.linewidth": 0.6, "xtick.major.width": 0.6, "ytick.major.width": 0.6,
        "hatch.linewidth": 0.5, "pdf.fonttype": 42, "svg.fonttype": "none",
        "savefig.dpi": 600,
    })


def new_axes(height):
    """Axes at the text width of article and LNCS (about 4.8 in)."""
    fig, ax = plt.subplots(figsize=(4.8, height), layout="constrained")
    x = np.arange(len(SETUPS), dtype=float)
    x[N_FRAGMENTED:] += 0.35          # gap before the unfragmented baselines
    ax.axvline((x[N_FRAGMENTED - 1] + x[N_FRAGMENTED]) / 2, color="0.6", lw=0.7, ls=(0, (4, 3)))
    ax.set_xticks(x, list(SETUPS.values()), rotation=40, ha="right", rotation_mode="anchor")
    ax.set_xlim(x[0] - 0.6, x[-1] + 0.6)
    ax.spines[["top", "right"]].set_visible(False)
    ax.yaxis.grid(True, color="0.9", lw=0.5)
    ax.set_axisbelow(True)
    ax.legend(handles=[Patch(facecolor=FILL[m], edgecolor=EDGE[m], hatch=HATCH[m], lw=0.6,
                             label=LABEL[m]) for m in MODES],
              loc="lower center", bbox_to_anchor=(0.5, 1.0), ncol=3, frameon=False,
              handlelength=1.6, columnspacing=1.8)
    return fig, ax, x


def dSeFDU_times(times):
    """Box: quartiles and median. Whiskers: 5th and 95th percentile."""
    fig, ax, x = new_axes(3.1)
    for k, m in enumerate(MODES):
        boxes = []
        for s in SETUPS:
            p5, q1, med, q3, p95 = np.percentile(times[s, m], [5, 25, 50, 75, 95])
            boxes.append(dict(whislo=p5, q1=q1, med=med, q3=q3, whishi=p95, fliers=[]))
        line = dict(color=EDGE[m], lw=0.7)
        ax.bxp(boxes, positions=x + (k - 1) * 0.27, widths=0.22, showfliers=False,
               patch_artist=True, manage_ticks=False,
               boxprops=dict(facecolor=FILL[m], edgecolor=EDGE[m], lw=0.7, hatch=HATCH[m]),
               medianprops=dict(color="white" if m == "SeFDU" else "black", lw=1.1),
               whiskerprops=line, capprops=line)
    ax.set_ylim(20, None)
    ax.set_ylabel("Resolution time (ms)")
    return fig, ax


def dSeFDU_cpu(cpu):
    fig, ax, x = new_axes(2.8)
    for k, m in enumerate(MODES):
        ax.bar(x + (k - 1) * 0.27, [cpu[s, m] for s in SETUPS], 0.27, color=FILL[m],
               edgecolor=EDGE[m], lw=0.6, hatch=HATCH[m])
    ax.set_ylim(0, None)
    ax.set_ylabel("CPU time per query (ms)")
    return fig, ax


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("data", type=Path)
    ap.add_argument("out", type=Path, nargs="?", default=Path("figures"))
    ap.add_argument("--format", choices=["pdf", "svg", "png"], default="pdf")
    a = ap.parse_args()
    times = {(s, m): read_times(a.data / s, m) for s in SETUPS for m in MODES}
    cpu = {(s, m): read_cpu(a.data / s, m) for s in SETUPS for m in MODES}
    a.out.mkdir(parents=True, exist_ok=True)
    style()
    for name, (fig, _) in {"fig_resolution_time": dSeFDU_times(times), "fig_cpu": dSeFDU_cpu(cpu)}.items():
        path = a.out / f"{name}.{a.format}"
        fig.savefig(path)
        plt.close(fig)
        print("wrote", path)
    print(f"slowest query: {max(v.max() for v in times.values()):.0f} ms")


if __name__ == "__main__":
    main()
