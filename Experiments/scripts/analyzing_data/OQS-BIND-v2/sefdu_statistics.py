#!/usr/bin/env python3
"""Statistics for the SeFDU paper: modes, algorithms and hybrid signatures.

Usage:   python3 sefdu_statistics.py DATA_DIR [OUT_DIR]
Example: python3 sefdu_statistics.py 1RTT-OQS-BIND-v2-14-12-2026 tables
Needs:   numpy, scipy, pandas, statsmodels, dpkt, matplotlib

SeFDU is the mode that the data files call RAW (1-RTT).

Resolution time (RTT): the 200 measured queries of a run (dig, ms; the warm-up
query left out) are the observations. Omnibus: Kruskal-Wallis. Pairs:
Mann-Whitney U (two-sided, tie-corrected normal approximation); the difference
is the Hodges-Lehmann estimate (median of all pairwise differences).

CPU: the resolver log samples user + system CPU time once a second. The
packet capture on the resolver gives the arrival time of each client query,
so every second i has CPU time C_i (ms) and a number of queries Q_i. The CPU
time per query of a run is the ratio r = sum C_i / sum Q_i (total CPU / 200,
as in the paper), over the seconds from the first to the last activity. Its variance is the Newey-West (Bartlett kernel) long-run
variance of u_i = (C_i - r Q_i) / mean(Q), divided by the number of seconds n,
with lag L = floor(4 (n/100)^(2/9)). Pairs: HAC t-test of the difference of
two independent runs, t with n1 + n2 - 2 degrees of freedom. Omnibus: HAC Wald
test of equal means, F with (k - 1, sum n - k) degrees of freedom. The lag-1
autocorrelation of u_i is reported for every run. The pooled row averages the
eight PQ/hybrid setups; its variance is the sum of their variances / 64.

p-values are Holm-corrected within each table, separately per metric and per
kind of test (omnibus, pairwise). The tables show Holm-corrected p-values; the test statistics and estimates
are in the CSV files.

Output: tables.tex, pairs_TCP/QBF/SeFDU.pdf (heat maps of all pairs of setups), modes.csv,
algorithms.csv, hybrid.csv, pairwise.csv,
cpu_seconds.csv (the per-second CPU series) and runs.csv.
"""
import re
import sys
from itertools import combinations
from pathlib import Path

import dpkt
import numpy as np
import pandas as pd
import statsmodels.api as sm
from scipy import stats
from statsmodels.stats.multitest import multipletests
from statsmodels.tsa.stattools import acf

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
FRAGMENTED = list(SETUPS)[:8]
BASELINES = list(SETUPS)[8:]
FAMILIES = {                          # PQ signature -> its hybrids
    "FALCON512": ["P256_FALCON512", "RSA3072_FALCON512"],
    "FALCON1024": ["P521_FALCON1024"],
    "MLDSA44": ["P256_MLDSA44", "RSA3072_MLDSA44"],
}
MODES = {"TCP": "TCP", "QBF": "QBF", "RAW": "SeFDU"}      # file name -> paper name
PAIRS = [("RAW", "TCP"), ("RAW", "QBF"), ("QBF", "TCP")]
QUERIES = 200
ALPHA = 0.05


# ------------------------------------------------------------------ raw data
def one_file(folder, pattern):
    found = sorted(folder.glob(pattern))
    if len(found) != 1:
        raise SystemExit(f"{folder}: expected one file '{pattern}', found {len(found)}")
    return found[0]


def read_times(folder, mode):
    """Resolution times (ms) reported by dig, without the warm-up query."""
    path = one_file(folder, f"*-{mode}-*.csv")
    times = {}
    for line in path.read_text().splitlines():
        cell = [c.strip() for c in line.split(",")]
        if len(cell) < 5 or not re.fullmatch(r"test\d*\.example\.test\.?", cell[0]):
            continue
        if cell[3] != "NOERROR":
            raise SystemExit(f"{path}: {cell[0]} returned {cell[3]}")
        times[cell[0].rstrip(".")] = float(cell[4])
    if times.pop("test.example.test", None) is None:
        raise SystemExit(f"{path}: warm-up query not found")
    if len(times) != QUERIES:
        raise SystemExit(f"{path}: expected {QUERIES} measured queries, found {len(times)}")
    return np.array(list(times.values()))


def client_queries(path):
    """Arrival time of each measured client query in a resolver capture.

    A client query is an incoming (Linux cooked capture packet type 0) UDP
    datagram to port 53 with QR = 0 and QNAME testN.example.test.
    """
    arrivals = {}
    with path.open("rb") as f:
        reader = dpkt.pcap.Reader(f)
        if reader.datalink() != dpkt.pcap.DLT_LINUX_SLL2:
            raise SystemExit(f"{path}: not a Linux cooked v2 capture")
        for ts, buf in reader:
            frame = dpkt.sll2.SLL2(buf)
            ip = frame.data
            if frame.type != 0 or not isinstance(ip, dpkt.ip.IP) or not isinstance(ip.data, dpkt.udp.UDP):
                continue
            if ip.data.dport != 53:
                continue
            try:
                dns = dpkt.dns.DNS(ip.data.data)
            except (dpkt.UnpackError, IndexError):
                continue
            if dns.qr == dpkt.dns.DNS_Q and dns.qd:
                name = dns.qd[0].name.lower()
                if re.fullmatch(r"test\d+\.example\.test", name):
                    arrivals.setdefault(name, ts)
    if len(arrivals) != QUERIES:
        raise SystemExit(f"{path}: expected {QUERIES} client queries, found {len(arrivals)}")
    return np.array(sorted(arrivals.values()))


def read_cpu(folder, mode):
    """Per-second CPU time C (ms) and query count Q of a run."""
    path = one_file(folder, f"RES_{mode}_{folder.name}_*.stats")
    text = path.read_text()
    start = float(re.search(r"epoch ([\d.]+)\)", text)[1])
    ticks = int(re.search(r"Total CPU.*\((\d+) ticks", text)[1])
    rows = np.array([[float(v) for v in r] for r in
                     re.findall(r"^\s+([\d.]+)\s+([\d.]+)\s+([\d.]+)\s+\d+\s+\d+\s+\d+\s*$", text, re.M)])
    cpu = np.round((rows[:, 1] + rows[:, 2]) * 1000, 6)
    if round(cpu.sum() / 10) != ticks:
        raise SystemExit(f"{path}: the samples do not add up to the total")
    arrive = client_queries(one_file(folder, f"RES_{mode}_{folder.name}_*.pcap")) - start
    edges = np.concatenate([[0.0], rows[:, 0]])
    if arrive.min() < 0 or arrive.max() > edges[-1]:
        raise SystemExit(f"{path}: queries outside the monitored period")
    count = np.histogram(arrive, edges)[0]
    busy = np.flatnonzero((cpu > 0) | (count > 0))
    keep = slice(busy[0], busy[-1] + 1)   # idle seconds before and after the run
    return cpu[keep], count[keep]


# ------------------------------------------------------------ CPU statistics
def hac(cpu, count):
    """Ratio estimate of CPU per query, its HAC variance, n, lag and lag-1 autocorrelation."""
    n = len(cpu)
    r = cpu.sum() / count.sum()
    u = (cpu - r * count) / count.mean()
    lag = int(np.floor(4 * (n / 100) ** (2 / 9)))
    fit = sm.OLS(u, np.ones(n)).fit(cov_type="HAC", cov_kwds={"maxlags": lag, "use_correction": False})
    return dict(value=r, var=float(fit.cov_params()[0, 0]), n=n, lag=lag, acf1=float(acf(u, nlags=1)[1]))


def stratified(runs):
    """Mean of independent run estimates; n chosen so that degrees of freedom add up."""
    k = len(runs)
    return dict(value=np.mean([r["value"] for r in runs]), var=sum(r["var"] for r in runs) / k ** 2,
                n=sum(r["n"] for r in runs) - (k - 1))


def hac_pair(a, b):
    diff, se = a["value"] - b["value"], np.sqrt(a["var"] + b["var"])
    df = a["n"] + b["n"] - 2
    return dict(diff=diff, stat=diff / se, df=df, p=2 * stats.t.sf(abs(diff / se), df))


def hac_omnibus(groups):
    k = len(groups)
    m = np.array([g["value"] for g in groups])
    v = np.diag([g["var"] for g in groups])
    c = np.hstack([np.eye(k - 1), -np.ones((k - 1, 1))])
    q = c @ m
    f = q @ np.linalg.solve(c @ v @ c.T, q) / (k - 1)
    df2 = sum(g["n"] for g in groups) - k
    return dict(stat=f, df1=k - 1, df2=df2, p=stats.f.sf(f, k - 1, df2))


# ------------------------------------------------------------ RTT statistics
def mw_pair(a, b):
    res = stats.mannwhitneyu(a, b, alternative="two-sided", method="asymptotic")
    return dict(diff=float(np.median(np.subtract.outer(a, b))), stat=float(res.statistic),
                auc=float(res.statistic) / (len(a) * len(b)), p=float(res.pvalue))


def kw(groups):
    res = stats.kruskal(*groups)
    return dict(stat=float(res.statistic), df1=len(groups) - 1, p=float(res.pvalue))


def holm(rows, key="p", out="p_holm"):
    adjusted = multipletests([r[key] for r in rows], method="holm")[1]
    for row, a in zip(rows, adjusted):
        row[out] = float(a)


# ------------------------------------------------------------------ analyses
def analyse(rtt, cpu):
    pairwise, modes, algorithms, hybrid = [], [], [], []

    def pair(table, metric, group, a, b):
        r = mw_pair(rtt[a], rtt[b]) if metric == "RTT" else hac_pair(cpu[a], cpu[b])
        row = dict(table=table, metric=metric, group=group, first=label(a), second=label(b), **r)
        pairwise.append(row)
        return row

    # modes, per setup and pooled over the eight PQ/hybrid setups
    pooled_rtt = {m: np.concatenate([rtt[s, m] for s in FRAGMENTED]) for m in MODES}
    pooled_cpu = {m: stratified([cpu[s, m] for s in FRAGMENTED]) for m in MODES}
    for s in list(SETUPS) + ["POOLED"]:
        R = pooled_rtt if s == "POOLED" else {m: rtt[s, m] for m in MODES}
        C = pooled_cpu if s == "POOLED" else {m: cpu[s, m] for m in MODES}
        name = "PQ/hybrid (all eight)" if s == "POOLED" else SETUPS[s]
        for metric in ("RTT", "CPU"):
            omni = kw(list(R.values())) if metric == "RTT" else hac_omnibus(list(C.values()))
            row = dict(table="modes", metric=metric, setup=name, **omni, pairs={})
            for a, b in PAIRS:
                r = mw_pair(R[a], R[b]) if metric == "RTT" else hac_pair(C[a], C[b])
                r.update(table="modes", metric=metric, group=name, first=MODES[a], second=MODES[b])
                pairwise.append(r)
                row["pairs"][a, b] = r
            modes.append(row)

    # algorithms per mode: test of the eight PQ/hybrid setups, and all 55 pairs of the 11 setups
    for m in MODES:
        for metric in ("RTT", "CPU"):
            keys = [(s, m) for s in FRAGMENTED]
            omni = kw([rtt[k] for k in keys]) if metric == "RTT" else hac_omnibus([cpu[k] for k in keys])
            rows = [pair("algorithms", metric, MODES[m], a, b) for a, b in combinations([(s, m) for s in SETUPS], 2)]
            algorithms.append(dict(table="algorithms", metric=metric, mode=MODES[m], **omni, pairs=rows))

    # hybrid against PQ, per family and mode
    for pq, hybrids in FAMILIES.items():
        for m in MODES:
            keys = [(s, m) for s in [pq] + hybrids]
            for metric in ("RTT", "CPU"):
                omni = kw([rtt[k] for k in keys]) if metric == "RTT" else hac_omnibus([cpu[k] for k in keys])
                rows = [pair("hybrid", metric, f"{SETUPS[pq]}, {MODES[m]}", b, a) for a, b in combinations(keys, 2)]
                hybrid.append(dict(table="hybrid", metric=metric, family=SETUPS[pq], mode=MODES[m], **omni, pairs=rows))

    # Holm per table, metric and kind of test
    for name, rows in (("modes", modes), ("algorithms", algorithms), ("hybrid", hybrid)):
        for metric in ("RTT", "CPU"):
            holm([r for r in rows if r["metric"] == metric])
            holm([p for p in pairwise if p["table"] == name and p["metric"] == metric])
    return modes, algorithms, hybrid, pairwise


def label(key):
    return f"{SETUPS[key[0]]} {MODES[key[1]]}"


# --------------------------------------------------------------------- LaTeX
def num(v, d):
    t = f"{abs(v):.{d}f}"
    return ("$-$" if v < 0 and float(t) != 0 else "") + t


def pv(p):
    return r"$<$0.001" if p < 0.001 else f"{p:.3f}"


def esc(t):
    return t.replace("_", r"\_")


def table(caption, lab, spec, body, sep=3):
    return "\n".join([r"\begin{table}[htbp]", r"\centering", rf"\caption{{{caption}}}", rf"\label{{{lab}}}",
                      r"\scriptsize", rf"\setlength{{\tabcolsep}}{{{sep}pt}}", rf"\begin{{tabular}}{{@{{}}{spec}@{{}}}}",
                      r"\toprule", *body, r"\bottomrule", r"\end{tabular}", r"\end{table}", ""])


PANELS = r"\cmidrule(lr){2-%d}\cmidrule(l){%d-%d}"


def modes_table(modes):
    cols = ["All", "S$-$T", "S$-$Q", "Q$-$T"]
    body = [r" & \multicolumn{4}{c}{RTT} & \multicolumn{4}{c}{CPU} \\", PANELS % (5, 6, 9),
            "Setup & " + " & ".join(cols + cols) + r" \\", r"\midrule"]
    rows = {(r["metric"], r["setup"]): r for r in modes}
    for setup in dict.fromkeys(r["setup"] for r in modes):
        if setup in ("P256", "PQ/hybrid (all eight)"):
            body.append(r"\addlinespace[2pt]")
        cells = []
        for metric in ("RTT", "CPU"):
            r = rows[metric, setup]
            cells += [pv(r["p_holm"])] + [pv(r["pairs"][k]["p_holm"]) for k in PAIRS]
        body.append(f"{esc(setup)} & " + " & ".join(cells) + r" \\")
    return table(r"$p$-values for the comparison of the modes (S: SeFDU, T: TCP, Q: QBF). All: Kruskal--Wallis"
                 r" (RTT) or HAC Wald test (CPU) of equal modes; pairs: Mann--Whitney (RTT) or HAC $t$-test (CPU)."
                 r" Holm-corrected per metric, separately for the tests of all modes and for the pairs."
                 r" PQ/hybrid (all eight): the eight PQ and hybrid setups taken together.",
                 "tab:stat-modes", "l*{8}{r}", body, 4)


def algorithms_table(algorithms, rtt, cpu):
    body = [r" & \multicolumn{3}{c}{Median RTT (ms)} & \multicolumn{3}{c}{CPU time per query (ms)} \\",
            PANELS % (4, 5, 7), "Setup & " + " & ".join(list(MODES.values()) * 2) + r" \\", r"\midrule"]
    for s in SETUPS:
        if s == "ECDSAP256SHA256":
            body.append(r"\addlinespace[2pt]")
        cells = [num(np.median(rtt[s, m]), 1) for m in MODES] + [num(cpu[s, m]["value"], 2) for m in MODES]
        body.append(f"{esc(SETUPS[s])} & " + " & ".join(cells) + r" \\")
    within = {(r["metric"], r["mode"]): r for r in algorithms}
    body += [r"\midrule", r"$p$ (PQ/hybrid setups equal) & " + " & ".join(
        pv(within[metric, v]["p_holm"]) for metric in ("RTT", "CPU") for v in MODES.values()) + r" \\"]
    return table(r"Median RTT and CPU time per query of the setups per mode. $p$: test that the eight PQ and hybrid"
                 r" setups are equal (Kruskal--Wallis for RTT, HAC Wald test for CPU; Holm-corrected over the modes)."
                 r" Figure~\ref{fig:pairs} compares every pair of setups.",
                 "tab:stat-algorithms", "l*{6}{r}", body, 4)


def hybrid_table(hybrid):
    modes = list(MODES.values())
    body = [r" & \multicolumn{3}{c}{RTT} & \multicolumn{3}{c}{CPU} \\", PANELS % (4, 5, 7),
            "Comparison & " + " & ".join(modes * 2) + r" \\"]
    rows = {(r["metric"], r["family"], r["mode"]): r for r in hybrid}
    for fam in dict.fromkeys(r["family"] for r in hybrid):
        body.append(r"\midrule")
        first = rows["RTT", fam, modes[0]]
        if first["df1"] > 1:
            body.append(rf"{esc(fam)} family, all & " + " & ".join(
                pv(rows[metric, fam, m]["p_holm"]) for metric in ("RTT", "CPU") for m in modes) + r" \\")
        for i, pair in enumerate(first["pairs"]):
            a, b = (pair[k].rsplit(" ", 1)[0] for k in ("first", "second"))
            body.append(rf"\enspace {esc(a)} vs {esc(b)} & " + " & ".join(
                pv(rows[metric, fam, m]["pairs"][i]["p_holm"]) for metric in ("RTT", "CPU") for m in modes) + r" \\")
    return table(r"$p$-values for hybrid against PQ-only signatures, per mode. All: Kruskal--Wallis (RTT) or HAC"
                 r" Wald test (CPU) of equal setups within a family; pairs: Mann--Whitney (RTT) or HAC $t$-test (CPU)."
                 r" Holm-corrected per metric, separately for the tests of all setups and for the pairs.",
                 "tab:stat-hybrid", "l*{6}{r}", body, 2.5)


# ------------------------------------------------------------------ heat maps
P_LEVELS = [(0.001, "#08306B", "$p<0.001$"), (0.01, "#2171B5", "$p<0.01$"), (0.05, "#9ECAE1", "$p<0.05$"),
            (np.inf, "#FFFFFF", "n.s.")]


def heat_maps(pairwise, out, fmt):
    """One heat map per mode: all pairs of the 11 setups.

    Below the diagonal: RTT (Mann-Whitney); above: CPU time per query (HAC t-test).
    Cells show the Holm-corrected p-value, as in pairwise.csv, also as shading.
    """
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.patches import Patch
    plt.rcParams.update({"font.family": "serif", "font.serif": ["STIXGeneral", "DejaVu Serif"],
                         "mathtext.fontset": "stix", "font.size": 8, "pdf.fonttype": 42, "svg.fonttype": "none"})
    names = list(SETUPS.values())
    k = len(names)
    files = []
    for mode in MODES.values():
        fig, ax = plt.subplots(figsize=(4.8, 4.75), layout="constrained")
        colour = np.full((k, k, 3), 0.85)
        for r in (p for p in pairwise if p["table"] == "algorithms" and p["group"] == mode):
            i, j = names.index(r["first"].rsplit(" ", 1)[0]), names.index(r["second"].rsplit(" ", 1)[0])
            level = next(n for n, lv in enumerate(P_LEVELS) if r["p_holm"] < lv[0])
            row, col = (j, i) if r["metric"] == "RTT" else (i, j)
            colour[row, col] = matplotlib.colors.to_rgb(P_LEVELS[level][1])
            text = "<.001" if r["p_holm"] < 0.001 else f"{r['p_holm']:.3f}".removeprefix("0")
            ax.text(col, row, text, ha="center", va="center", fontsize=7,
                    color="white" if level < 2 else "black")
        ax.imshow(colour, interpolation="nearest")
        ax.set_xticks(range(k), names, rotation=50, ha="right", rotation_mode="anchor", fontsize=7)
        ax.set_yticks(range(k), names, fontsize=7)
        ax.set_xticks(np.arange(k + 1) - 0.5, minor=True)
        ax.set_yticks(np.arange(k + 1) - 0.5, minor=True)
        ax.grid(which="minor", color="0.75", lw=0.4)
        ax.tick_params(which="both", length=0)
        cut = len(FRAGMENTED) - 0.5
        ax.axhline(cut, color="black", lw=0.9)
        ax.axvline(cut, color="black", lw=0.9)
        ax.set_title(f"{mode}: $p$-values, below diagonal RTT, above diagonal CPU per query",
                     fontsize=8, loc="left")
        ax.legend(handles=[Patch(facecolor=c, edgecolor="0.5", lw=0.5, label=lab) for _, c, lab in P_LEVELS],
                  loc="upper center", bbox_to_anchor=(0.5, -0.27), ncol=4, frameon=False, fontsize=7,
                  handlelength=1.2, columnspacing=1.2)
        path = out / f"pairs_{mode}.{fmt}"
        fig.savefig(path, bbox_inches="tight", pad_inches=0.02)
        plt.close(fig)
        files.append(path)
    return files


# ----------------------------------------------------------------------- CSV
def write_csv(path, rows):
    frame = pd.DataFrame([{k: v for k, v in r.items() if k != "pairs"} for r in rows])
    frame.to_csv(path, index=False, float_format="%.6g")


def flatten_modes(modes):
    out = []
    for r in modes:
        row = {k: v for k, v in r.items() if k != "pairs"}
        for (a, b), q in r["pairs"].items():
            tag = f"{MODES[a]}-{MODES[b]}"
            row.update({f"{tag}_diff": q["diff"], f"{tag}_p": q["p"], f"{tag}_p_holm": q["p_holm"]})
        out.append(row)
    return out


def main():
    if len(sys.argv) not in (2, 3):
        raise SystemExit(__doc__)
    folder, out = Path(sys.argv[1]), Path(sys.argv[2] if len(sys.argv) == 3 else "tables")
    rtt, cpu, series = {}, {}, []
    for s in SETUPS:
        for m in MODES:
            rtt[s, m] = read_times(folder / s, m)
            c, q = read_cpu(folder / s, m)
            cpu[s, m] = dict(hac(c, q), cpu=c, count=q)
            series += [dict(setup=SETUPS[s], mode=MODES[m], second=i + 1, cpu_ms=float(a), queries=int(b))
                       for i, (a, b) in enumerate(zip(c, q))]
    modes, algorithms, hybrid, pairwise = analyse(rtt, cpu)

    out.mkdir(parents=True, exist_ok=True)
    write_csv(out / "modes.csv", flatten_modes(modes))
    write_csv(out / "algorithms.csv", algorithms)
    write_csv(out / "hybrid.csv", hybrid)
    write_csv(out / "pairwise.csv", pairwise)
    write_csv(out / "cpu_seconds.csv", series)
    write_csv(out / "runs.csv", [dict(
        setup=SETUPS[s], mode=MODES[m], rtt_median_ms=float(np.median(rtt[s, m])), rtt_mean_ms=float(rtt[s, m].mean()),
        rtt_lag1=float(np.corrcoef(rtt[s, m][:-1], rtt[s, m][1:])[0, 1]), cpu_ms_per_query=cpu[s, m]["value"],
        cpu_se=float(np.sqrt(cpu[s, m]["var"])), cpu_seconds=cpu[s, m]["n"], hac_lag=cpu[s, m]["lag"],
        cpu_lag1=cpu[s, m]["acf1"]) for s in SETUPS for m in MODES])
    import scipy, statsmodels
    versions = f"numpy {np.__version__}, scipy {scipy.__version__}, statsmodels {statsmodels.__version__}"
    (out / "tables.tex").write_text(f"% generated by sefdu_statistics.py ({versions}); needs booktabs\n" + modes_table(modes) + "\n"
                                    + algorithms_table(algorithms, rtt, cpu) + "\n" + hybrid_table(hybrid))

    heat_maps(pairwise, out, "pdf")
    acf = np.array([cpu[k]["acf1"] for k in cpu])
    n = np.array([cpu[k]["n"] for k in cpu])
    print(f"CPU series: {n.min()}-{n.max()} seconds per run, HAC lag {min(cpu[k]['lag'] for k in cpu)}-"
          f"{max(cpu[k]['lag'] for k in cpu)}; lag-1 autocorrelation median {np.median(acf):.2f},"
          f" range {acf.min():.2f} to {acf.max():.2f}, |r| > 2/sqrt(n) in {(np.abs(acf) > 2 / np.sqrt(n)).sum()} of 33")
    print(f"wrote tables.tex, 6 CSV files and pairs_<mode>.pdf to {out}")


if __name__ == "__main__":
    main()
