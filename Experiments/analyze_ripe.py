"""
Analyse and plot the DNS results written by experiment-ripe.py (or
get_ripe_results.py) and experiment-aws.py.

Input: a results CSV with one row per Atlas DNS result (json_normalize'd),
i.e. columns such as prb_id, result.rt, result.size, error.timeout, rcode, tc,
algorithm, strategy.

Output (in --outdir):
  summary.csv               per algorithm/location: outcome counts and RTT stats
  rtt_boxplot.png           RTT distribution per combination (NOERROR answers)
  rtt_cdf.png               RTT CDF per combination
  outcomes.png              share of NOERROR / other rcode / truncated / timeout / error
"""

import os
import argparse

import numpy as np
import pandas as pd
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

OUTCOME_COLORS = {
    "NOERROR": "#2a9d8f",
    "other rcode": "#e9c46a",
    "truncated": "#f4a261",
    "timeout": "#e76f51",
    "error": "#6c757d",
}


def _combination(*values):
    parts = [str(p) for p in values if isinstance(p, str) and p]
    return "-".join(parts) or "default"


def prepare(df):
    """Add 'combination' and 'outcome' columns."""
    df = df.copy()
    for col in ("algorithm", "strategy"):
        if col not in df.columns:
            df[col] = ""
        df[col] = df[col].fillna("").astype(str)
    # experiment-aws.py results also have a protocol (UDP/TCP/DoT/DoQ)
    protocol = df["protocol"].fillna("").astype(str) if "protocol" in df.columns else pd.Series("", index=df.index)
    df["combination"] = [_combination(a, l, p) for a, l, p in zip(df["algorithm"], df["strategy"], protocol)]

    rt = pd.to_numeric(df.get("result.rt"), errors="coerce") if "result.rt" in df else pd.Series(np.nan, index=df.index)
    df["rt"] = rt
    rcode = df["rcode"].astype("object") if "rcode" in df else pd.Series(None, index=df.index, dtype="object")
    tc = df["tc"].astype(str).str.lower().eq("true") if "tc" in df else pd.Series(False, index=df.index)
    timeout = df["error.timeout"].notna() if "error.timeout" in df else pd.Series(False, index=df.index)

    outcome = np.where(timeout, "timeout",
              np.where(rt.isna(), "error",
              np.where(tc, "truncated",
              np.where(rcode == "NOERROR", "NOERROR", "other rcode"))))
    df["outcome"] = outcome
    return df


def summarize(df):
    rows = []
    for combo, g in df.groupby("combination", sort=True):
        ok = g.loc[g["outcome"] == "NOERROR", "rt"].dropna()
        counts = g["outcome"].value_counts()
        row = {
            "combination": combo,
            "algorithm": g["algorithm"].iloc[0],
            "location": g["strategy"].iloc[0],
            "results": len(g),
            "probes": g["prb_id"].nunique() if "prb_id" in g else np.nan,
            "measurements": g["msm_id"].nunique() if "msm_id" in g else np.nan,
        }
        for name in OUTCOME_COLORS:
            row[name] = int(counts.get(name, 0))
        row["success_rate"] = round(row["NOERROR"] / len(g) * 100, 2) if len(g) else np.nan
        row.update({
            "rtt_mean_ms": round(ok.mean(), 2) if len(ok) else np.nan,
            "rtt_median_ms": round(ok.median(), 2) if len(ok) else np.nan,
            "rtt_std_ms": round(ok.std(), 2) if len(ok) > 1 else np.nan,
            "rtt_p95_ms": round(ok.quantile(0.95), 2) if len(ok) else np.nan,
        })
        if "result.size" in g:
            size = pd.to_numeric(g["result.size"], errors="coerce").dropna()
            row["size_mean_bytes"] = round(size.mean(), 1) if len(size) else np.nan
        rows.append(row)
    return pd.DataFrame(rows)


def plot_rtt_boxplot(df, combos, path):
    data = [df.loc[(df["combination"] == c) & (df["outcome"] == "NOERROR"), "rt"].dropna().values
            for c in combos]
    if not any(len(d) for d in data):
        print("No successful answers, skipping RTT boxplot")
        return
    fig, ax = plt.subplots(figsize=(max(6, 1.2 * len(combos) + 2), 5))
    ax.boxplot([d if len(d) else [np.nan] for d in data], showfliers=False)
    ax.set_xticks(range(1, len(combos) + 1))
    ax.set_xticklabels(["%s\n(n=%d)" % (c, len(d)) for c, d in zip(combos, data)],
                       rotation=30, ha="right")
    ax.set_ylabel("RTT (ms)")
    ax.set_title("DNS response time per combination (NOERROR answers, outliers hidden)")
    ax.grid(axis="y", alpha=0.3)
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)


def plot_rtt_cdf(df, combos, path):
    fig, ax = plt.subplots(figsize=(8, 5))
    plotted = False
    for c in combos:
        values = np.sort(df.loc[(df["combination"] == c) & (df["outcome"] == "NOERROR"), "rt"].dropna().values)
        if len(values) == 0:
            continue
        ax.plot(values, np.arange(1, len(values) + 1) / len(values), label=c, linewidth=1.8)
        plotted = True
    if not plotted:
        plt.close(fig)
        return
    ax.set_xlabel("RTT (ms)")
    ax.set_ylabel("Fraction of answers")
    ax.set_ylim(0, 1)
    ax.set_title("CDF of DNS response time (NOERROR answers)")
    ax.grid(alpha=0.3)
    ax.legend(fontsize="small")
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)


def plot_outcomes(summary, path):
    combos = summary["combination"].tolist()
    totals = summary["results"].replace(0, np.nan)
    fig, ax = plt.subplots(figsize=(max(6, 1.2 * len(combos) + 2), 5))
    bottom = np.zeros(len(combos))
    for name, color in OUTCOME_COLORS.items():
        share = (summary[name] / totals * 100).fillna(0).values
        if not share.any():
            continue
        ax.bar(combos, share, bottom=bottom, label=name, color=color)
        bottom += share
    ax.set_ylabel("Share of results (%)")
    ax.set_ylim(0, 100)
    ax.set_title("Query outcomes per combination")
    ax.legend(fontsize="small", loc="upper left", bbox_to_anchor=(1.01, 1))
    plt.setp(ax.get_xticklabels(), rotation=30, ha="right")
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)


def analyze(results, outdir):
    """Analyse a results dataframe or CSV path; returns the summary dataframe."""
    df = pd.read_csv(results, low_memory=False) if isinstance(results, (str, os.PathLike)) else results
    if df is None or len(df) == 0:
        print("No results to analyse")
        return None
    os.makedirs(outdir, exist_ok=True)
    df = prepare(df)
    summary = summarize(df)
    summary_path = os.path.join(outdir, "summary.csv")
    summary.to_csv(summary_path, index=False)
    with pd.option_context("display.max_columns", None, "display.width", 200):
        print(summary.to_string(index=False))
    combos = summary["combination"].tolist()
    plot_rtt_boxplot(df, combos, os.path.join(outdir, "rtt_boxplot.png"))
    plot_rtt_cdf(df, combos, os.path.join(outdir, "rtt_cdf.png"))
    plot_outcomes(summary, os.path.join(outdir, "outcomes.png"))
    print("Summary and plots written to %s" % outdir)
    return summary


def main():
    parser = argparse.ArgumentParser(description="Analyse and plot RIPE Atlas DNS results")
    parser.add_argument("results_csv", help="Results CSV written by experiment-ripe.py")
    parser.add_argument("--outdir", default="plots", help="Output directory (default: plots)")
    args = parser.parse_args()
    analyze(args.results_csv, args.outdir)


if __name__ == "__main__":
    main()
