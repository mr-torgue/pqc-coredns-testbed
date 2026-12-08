#!/usr/bin/env python3
"""
Analyse experiment directories and write a results CSV, a LaTeX table (.tex)
and a plain-text table (.txt).

Usage:
    python analyze.py [--dir DIR] [--collection auto|aws|ripe]
                      [--monitor auto|process|system|none] [--tz auto|+11:00|Australia/Sydney]
                      [--csv results.csv] KEYWORD

Every directory in --dir whose name starts with KEYWORD is analysed.

Data collection (--collection, auto-detected by default):
  aws   experiment.sh: one run per directory. Contains [base].json, [base].txt
        and [base].csv (with a "Query Time" column). One output row per directory.
  ripe  experiment-ripe.py: several RIPE Atlas measurements per directory.
        Contains measurements-[DIRNAME].csv (one row per measurement) and a
        results CSV per measurement ([label]-[algorithm]-[location]-[ts].csv,
        one row per Atlas result). One output row per measurement.

Server-side data lives in the resolver directory ("Res" or "Resolver") and
the nameserver directory ("NS" or "Nameserver"). Downloaded files may carry a
.resolver / .nameserver suffix (e.g. capture_x.pcap.resolver); both the plain
and the suffixed names are accepted.

Monitoring (--monitor, auto-detected by default; all directories must use the
same monitor):
  process  monitor-process.sh: proc.log (TIME CPU% RSS RX/s TX/s [PIDS]),
           memory is the RSS in MB.
  system   monitor-v2.sh: sar logs cpu*.log, mem*.log, net*.log, memory is
           %memused.
  none     no monitoring data.

For RIPE directories, one monitoring run covers all measurements, so the
samples are cut to the time window of each measurement (first to last Atlas
result). The monitor logs only contain the local wall-clock time of the
server; its UTC offset is detected by comparing the first monitor sample with
the creation time of the first measurement, or can be given with --tz.

CPU time (RIPE runs):
  cpu_seconds       CPU time used in the window: the sum over the samples of
                    CPU% / 100 x the time the sample covers (the difference to
                    the previous timestamp) x cores per 100% (1 for proc.log,
                    the number of CPUs from the sar header for sar -u)
  cpu_ms_per_query  cpu_seconds / Atlas results (queries sent) in the window, in ms
  baseline_cpu_usage
                    average CPU% of the samples outside every measurement of
                    the run (10 s margin), i.e. the idle load
  cpu_ms_per_query_excl_baseline
                    the same with the baseline CPU time of the window subtracted
  ns_*              the same for the nameserver (still per client query)
  With sar (system mode) the CPU is the whole machine, not only coredns.

Next to the per-measurement CSV, [csv]_per_algorithm.csv (+ .tex/.txt) holds
one row per algorithm/location of a RIPE run: the results of all its
measurements pooled, and the monitor samples of the union of their windows
(one-off mode creates one measurement per iteration; recurring mode one per
algorithm, so there both files have the same numbers).
"""

import argparse
import csv
import glob
import json
import math
import os
import re
import statistics
import struct
import sys
from collections import defaultdict
from datetime import datetime, timezone

RES_DIR_NAMES = ("Res", "Resolver")
NS_DIR_NAMES = ("NS", "Nameserver")
COLLECTIONS = ("aws", "ripe")
MONITORS = ("process", "system", "none")

# columns of the original analyze.py output (kept first and in this order)
BASE_FIELDS = [
    'directory', 'count', 'nodnssec', 'domain', 'algorithm', 'client', 'label',
    'client_rtt_avg', 'client_rtt_std_dev', 'res_rtt_avg', 'res_rtt_std_dev',
    'avg_cpu_usage', 'top5_avg_cpu_usage', 'avg_mem_usage', 'top5_avg_mem_usage',
    'net_rx', 'net_tx',
]
# additional statistics
EXTRA_FIELDS = [
    'collection', 'monitor', 'measurement_id', 'location', 'probes',
    'results', 'noerror', 'truncated', 'timeouts', 'other_rcode', 'errors', 'success_rate',
    'client_rtt_median', 'client_rtt_p95', 'client_rtt_min', 'client_rtt_max', 'response_size_avg',
    'res_rtt_median', 'res_rtt_p95', 'res_queries',
    'ns_rtt_avg', 'ns_rtt_std_dev', 'ns_rtt_median', 'ns_queries',
    'max_cpu_usage', 'max_mem_usage', 'mem_unit', 'monitor_samples',
    'ns_avg_cpu_usage', 'ns_top5_avg_cpu_usage', 'ns_avg_mem_usage', 'ns_net_rx', 'ns_net_tx',
    'pcap_packets', 'pcap_kbytes',
    'window_start', 'window_end',
    'measurements', 'window_seconds', 'cpu_seconds', 'cpu_ms_per_query',
    'baseline_cpu_usage', 'baseline_samples', 'cpu_ms_per_query_excl_baseline', 'cpu_gaps',
    'ns_cpu_seconds', 'ns_cpu_ms_per_query', 'ns_baseline_cpu_usage',
    'ns_cpu_ms_per_query_excl_baseline',
]
FIELDS = BASE_FIELDS + EXTRA_FIELDS
NA = 'N/A'


def warn(msg):
    print(f"Warning: {msg}")


def error(msg):
    print(f"Error: {msg}")


# ---------------------------------------------------------------------------
# generic helpers
# ---------------------------------------------------------------------------

def find_subdir(directory, names):
    """Return the subdirectory matching one of `names` (case-insensitive)."""
    try:
        entries = [e for e in os.listdir(directory) if os.path.isdir(os.path.join(directory, e))]
    except OSError:
        return None
    lower = {e.lower(): e for e in entries}
    found = [lower[n.lower()] for n in names if n.lower() in lower]
    if len(found) > 1:
        warn(f"{directory} contains {', '.join(found)}; using {found[0]}")
    return os.path.join(directory, found[0]) if found else None


def find_data_files(directory, pattern):
    """Files matching `pattern`, with or without a .resolver/.nameserver
    (or any other) suffix, e.g. proc.log and proc.log.resolver."""
    if not directory:
        return []
    files = set(glob.glob(os.path.join(directory, pattern)))
    files |= set(glob.glob(os.path.join(directory, pattern + ".*")))
    return sorted(f for f in files if os.path.isfile(f))


def one_data_file(directory, pattern, what):
    files = find_data_files(directory, pattern)
    if not files:
        return None
    if len(files) > 1:
        error(f"Expected exactly one {what} file in {directory}, found {len(files)}: "
              f"{', '.join(os.path.basename(f) for f in files)}")
        return None
    return files[0]


def to_float(value):
    try:
        v = float(value)
    except (TypeError, ValueError):
        return None
    return v if math.isfinite(v) else None


def is_true(value):
    return str(value).strip().lower() in ("true", "1", "yes")


def percentile(sorted_values, p):
    """Linear interpolation between closest ranks (same as numpy's default)."""
    if not sorted_values:
        return None
    k = (len(sorted_values) - 1) * p / 100.0
    lo, hi = math.floor(k), math.ceil(k)
    return sorted_values[lo] + (sorted_values[hi] - sorted_values[lo]) * (k - lo)


def describe(values):
    """Summary statistics of a list of numbers, or None if it is empty."""
    if not values:
        return None
    s = sorted(values)
    return {
        "count": len(s),
        "mean": statistics.mean(s),
        "std": statistics.stdev(s) if len(s) > 1 else 0.0,
        "median": statistics.median(s),
        "p95": percentile(s, 95),
        "min": s[0],
        "max": s[-1],
    }


def r2(value):
    return round(value, 2) if isinstance(value, (int, float)) and value is not None else NA


def fmt_epoch(epoch):
    if epoch is None:
        return NA
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


# ---------------------------------------------------------------------------
# wall-clock handling of monitor logs
# ---------------------------------------------------------------------------

def parse_clock(tokens):
    """Parse 'HH:MM:SS' (optionally followed by AM/PM, as sar prints in some
    locales). Returns (seconds of day, number of tokens used) or None."""
    if not tokens:
        return None
    m = re.match(r"^(\d{1,2}):(\d{2}):(\d{2})$", tokens[0])
    if not m:
        return None
    h, mi, s = int(m.group(1)), int(m.group(2)), int(m.group(3))
    used = 1
    if len(tokens) > 1 and tokens[1].upper() in ("AM", "PM"):
        ampm = tokens[1].upper()
        h = h % 12 + (12 if ampm == "PM" else 0)
        used = 2
    return h * 3600 + mi * 60 + s, used


class Clock:
    """Turn time-of-day values into monotonic seconds, handling midnight."""

    def __init__(self):
        self.prev = None
        self.day = 0

    def __call__(self, sod):
        if self.prev is not None and sod < self.prev - 43200:
            self.day += 1
        self.prev = sod
        return sod + self.day * 86400


def parse_tz(tz, anchor_epoch):
    """UTC offset in seconds for 'UTC', '+11', '+11:00', '-0530' or an IANA name."""
    if tz.upper() in ("UTC", "Z", "GMT"):
        return 0
    m = re.match(r"^([+-])(\d{1,2}):?(\d{2})?$", tz)
    if m:
        sign = 1 if m.group(1) == "+" else -1
        return sign * (int(m.group(2)) * 3600 + int(m.group(3) or 0) * 60)
    from zoneinfo import ZoneInfo  # python >= 3.9
    when = datetime.fromtimestamp(anchor_epoch, timezone.utc)
    return int(ZoneInfo(tz).utcoffset(when.replace(tzinfo=None)).total_seconds())


def fmt_offset(offset):
    sign = "+" if offset >= 0 else "-"
    offset = abs(offset)
    return f"UTC{sign}{offset // 3600:02d}:{offset % 3600 // 60:02d}"


def align_monitor(monitor, anchor_epoch, tz, node):
    """Attach a function mapping a UTC epoch onto the monitor's time axis.

    anchor_epoch: creation time of the first measurement; the monitor is
    started just before it, which is used to detect the UTC offset."""
    first = monitor["first"]
    if tz == "auto":
        diff = first - anchor_epoch % 86400
        diff = (diff + 43200) % 86400 - 43200
        offset = int(round(diff / 900.0)) * 900
        if abs(diff - offset) > 300:
            warn(f"{node} monitoring started {abs(diff - offset):.0f}s away from the first "
                 f"measurement; the detected time zone ({fmt_offset(offset)}) may be wrong, "
                 f"use --tz")
        how = "auto-detected"
    else:
        offset = parse_tz(tz, anchor_epoch)
        how = "--tz"
    local_anchor = anchor_epoch + offset
    base = local_anchor // 86400 * 86400
    day0 = min((base + k * 86400 for k in (-1, 0, 1)),
               key=lambda d: abs(d + first - local_anchor))
    monitor["to_local"] = lambda epoch: epoch + offset - day0
    monitor["start_epoch"] = day0 - offset + first
    monitor["end_epoch"] = day0 - offset + monitor["last"]
    print(f"  {node} monitor clock: {fmt_offset(offset)} ({how}), samples "
          f"{fmt_epoch(monitor['start_epoch'])} -> {fmt_epoch(monitor['end_epoch'])}")


# ---------------------------------------------------------------------------
# monitoring data
# ---------------------------------------------------------------------------

def detect_monitor(node_dir):
    """'process', 'system', 'none' or 'ambiguous' for a Res/NS directory."""
    has_proc = bool(find_data_files(node_dir, "proc.log"))
    has_sar = any(find_data_files(node_dir, p) for p in ("cpu*.log", "mem*.log", "net*.log"))
    if has_proc and has_sar:
        return "ambiguous"
    return "process" if has_proc else "system" if has_sar else "none"


def _new_monitor(source, mem_unit, cpu_scale):
    """cpu_scale: number of cores that 100% CPU stands for (1 for proc.log,
    whose CPU% is relative to one core; the number of CPUs for sar -u, whose
    %idle is averaged over all CPUs), or None if unknown."""
    return {"series": {"cpu": [], "mem": [], "rx": [], "tx": []},
            "averages": {}, "source": source, "mem_unit": mem_unit, "cpu_scale": cpu_scale}


def sample_durations(times):
    """Seconds covered by each sample.

    Every sample of monitor-process.sh and sar is the average over the time
    since the previous sample and is stamped at the end of that period, so a
    sample covers (previous timestamp, timestamp]. The timestamps only have a
    resolution of one second and the sampling loop of monitor-process.sh takes
    a bit longer than its interval, so consecutive differences are e.g. 1, 1,
    2, 1 s; summed they telescope to the real elapsed time, which is why the
    differences are used rather than the nominal interval. A difference of more
    than 2 steps + 1 s means samples are missing (a restart of coredns or of the
    monitor): such a sample is counted as one step and flagged. Returns
    (durations, step, gap flags)."""
    diffs = [b - a for a, b in zip(times, times[1:]) if b > a]
    if not diffs:
        return [None] * len(times), None, [False] * len(times)
    step = statistics.median(diffs)
    durations, gaps = [step], [False]
    for a, b in zip(times, times[1:]):
        d = b - a
        gap = d <= 0 or d > 2 * step + 1
        durations.append(step if gap else d)
        gaps.append(gap)
    return durations, step, gaps


def _finish_monitor(monitor):
    times = [t for series in monitor["series"].values() for t, _ in series]
    if not times:
        return None
    monitor["first"], monitor["last"] = min(times), max(times)
    monitor["durations"] = {}
    for metric, series in monitor["series"].items():
        durations, step, gaps = sample_durations([t for t, _ in series])
        monitor["durations"][metric] = durations
        if metric == "cpu":
            monitor["step"], monitor["gaps"] = step, gaps
            if any(gaps):
                warn(f"{sum(gaps)} gap(s) in the {monitor['source']} CPU samples (missing "
                     f"samples, e.g. coredns or the monitor restarted); each is counted as "
                     f"one {step:g}s sample")
    return monitor


def load_proc_log(node_dir):
    """Parse proc.log written by monitor-process.sh.

    Lines look like:  16:28:21   0.01%    59.30MB      17.90kB/s      21.75kB/s  1229652
    (TIME CPU% RSS RX/s TX/s PIDS), sampled every --monitor-interval seconds."""
    path = one_data_file(node_dir, "proc.log", "proc.log")
    if path is None:
        return None
    monitor = _new_monitor("proc.log (per-process)", "MB", 1)
    clock = Clock()
    with open(path, 'r') as file:
        for line in file:
            parts = line.split()
            if len(parts) < 5 or parts[0] == "TIME":
                continue
            parsed = parse_clock(parts[:1])
            if parsed is None:
                continue
            try:
                values = {
                    "cpu": float(parts[1].rstrip('%')),
                    "mem": float(parts[2].replace('MB', '')),
                    "rx": float(parts[3].replace('kB/s', '')),
                    "tx": float(parts[4].replace('kB/s', '')),
                }
            except ValueError:
                continue
            t = clock(parsed[0])
            for metric, value in values.items():
                monitor["series"][metric].append((t, value))
    return _finish_monitor(monitor)


SAR_NCPU_RE = re.compile(r"\((\d+) CPU\)")


def parse_sar(path, wanted, monitor):
    """Parse a sar text report into monitor["series"] / monitor["averages"].

    wanted: {metric: (column name, transform)}. Columns are looked up by name in
    the last header line, so 12h (AM/PM) timestamps and other sar versions work.
    """
    header = None
    clock = Clock()
    with open(path, 'r') as file:
        for line in file:
            parts = line.split()
            if not parts:
                continue
            ncpu = SAR_NCPU_RE.search(line)
            if ncpu and parts[0] == "Linux":
                monitor["ncpu"] = int(ncpu.group(1))
                continue
            is_avg = parts[0] == "Average:"
            if is_avg:
                cols, t = parts[1:], None
            else:
                parsed = parse_clock(parts)
                if parsed is None:
                    continue  # "Linux ..." banner
                cols = parts[parsed[1]:]
            if any(c.startswith('%') or c in ("IFACE", "CPU", "kbmemfree") for c in cols) \
                    and all(to_float(c) is None for c in cols):
                header = cols
                continue
            if header is None or len(cols) != len(header):
                continue  # e.g. LINUX RESTART
            row = dict(zip(header, cols))
            if not is_avg:
                t = clock(parsed[0])
            for metric, (column, transform) in wanted.items():
                value = to_float(row.get(column))
                if value is None:
                    continue
                if is_avg:
                    monitor["averages"].setdefault(metric, transform(value))
                else:
                    monitor["series"][metric].append((t, transform(value)))


def load_sar_logs(node_dir):
    """Parse the sar cpu/mem/net logs written by monitor-v2.sh.

    CPU% = 100 - %idle (sar's %user is ~0 for a mostly idle resolver),
    memory = %memused, network = rxkB/s and txkB/s."""
    monitor = _new_monitor("sar (system-wide)", "%", None)
    specs = [
        ("cpu*.log", "CPU", {"cpu": ("%idle", lambda v: 100.0 - v)}),
        ("mem*.log", "memory", {"mem": ("%memused", lambda v: v)}),
        ("net*.log", "network", {"rx": ("rxkB/s", lambda v: v), "tx": ("txkB/s", lambda v: v)}),
    ]
    for pattern, what, wanted in specs:
        path = one_data_file(node_dir, pattern, f"{what} log")
        if path is None:
            continue
        try:
            parse_sar(path, wanted, monitor)
        except Exception as e:
            error(f"reading {what} log file {path}: {e}")
        if not any(monitor["series"][m] for m in wanted):
            error(f"No {what} values found in {path}.")
        if what == "CPU":
            # sar -u: 100 - %idle is relative to all CPUs together
            monitor["cpu_scale"] = monitor.pop("ncpu", None)
            if monitor["cpu_scale"] is None:
                warn(f"number of CPUs not found in the header of {path}; CPU seconds "
                     f"and CPU time per query cannot be calculated")
    return _finish_monitor(monitor)


def load_monitor(node_dir, mode, label):
    if node_dir is None or mode == "none":
        return None
    if label == "nameserver" and detect_monitor(node_dir) == "none":
        return None  # nameserver not monitored
    monitor = load_proc_log(node_dir) if mode == "process" else load_sar_logs(node_dir)
    if monitor is None:
        warn(f"no {mode} monitoring data found in {node_dir}")
    return monitor


def local_windows(monitor, windows):
    """UTC (start, end) windows on the monitor's time axis, or None if the
    monitor is not aligned."""
    to_local = monitor.get("to_local")
    if to_local is None:
        return None
    return [(to_local(a), to_local(b)) for a, b in windows]


def in_windows(t, windows):
    return any(a <= t <= b for a, b in windows)


def summarize_monitor(monitor, window=None, windows=None, exclude=False):
    """avg/top5/max per metric, optionally only for samples inside `window`
    (start, end) or inside any of `windows` (a list), in UTC epoch seconds; a
    sample inside several windows is counted once. With exclude=True only the
    samples outside all windows are used. Without windows, sar's own Average
    line is used for the average (as before).

    For CPU also the CPU time used ("cpu_seconds" = sum of CPU% / 100 x the
    duration of the sample x cpu_scale) and the time covered by the samples."""
    if monitor is None:
        return {}
    if window is not None:
        windows = [window]
    local = None
    if windows is not None:
        local = local_windows(monitor, windows)
        if local is None:
            return {}
    out = {}
    for metric, series in monitor["series"].items():
        durations = monitor.get("durations", {}).get(metric) or [None] * len(series)
        gaps = monitor["gaps"] if metric == "cpu" else [False] * len(series)
        picked = [(v, d, g) for (t, v), d, g in zip(series, durations, gaps)
                  if local is None or in_windows(t, local) != exclude]
        if not picked:
            continue
        values = [v for v, _, _ in picked]
        avg = monitor["averages"][metric] if local is None and metric in monitor["averages"] \
            else statistics.mean(values)
        top = sorted(values, reverse=True)
        out[metric] = {
            "avg": avg,
            "top5": statistics.mean(top[:5]) if len(top) >= 5 else avg,
            "max": top[0],
            "samples": len(values),
        }
        if metric == "cpu" and all(d is not None for _, d, _ in picked):
            out[metric]["covered"] = sum(d for _, d, _ in picked)
            out[metric]["gaps"] = sum(1 for _, _, g in picked if g)
            scale = monitor.get("cpu_scale")
            if scale:
                out[metric]["cpu_seconds"] = sum(v / 100.0 * d for v, d, _ in picked) * scale
    return out


# ---------------------------------------------------------------------------
# coredns query log and pcap
# ---------------------------------------------------------------------------

DURATION_RE = re.compile(r"(\d+(?:\.\d+)?)s\s*$")
TC_RE = re.compile(r'NOERROR.*\btc\b')  # truncated answers
QNAME_RE = re.compile(r'"\S+ IN (\S+) ')


def load_coredns_log(node_dir):
    """[(qname, duration in ms)] from coredns.txt (truncated answers skipped)."""
    path = one_data_file(node_dir, "coredns.txt", "coredns.txt")
    if path is None:
        return None
    entries = []
    with open(path, 'r', errors='replace') as file:
        for line in file:
            if TC_RE.search(line):
                continue
            m = DURATION_RE.search(line.strip())
            if not m:
                continue
            q = QNAME_RE.search(line)
            qname = q.group(1).lower().rstrip('.') if q else ""
            entries.append((qname, float(m.group(1)) * 1000))
    return entries


def coredns_stats(entries, domain=None):
    """RTT statistics of the coredns log.

    Without a domain (AWS): all queries, the first (warm-up) query dropped.
    With a domain (RIPE): only queries for that zone, the warm-up query
    (test.<domain>) of experiment-ripe.py excluded."""
    if not entries:
        return None
    if domain:
        domain = domain.lower().rstrip('.')
        values = [ms for q, ms in entries
                  if (q == domain or q.endswith('.' + domain)) and q != "test." + domain]
    else:
        values = [ms for _, ms in entries]
        if len(values) <= 2:
            return None
        values = values[1:]
    return describe(values)


def load_pcap(node_dir):
    """[(epoch, wire length)] of every packet in the capture (classic pcap)."""
    path = one_data_file(node_dir, "*.pcap", "pcap")
    if path is None:
        return None
    packets = []
    with open(path, 'rb') as f:
        magic = f.read(24)[:4]
        formats = {b'\xd4\xc3\xb2\xa1': ('<', 1e6), b'\x4d\x3c\xb2\xa1': ('<', 1e9),
                   b'\xa1\xb2\xc3\xd4': ('>', 1e6), b'\xa1\xb2\x3c\x4d': ('>', 1e9)}
        if magic not in formats:
            warn(f"{path} is not a classic pcap file (pcapng?), skipping")
            return None
        endian, frac = formats[magic]
        record = struct.Struct(endian + 'IIII')
        while True:
            header = f.read(16)
            if len(header) < 16:
                break
            sec, sub, incl, orig = record.unpack(header)
            f.seek(incl, 1)
            packets.append((sec + sub / frac, orig))
    return packets


def pcap_stats(packets, window=None, windows=None):
    if packets is None:
        return None
    if window is not None:
        windows = [window]
    sel = [n for t, n in packets if windows is None or in_windows(t, windows)]
    return {"packets": len(sel), "kbytes": sum(sel) / 1024.0}


# ---------------------------------------------------------------------------
# server side (resolver / nameserver)
# ---------------------------------------------------------------------------

def load_node(directory, names, mode, label):
    node_dir = find_subdir(directory, names)
    if node_dir is None:
        return None
    return {
        "dir": node_dir,
        "label": label,
        "monitor": load_monitor(node_dir, mode, label),
        "coredns": load_coredns_log(node_dir),
        "pcap": load_pcap(node_dir) if label == "resolver" else None,
    }


def cpu_cost(monitor, windows, queries, baseline_windows, prefix=""):
    """CPU time used in `windows` and per query, plus the baseline CPU usage
    (samples outside `baseline_windows`, i.e. outside every measurement of the
    run) and the CPU time per query with that baseline subtracted."""
    row = {}
    if monitor is None or not windows:
        return row
    mon = summarize_monitor(monitor, windows=windows).get("cpu")
    if not mon:
        return row
    row[prefix + "cpu_gaps"] = mon.get("gaps", NA)
    cpu_s = mon.get("cpu_seconds")
    if cpu_s is None:
        return row
    row[prefix + "cpu_seconds"] = round(cpu_s, 3)
    if queries:
        row[prefix + "cpu_ms_per_query"] = round(cpu_s * 1000.0 / queries, 4)
    base = summarize_monitor(monitor, windows=baseline_windows, exclude=True).get("cpu")
    if base:
        row[prefix + "baseline_cpu_usage"] = round(base["avg"], 3)
        row[prefix + "baseline_samples"] = base["samples"]
        if queries:
            idle_s = base["avg"] / 100.0 * mon["covered"] * monitor["cpu_scale"]
            row[prefix + "cpu_ms_per_query_excl_baseline"] = round((cpu_s - idle_s) * 1000.0 / queries, 4)
    return row


def server_stats(res, ns, window=None, domain=None, windows=None):
    """Monitoring, coredns and pcap statistics as output columns.
    `windows` (a list of (start, end)) can be given instead of one `window`."""
    if window is not None:
        windows = [window]
    row = {}
    if res is not None:
        rtt = coredns_stats(res["coredns"], domain)
        if rtt:
            row.update(res_rtt_avg=r2(rtt["mean"]), res_rtt_std_dev=r2(rtt["std"]),
                       res_rtt_median=r2(rtt["median"]), res_rtt_p95=r2(rtt["p95"]),
                       res_queries=rtt["count"])
        mon = summarize_monitor(res["monitor"], windows=windows)
        if res["monitor"] is not None and windows is not None and not mon:
            warn(f"no resolver monitoring samples between {fmt_epoch(windows[0][0])} "
                 f"and {fmt_epoch(windows[-1][1])}")
        if "cpu" in mon:
            row.update(avg_cpu_usage=r2(mon["cpu"]["avg"]), top5_avg_cpu_usage=r2(mon["cpu"]["top5"]),
                       max_cpu_usage=r2(mon["cpu"]["max"]), monitor_samples=mon["cpu"]["samples"])
        if "mem" in mon:
            row.update(avg_mem_usage=r2(mon["mem"]["avg"]), top5_avg_mem_usage=r2(mon["mem"]["top5"]),
                       max_mem_usage=r2(mon["mem"]["max"]))
        if res["monitor"] is not None:
            row["mem_unit"] = res["monitor"]["mem_unit"]
        if "rx" in mon and "tx" in mon:
            row.update(net_rx=r2(mon["rx"]["avg"]), net_tx=r2(mon["tx"]["avg"]))
        pcap = pcap_stats(res["pcap"], windows=windows)
        if pcap is not None:
            row.update(pcap_packets=pcap["packets"], pcap_kbytes=r2(pcap["kbytes"]))
    if ns is not None:
        rtt = coredns_stats(ns["coredns"], domain)
        if rtt:
            row.update(ns_rtt_avg=r2(rtt["mean"]), ns_rtt_std_dev=r2(rtt["std"]),
                       ns_rtt_median=r2(rtt["median"]), ns_queries=rtt["count"])
        mon = summarize_monitor(ns["monitor"], windows=windows)
        if "cpu" in mon:
            row.update(ns_avg_cpu_usage=r2(mon["cpu"]["avg"]), ns_top5_avg_cpu_usage=r2(mon["cpu"]["top5"]))
        if "mem" in mon:
            row["ns_avg_mem_usage"] = r2(mon["mem"]["avg"])
        if "rx" in mon and "tx" in mon:
            row.update(ns_net_rx=r2(mon["rx"]["avg"]), ns_net_tx=r2(mon["tx"]["avg"]))
    return row


# ---------------------------------------------------------------------------
# collection detection
# ---------------------------------------------------------------------------

def experiment_jsons(directory):
    """JSON files describing the run (not the downloaded config.*.json)."""
    return sorted(f for f in glob.glob(os.path.join(directory, "*.json"))
                  if not os.path.basename(f).startswith("config"))


def detect_collection(directory):
    """'ripe', 'aws' or 'unknown'."""
    if glob.glob(os.path.join(directory, "measurements-*.csv")):
        return "ripe"
    for path in experiment_jsons(directory):
        try:
            with open(path) as f:
                data = json.load(f)
        except Exception:
            continue
        if isinstance(data, dict) and "measurements" in data:
            return "ripe"  # older RIPE runs without measurements-*.csv
    for path in glob.glob(os.path.join(directory, "*.csv")):
        with open(path, newline='') as f:
            if "Query Time" in next(csv.reader(f), []):
                return "aws"
    return "unknown"


# ---------------------------------------------------------------------------
# AWS (experiment.sh)
# ---------------------------------------------------------------------------

def load_json(directory):
    """Load [base].json and check the run is complete:
    1. exactly one json file (besides config.*.json)
    2. a txt and csv file with the same name
    3. the label of the json file is part of the file names."""
    json_files = experiment_jsons(directory)
    if len(json_files) != 1:
        error(f"Expected exactly one JSON file in {directory}, found {len(json_files)}.")
        return None, None
    json_file = json_files[0]
    base_name = os.path.splitext(os.path.basename(json_file))[0]
    if not (os.path.exists(os.path.join(directory, f"{base_name}.txt")) and
            os.path.exists(os.path.join(directory, f"{base_name}.csv"))):
        error(f"Missing corresponding .txt or .csv file for {json_file}")
        return None, None
    try:
        with open(json_file, 'r') as f:
            json_data = json.load(f)
    except Exception as e:
        error(f"reading JSON file {json_file}: {e}")
        return None, None
    if str(json_data.get('label', '')).lower() not in base_name.lower():
        error(f"Label '{json_data.get('label')}' not found in base name '{base_name}'")
        return None, None
    return json_data, os.path.join(directory, f"{base_name}.csv")


def aws_client_stats(csv_file):
    """Query Time statistics (ms) of experiment.sh's CSV, first (warm-up) query skipped."""
    values, statuses = [], []
    try:
        with open(csv_file, 'r', newline='') as file:
            reader = csv.reader(file)
            headers = next(reader)
            if "Query Time" not in headers:
                error(f"CSV file {csv_file} does not contain a 'Query Time' column.")
                return None
            qi = headers.index("Query Time")
            si = headers.index("Status") if "Status" in headers else None
            for i, row in enumerate(reader):
                if i < 1:
                    continue  # warm-up query
                if si is not None and si < len(row):
                    statuses.append(row[si])
                value = to_float(row[qi]) if qi < len(row) else None
                if value is not None:
                    values.append(value)
    except Exception as e:
        error(f"reading CSV file {csv_file}: {e}")
        return None
    if len(values) < 2:
        error(f"Not enough data points in {csv_file}.")
        return None
    stats = describe(values)
    out = {
        "client_rtt_avg": r2(stats["mean"]), "client_rtt_std_dev": r2(stats["std"]),
        "client_rtt_median": r2(stats["median"]), "client_rtt_p95": r2(stats["p95"]),
        "client_rtt_min": r2(stats["min"]), "client_rtt_max": r2(stats["max"]),
    }
    if statuses:
        noerror = sum(1 for s in statuses if s == "NOERROR")
        out.update(results=len(statuses), noerror=noerror,
                   timeouts=sum(1 for s in statuses if s == ""),
                   other_rcode=sum(1 for s in statuses if s not in ("", "NOERROR")),
                   success_rate=r2(noerror / len(statuses) * 100))
    return out


def analyse_aws(directory, mode):
    json_data, csv_file = load_json(directory)
    if json_data is None:
        return []
    row = {
        'directory': os.path.basename(os.path.normpath(directory)),
        'collection': 'aws',
        'monitor': mode,
        'count': json_data.get('count', NA),
        'nodnssec': json_data.get('nodnssec', NA),
        'domain': json_data.get('domain', NA),
        'algorithm': json_data.get('algorithm', NA),
        'client': json_data.get('client', NA),
        'label': json_data.get('label', NA),
    }
    client = aws_client_stats(csv_file)
    if client:
        row.update(client)
    res = load_node(directory, RES_DIR_NAMES, mode, "resolver")
    ns = load_node(directory, NS_DIR_NAMES, mode, "nameserver")
    if res is None:
        error(f"resolver subdirectory ({' or '.join(RES_DIR_NAMES)}) not found in {directory}.")
    row.update(server_stats(res, ns))
    return [row]


# ---------------------------------------------------------------------------
# RIPE (experiment-ripe.py)
# ---------------------------------------------------------------------------

def parse_description(description):
    """{"label", "algorithm", "strategy"} from '[Hydra DNS] {...}'."""
    start, end = description.find('{'), description.rfind('}') + 1
    if start == -1 or end <= start:
        return {}
    try:
        return json.loads(description[start:end])
    except json.JSONDecodeError:
        return {}


def query_zone(query_argument):
    """'$p.falcon512-sydney.hydra-dns.au.' -> 'falcon512-sydney.hydra-dns.au'
    (labels with macros or iteration prefixes are dropped)."""
    labels = [l for l in str(query_argument or "").strip('.').split('.') if l]
    while labels and '$' in labels[0]:
        labels = labels[1:]
    return '.'.join(labels)


def load_ripe_measurements(directory):
    """Measurement metadata, from measurements-*.csv (or, for older runs, the
    measurement ids in the experiment json)."""
    files = sorted(glob.glob(os.path.join(directory, "measurements-*.csv")))
    measurements = []
    if files:
        if len(files) > 1:
            warn(f"{len(files)} measurements CSVs in {directory}, using all of them")
        for path in files:
            with open(path, newline='') as f:
                for row in csv.DictReader(f):
                    desc = parse_description(row.get("description", ""))
                    measurements.append({
                        "id": row.get("id") or row.get("group_id"),
                        "algorithm": desc.get("algorithm") or NA,
                        "location": desc.get("strategy") or NA,
                        "label": desc.get("label") or row.get("label") or NA,
                        "protocol": row.get("protocol") or NA,
                        "tls": is_true(row.get("tls")),
                        "do_bit": is_true(row.get("set_do_bit")),
                        "zone": query_zone(row.get("query_argument")),
                        "probes": row.get("probes_scheduled") or row.get("participant_count"),
                        "creation_time": to_float(row.get("creation_time")),
                        "start_time": to_float(row.get("start_time")),
                        "stop_time": to_float(row.get("stop_time")),
                        "timeout": (to_float(row.get("timeout")) or 5000) / 1000.0,
                        "status": row.get("status.name", ""),
                    })
        return measurements
    for path in experiment_jsons(directory):
        try:
            with open(path) as f:
                data = json.load(f)
        except Exception:
            continue
        for msm_id in data.get("measurements", []) if isinstance(data, dict) else []:
            measurements.append({"id": str(msm_id), "label": data.get("label", NA),
                                 "do_bit": None, "timeout": 5.0})
    if measurements:
        warn(f"no measurements-*.csv in {directory}; using the measurement ids of the json "
             f"file and the metadata in the results")
    return measurements


def load_ripe_results(directory):
    """All Atlas results in the directory's results CSVs, grouped by msm_id.
    The combined CSV repeats the rows of the per-combination CSVs, so rows
    are de-duplicated. Also returns which files hold which measurement."""
    rows_by_msm = defaultdict(list)
    files_by_msm = defaultdict(set)
    seen = set()
    for path in sorted(glob.glob(os.path.join(directory, "*.csv"))):
        if os.path.basename(path).startswith("measurements-"):
            continue
        with open(path, newline='') as f:
            reader = csv.DictReader(f)
            if not reader.fieldnames or "msm_id" not in reader.fieldnames:
                continue
            for row in reader:
                msm = row.get("msm_id", "")
                files_by_msm[msm].add(os.path.basename(path))
                key = (msm, row.get("prb_id"), row.get("timestamp"), row.get("from"),
                       row.get("result.ID"))
                if key in seen:
                    continue
                seen.add(key)
                rows_by_msm[msm].append(row)
    return rows_by_msm, files_by_msm


def classify(row):
    if (row.get("error.timeout") or "").strip():
        return "timeout"
    if to_float(row.get("result.rt")) is None:
        return "error"
    if is_true(row.get("tc")):
        return "truncated"
    return "noerror" if row.get("rcode") == "NOERROR" else "other_rcode"


def ripe_client_stats(rows):
    outcomes = defaultdict(int)
    rtts, sizes = [], []
    for row in rows:
        outcome = classify(row)
        outcomes[outcome] += 1
        if outcome == "noerror":
            rtts.append(to_float(row.get("result.rt")))
            size = to_float(row.get("result.size"))
            if size is not None:
                sizes.append(size)
    out = {k: outcomes[k] for k in ("noerror", "truncated", "other_rcode")}
    out.update(results=len(rows), timeouts=outcomes["timeout"], errors=outcomes["error"],
               probes=len({r.get("prb_id") for r in rows}),
               success_rate=r2(outcomes["noerror"] / len(rows) * 100) if rows else NA)
    stats = describe(rtts)
    if stats:
        out.update(client_rtt_avg=r2(stats["mean"]), client_rtt_std_dev=r2(stats["std"]),
                   client_rtt_median=r2(stats["median"]), client_rtt_p95=r2(stats["p95"]),
                   client_rtt_min=r2(stats["min"]), client_rtt_max=r2(stats["max"]))
    if sizes:
        out["response_size_avg"] = r2(statistics.mean(sizes))
    return out


def analyse_ripe(directory, mode, tz):
    measurements = load_ripe_measurements(directory)
    if not measurements:
        error(f"No RIPE measurements found in {directory}.")
        return [], []
    rows_by_msm, files_by_msm = load_ripe_results(directory)

    res = load_node(directory, RES_DIR_NAMES, mode, "resolver")
    ns = load_node(directory, NS_DIR_NAMES, mode, "nameserver")
    if res is None and mode != "none":
        warn(f"resolver subdirectory ({' or '.join(RES_DIR_NAMES)}) not found in {directory}")

    # put the monitor logs (local wall-clock time) on the UTC time axis
    anchors = [m["creation_time"] for m in measurements if m.get("creation_time")]
    if not anchors:
        anchors = [to_float(r.get("timestamp")) for rows in rows_by_msm.values() for r in rows]
        anchors = [a for a in anchors if a is not None]
    for node in (res, ns):
        if node is not None and node["monitor"] is not None:
            if anchors:
                align_monitor(node["monitor"], min(anchors), tz, node["label"])
            else:
                warn(f"cannot align the {node['label']} monitor log without measurement times")

    out, info = [], []
    for m in measurements:
        rows = rows_by_msm.get(str(m["id"]), [])
        if not rows:
            warn(f"no results for measurement {m['id']} in {directory} "
                 f"(expected a data file per measurement)")
        elif not any(not f.startswith(f"{m.get('label')}-20") for f in files_by_msm[str(m['id'])]):
            warn(f"measurement {m['id']} only found in the combined results CSV")
        first = rows[0] if rows else {}
        algorithm = m.get("algorithm") or first.get("algorithm") or NA
        location = m.get("location") or first.get("strategy") or NA
        protocol = m.get("protocol") or first.get("proto") or NA
        zone = m.get("zone") or query_zone(first.get("qname"))
        do_bit = m.get("do_bit")

        # time window of the measurement: first to last result (plus the
        # Atlas query timeout), else the scheduled start/stop times
        stamps = [to_float(r.get("timestamp")) for r in rows]
        stamps = [s for s in stamps if s is not None]
        if stamps:
            window = (min(stamps), max(stamps) + m.get("timeout", 5.0))
        elif m.get("start_time") and m.get("stop_time"):
            window = (m["start_time"], m["stop_time"])
        else:
            window = None

        row = {
            'directory': os.path.basename(os.path.normpath(directory)),
            'collection': 'ripe',
            'monitor': mode,
            'measurement_id': m["id"],
            'count': len(rows),
            'nodnssec': NA if do_bit is None else str(not do_bit).lower(),
            'domain': zone or NA,
            'algorithm': algorithm,
            'location': location,
            'client': "DoT" if m.get("tls") and protocol == "TCP" else protocol,
            'label': m.get("label") or first.get("label") or NA,
            'probes': m.get("probes") or NA,
            'window_start': fmt_epoch(window[0]) if window else NA,
            'window_end': fmt_epoch(window[1]) if window else NA,
        }
        row.update(ripe_client_stats(rows))
        if window is not None:
            row.update(server_stats(res, ns, window=window, domain=zone or None))
            row['window_seconds'] = round(window[1] - window[0], 1)
        row['measurements'] = 1
        out.append(row)
        info.append({"row": row, "rows": rows, "window": window, "zone": zone})

    # CPU time (per query) of every measurement, with the CPU usage outside all
    # measurements of the run as baseline (a margin of 10 s around each window
    # keeps samples that partly overlap a measurement out of the baseline)
    all_windows = [(w[0] - BASELINE_MARGIN, w[1] + BASELINE_MARGIN)
                   for w in (i["window"] for i in info) if w is not None]
    for i in info:
        if i["window"] is not None:
            add_cpu_cost(i["row"], res, ns, [i["window"]], len(i["rows"]), all_windows)

    return out, aggregate_ripe(info, res, ns, all_windows)


BASELINE_MARGIN = 10  # seconds


def add_cpu_cost(row, res, ns, windows, queries, all_windows):
    if res is not None:
        row.update(cpu_cost(res["monitor"], windows, queries, all_windows))
    if ns is not None:
        ns_cost = cpu_cost(ns["monitor"], windows, queries, all_windows, prefix="ns_")
        row.update({k: v for k, v in ns_cost.items() if k in FIELDS})


def merge_windows(windows):
    """Union of (start, end) intervals as a sorted list of disjoint intervals."""
    merged = []
    for a, b in sorted(windows):
        if merged and a <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], b))
        else:
            merged.append((a, b))
    return merged


def common_zone(zones):
    """Longest common label suffix: test1.x.au, test2.x.au -> x.au."""
    split = [z.split('.')[::-1] for z in zones if z]
    if not split:
        return ""
    common = []
    for labels in zip(*split):
        if len(set(labels)) != 1:
            break
        common.append(labels[0])
    return '.'.join(common[::-1])


def aggregate_ripe(info, res, ns, all_windows):
    """One row per algorithm/location (and client, DO bit, label): all
    measurements of that combination taken together. The Atlas results are
    pooled, and the monitor samples are taken from the union of the
    measurement windows, so overlapping measurements (one-off mode without
    --wait) do not count a sample twice."""
    groups = defaultdict(list)
    for i in info:
        r = i["row"]
        groups[(r['algorithm'], r['location'], r['client'], r['nodnssec'], r['label'])].append(i)
    out = []
    for members in groups.values():
        first = members[0]["row"]
        rows = [x for i in members for x in i["rows"]]
        windows = merge_windows([i["window"] for i in members if i["window"] is not None])
        zone = common_zone([i["zone"] for i in members])
        row = {k: first[k] for k in ('directory', 'collection', 'monitor', 'nodnssec', 'algorithm',
                                     'location', 'client', 'label', 'probes')}
        row.update({
            'measurement_id': " ".join(str(i["row"]['measurement_id']) for i in members),
            'measurements': len(members),
            'count': len(rows),
            'domain': zone or NA,
            'window_start': fmt_epoch(windows[0][0]) if windows else NA,
            'window_end': fmt_epoch(windows[-1][1]) if windows else NA,
            'window_seconds': round(sum(b - a for a, b in windows), 1) if windows else NA,
        })
        row.update(ripe_client_stats(rows))
        if windows:
            row.update(server_stats(res, ns, domain=zone or None, windows=windows))
            add_cpu_cost(row, res, ns, windows, len(rows), all_windows)
        out.append(row)
    return out


# ---------------------------------------------------------------------------
# output
# ---------------------------------------------------------------------------

def tex(value):
    return str(value).replace('_', '\\_').replace('%', '\\%')


def fmt(value):
    return f"{value:.2f}" if isinstance(value, (int, float)) and not isinstance(value, bool) else NA


def fmt4(value):
    return f"{value:.4f}" if isinstance(value, (int, float)) and not isinstance(value, bool) else NA


def fmt_pair(avg, std):
    return f"{avg:.2f} ({std:.2f})" if isinstance(avg, (int, float)) and isinstance(std, (int, float)) \
        else fmt(avg)


def fmt_net(result):
    return f"{result['net_rx']}/{result['net_tx']}" if result['net_rx'] != NA else NA


def tex_table(columns, results, cells):
    spec = "|" + "l|" * len(columns)
    lines = [f"\\begin{{tabular}}{{{spec}}}", "\\hline", " & ".join(columns) + " \\\\", "\\hline"]
    for result in results:
        lines.append(" & ".join(tex(c) for c in cells(result)) + " \\\\")
    lines += ["\\hline", "\\end{tabular}"]
    return "\n".join(lines) + "\n"


def write_tex(results, path):
    ids = lambda r: [r['algorithm'], r['client'], r['label']]  # noqa: E731
    mem_unit = "MB" if all(r.get('mem_unit') == "MB" for r in results) else "\\%"
    parts = [
        "\n" + tex_table(
            ["Algorithm", "Client", "Mode", "\\textbf{Client RTT Avg (ms)}", "\\textbf{Res RTT Avg (ms)}",
             "\\textbf{CPU Avg (\\%)}", "\\textbf{CPU Top5 Avg (\\%)}", f"\\textbf{{Mem Avg ({mem_unit})}}",
             f"\\textbf{{Mem Top5 Avg ({mem_unit})}}", "Network (rx/tx kBps)"],
            results, lambda r: ids(r) + [
                fmt_pair(r['client_rtt_avg'], r['client_rtt_std_dev']),
                fmt_pair(r['res_rtt_avg'], r['res_rtt_std_dev']),
                fmt(r['avg_cpu_usage']), fmt(r['top5_avg_cpu_usage']),
                fmt(r['avg_mem_usage']), fmt(r['top5_avg_mem_usage']), fmt_net(r)]),
        "\n\\newpage\n\n\\section*{CPU Usage}\n" + tex_table(
            ["Algorithm", "Client", "Mode", "\\textbf{CPU Avg (\\%)}", "\\textbf{CPU Top5 Avg (\\%)}"],
            results, lambda r: ids(r) + [fmt(r['avg_cpu_usage']), fmt(r['top5_avg_cpu_usage'])]),
        "\n\\section*{Memory Usage}\n" + tex_table(
            ["Algorithm", "Client", "Mode", f"\\textbf{{Mem Avg ({mem_unit})}}",
             f"\\textbf{{Mem Top5 Avg ({mem_unit})}}"],
            results, lambda r: ids(r) + [fmt(r['avg_mem_usage']), fmt(r['top5_avg_mem_usage'])]),
        "\n\\section*{Network Usage}\n" + tex_table(
            ["Algorithm", "Client", "Mode", "Network (rx/tx kBps)"],
            results, lambda r: ids(r) + [fmt_net(r)]),
        "\n\\section*{RTT}\n" + tex_table(
            ["Algorithm", "Client", "Mode", "\\textbf{Client RTT Avg (ms)}", "\\textbf{Res RTT Avg (ms)}"],
            results, lambda r: ids(r) + [fmt_pair(r['client_rtt_avg'], r['client_rtt_std_dev']),
                                         fmt_pair(r['res_rtt_avg'], r['res_rtt_std_dev'])]),
        "\n\\section*{Query Outcomes}\n" + tex_table(
            ["Algorithm", "Client", "Mode", "Results", "NOERROR", "Truncated", "Timeout",
             "\\textbf{Success (\\%)}", "Client RTT Median / P95 (ms)"],
            results, lambda r: ids(r) + [r['results'], r['noerror'], r['truncated'], r['timeouts'],
                                         fmt(r['success_rate']),
                                         f"{fmt(r['client_rtt_median'])} / {fmt(r['client_rtt_p95'])}"]),
    ]
    if any(r.get('cpu_ms_per_query', NA) != NA for r in results):
        parts.append("\n\\section*{CPU Time per Query}\n" + tex_table(
            ["Algorithm", "Client", "Mode", "Queries", "\\textbf{Res CPU (s)}",
             "\\textbf{Res CPU (ms/query)}", "Res CPU excl. baseline (ms/query)",
             "\\textbf{NS CPU (ms/query)}"],
            results, lambda r: ids(r) + [r['results'], fmt(r.get('cpu_seconds')),
                                         fmt4(r.get('cpu_ms_per_query')),
                                         fmt4(r.get('cpu_ms_per_query_excl_baseline')),
                                         fmt4(r.get('ns_cpu_ms_per_query'))]))
    with open(path, 'w') as texfile:
        texfile.write("".join(parts))


def write_txt(results, path):
    """Plain-text table with the main numbers."""
    mem_unit = "MB" if all(r.get('mem_unit') == "MB" for r in results) else "%"
    columns = [
        ("Directory", lambda r: r['directory']),
        ("Algorithm", lambda r: r['algorithm']),
        ("Client", lambda r: r['client']),
        ("Mode", lambda r: r['label']),
        ("Results", lambda r: str(r['results'])),
        ("Success %", lambda r: fmt(r['success_rate'])),
        ("Client RTT ms avg (std)", lambda r: fmt_pair(r['client_rtt_avg'], r['client_rtt_std_dev'])),
        ("Client RTT ms med/p95", lambda r: f"{fmt(r['client_rtt_median'])}/{fmt(r['client_rtt_p95'])}"),
        ("Res RTT ms avg (std)", lambda r: fmt_pair(r['res_rtt_avg'], r['res_rtt_std_dev'])),
        ("CPU % avg/top5", lambda r: f"{fmt(r['avg_cpu_usage'])}/{fmt(r['top5_avg_cpu_usage'])}"),
        ("CPU ms/query (excl. baseline)",
         lambda r: f"{fmt4(r.get('cpu_ms_per_query'))} ({fmt4(r.get('cpu_ms_per_query_excl_baseline'))})"),
        ("NS CPU ms/query", lambda r: fmt4(r.get('ns_cpu_ms_per_query'))),
        (f"Mem {mem_unit} avg/top5", lambda r: f"{fmt(r['avg_mem_usage'])}/{fmt(r['top5_avg_mem_usage'])}"),
        ("Net kBps rx/tx", fmt_net),
    ]
    table = [[name for name, _ in columns]] + [[cell(r) for _, cell in columns] for r in results]
    widths = [max(len(row[i]) for row in table) for i in range(len(columns))]
    lines = ["  ".join(c.ljust(w) for c, w in zip(row, widths)).rstrip() for row in table]
    lines.insert(1, "  ".join("-" * w for w in widths))
    text = "\n".join(lines) + "\n"
    with open(path, 'w') as f:
        f.write(text)
    return text


def write_outputs(results, csv_output):
    for result in results:
        for field in FIELDS:
            result.setdefault(field, NA)
        if 'UDP-DoQ' in str(result['label']):
            result['client'] = 'UDP-DoQ'
            result['label'] = result['label'].replace('UDP-DoQ', '').replace('--', '-').strip('-')
    if os.path.dirname(csv_output):
        os.makedirs(os.path.dirname(csv_output), exist_ok=True)
    with open(csv_output, 'w', newline='') as csvfile:
        writer = csv.DictWriter(csvfile, fieldnames=FIELDS, extrasaction='ignore')
        writer.writeheader()
        writer.writerows(results)
    base = os.path.splitext(csv_output)[0]
    write_tex(results, base + '.tex')
    text = write_txt(results, base + '.txt')
    print("\n" + text)
    print(f"Results written to {csv_output}, {base}.tex and {base}.txt")


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def resolve_monitor(directory, requested):
    """Monitor mode for a directory: detected from the resolver and nameserver
    directories, or the requested one (with a warning if the files differ)."""
    found = set()
    for names in (RES_DIR_NAMES, NS_DIR_NAMES):
        node_dir = find_subdir(directory, names)
        if node_dir is not None:
            found.add(detect_monitor(node_dir))
    found.discard("none")
    if requested != "auto":
        if requested != "none" and found and found != {requested}:
            what = "both proc.log and sar" if "ambiguous" in found else "/".join(sorted(found))
            warn(f"--monitor {requested}, but {directory} contains {what} monitoring data")
        return requested
    if not found:
        return "none"
    if len(found) > 1 or "ambiguous" in found:
        return "ambiguous"
    return found.pop()


def analyse_directories(keyword, base_dir=".", csv_output="results.csv",
                        collection="auto", monitor="auto", tz="auto"):
    """Find directories starting with the keyword and analyse them."""
    directories = sorted(d for d in os.listdir(base_dir)
                         if os.path.isdir(os.path.join(base_dir, d)) and d.startswith(keyword))
    if not directories:
        error(f"No directories found starting with '{keyword}' in {base_dir}.")
        return []

    # detect how every directory was collected and monitored
    plan = []
    for d in directories:
        path = os.path.join(base_dir, d)
        found = detect_collection(path)
        if collection != "auto" and found != collection:
            warn(f"skipping {d}: looks like '{found}' data, not '{collection}'")
            continue
        if found == "unknown":
            warn(f"skipping {d}: neither RIPE (measurements-*.csv) nor experiment.sh data")
            continue
        mode = resolve_monitor(path, monitor)
        if mode == "ambiguous":
            error(f"{d} contains both proc.log and sar logs (or different monitors for the "
                  f"resolver and nameserver); choose one with --monitor process|system")
            sys.exit(1)
        plan.append((d, found, mode))

    for what, idx in (("collection methods", 1), ("monitors", 2)):
        kinds = defaultdict(list)
        for entry in plan:
            if entry[idx] != "none":
                kinds[entry[idx]].append(entry[0])
        if len(kinds) > 1:
            error(f"directories use different {what}: " + "; ".join(
                f"{k}: {', '.join(v)}" for k, v in sorted(kinds.items())))
            print(f"Use a more specific keyword or --{'collection' if idx == 1 else 'monitor'}.")
            sys.exit(1)

    results, per_algorithm = [], []
    for d, found, mode in plan:
        path = os.path.join(base_dir, d)
        print(f"\nAnalysing directory: {d} (collection: {found}, monitor: {mode})")
        if found == "ripe":
            rows, aggregated = analyse_ripe(path, mode, tz)
            per_algorithm.extend(aggregated)
        else:
            rows = analyse_aws(path, mode)
        if not rows:
            print("No statistics could be calculated for this directory.")
        for row in rows:
            name = f"measurement {row['measurement_id']} ({row['algorithm']})" \
                if found == "ripe" else row['algorithm']
            print(f"  {name}: client RTT {fmt_pair(row.get('client_rtt_avg'), row.get('client_rtt_std_dev'))} ms, "
                  f"res RTT {fmt_pair(row.get('res_rtt_avg'), row.get('res_rtt_std_dev'))} ms, "
                  f"CPU {fmt(row.get('avg_cpu_usage'))}%, success {fmt(row.get('success_rate'))}%")
        results.extend(rows)

    if results:
        write_outputs(results, csv_output)
    else:
        print("No results.")
    if per_algorithm:
        base, ext = os.path.splitext(csv_output)
        print("\nPer algorithm (all measurements of an algorithm/location together):")
        write_outputs(per_algorithm, f"{base}_per_algorithm{ext or '.csv'}")
    return results


def main():
    parser = argparse.ArgumentParser(
        description="Analyse experiment directories and write results.csv/.tex/.txt",
        formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    parser.add_argument("keyword", help="Analyse directories starting with this keyword")
    parser.add_argument("--dir", default=".", help="Base directory containing the experiment folders (default: cwd)")
    parser.add_argument("--csv", default="results.csv", help="Output CSV path; .tex/.txt are written next to it (default: results.csv)")
    parser.add_argument("--collection", type=str.lower, choices=("auto",) + COLLECTIONS, default="auto",
                        help="How the data was collected: aws (experiment.sh) or ripe (experiment-ripe.py) (default: auto)")
    parser.add_argument("--monitor", type=str.lower, choices=("auto",) + MONITORS, default="auto",
                        help="Monitoring used: process (monitor-process.sh), system (monitor-v2.sh) or none (default: auto)")
    parser.add_argument("--tz", default="auto",
                        help="UTC offset of the monitor logs for RIPE runs, e.g. +11:00 or Australia/Sydney (default: auto)")
    args = parser.parse_args()
    analyse_directories(args.keyword, base_dir=args.dir, csv_output=args.csv,
                        collection=args.collection, monitor=args.monitor, tz=args.tz)


if __name__ == "__main__":
    main()
