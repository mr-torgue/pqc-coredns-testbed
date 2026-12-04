"""
Runs PQC DNS experiments from one or more AWS client machines (instead of
RIPE Atlas probes) against the PQC CoreDNS testbed; the successor of
experiment.sh, which only queried from the machine it ran on.

For every algorithm x location x protocol combination each client sends
--count queries (times --repeat) with kdig to the resolver, querying

    [prefix][client]-[protocol]-[repeat]-[i].[algorithm]-[location].[domain]

(lower case, _ -> -), so every client/protocol/repeat/query uses a fresh name
and the resolver has to resolve it via the nameserver (--reuse-names drops
the repeat number, so later repeats hit the resolver cache).

Execution:
  - by default all clients run a combination at the same time: the queries
    are shipped to every client over ssh and all clients start at the same
    (NTP) wall-clock time (--start-delay after dispatch); --sequential runs
    the clients one after another
  - on each client --processes queries run in parallel (default 1: one
    after another, like experiment.sh -n)
  - combinations run one after another (--spread seconds in between); each
    starts with a warm-up query test.[algorithm]-[location].[domain] from
    every client (skipped when it fails)

Like experiment-ripe.py it can SSH into the resolver (--resolver-ssh) and
nameserver (--nameserver-ssh), download the active CoreFiles, run and verify
monitor-process.sh there during the experiment and download its data.

Output (--output-dir/[label]-[timestamp]/): one CSV per combination plus a
combined [label]-[timestamp].csv (one row per query: client, protocol,
qname, rtt, rcode, flags, size, ...), the raw kdig output per client and
combination in raw/, a json with the settings, and with --analyze a summary
and plots (analyze_ripe.py).
"""

import re
import sys
import json
import time
import shlex
import argparse
import concurrent.futures
from datetime import datetime
from pathlib import Path

import pandas as pd

from remote import (
    ServerMonitoring,
    add_server_args,
    apply_server_args,
    ssh_run,
)

PROTOCOLS = {"UDP": "", "TCP": "+tcp", "DoT": "+tls", "DoQ": "+quic"}
DEFAULT_PORTS = {"UDP": 53, "TCP": 53, "DoT": 853, "DoQ": 853}


# ---------------------------------------------------------------------------
# query names / kdig command
# ---------------------------------------------------------------------------

def zone_name(domain, algorithm="", location=""):
    """[algorithm]-[location].[domain] (middle part omitted when empty)."""
    middle = "-".join(p for p in [algorithm, location] if p)
    name = "%s.%s" % (middle, domain) if middle else domain
    return name.replace("_", "-").lower()


def query_names(args, client_idx, algorithm, location, protocol, repeat):
    """Unique names per client, protocol, repeat and query, so no answer comes
    from the resolver cache (e.g. TCP after UDP for the same zone)."""
    zone = zone_name(args.domain, algorithm, location)
    names = []
    for i in range(args.count):
        if args.reuse_names:
            label = "%s%d-%s-%d" % (args.prefix, client_idx, protocol, i)
        else:
            label = "%s%d-%s-%d-%d" % (args.prefix, client_idx, protocol, repeat, i)
        names.append(("%s.%s" % (label, zone)).lower())
    return names


def kdig_options(args, protocol):
    opts = ["@%s" % args.resolver, "-p", str(args.port or DEFAULT_PORTS[protocol]),
            "+timeout=%d" % args.timeout]
    if args.retry is not None:
        opts.append("+retry=%d" % args.retry)
    if not args.nodnssec:
        opts.append("+dnssec")
    if PROTOCOLS[protocol]:
        opts.append(PROTOCOLS[protocol])
    if args.no_tcp_fallback:
        opts.append("+ignore")   # do not retry over TCP on truncation
    opts += ["-t", args.qtype]
    return opts


# ---------------------------------------------------------------------------
# remote runner
# ---------------------------------------------------------------------------

RUNNER = r'''set -u
command -v kdig >/dev/null 2>&1 || { echo "@@FATAL kdig is not installed on $(hostname)"; exit 3; }
TMP=$(mktemp -d) || exit 4
trap 'rm -rf "$TMP"' EXIT
echo "@@HOST $(hostname) $(kdig --version 2>&1 | head -n 1)"
cat > "$TMP/names" <<'@@NAMES'
%(names)s
@@NAMES
mapfile -t NAMES < "$TMP/names"
START_AT=%(start_at)s
if [ "$START_AT" != 0 ]; then
    d=$(awk -v s="$START_AT" -v n="$(date +%%s.%%N)" 'BEGIN { d = s - n; if (d < 0) d = 0; printf "%%.3f", d }')
    echo "@@WAIT $d"
    sleep "$d"
fi
echo "@@START $(date +%%s.%%N)"
run() {
    local i=$1 name=$2 t0 t1 out rc
    t0=$(date +%%s.%%N)
    out=$(kdig %(kdig)s "$name" 2>&1); rc=$?
    t1=$(date +%%s.%%N)
    { echo "@@BEGIN $i $t0 $t1 $rc $name"; printf '%%s\n' "$out"; echo "@@END $i"; } > "$TMP/r.$i"
}
i=0
for name in "${NAMES[@]}"; do
    [ -n "$name" ] || continue
    run "$i" "$name" < /dev/null &
    i=$((i + 1))
    while [ "$(jobs -rp | wc -l)" -ge %(processes)d ]; do wait -n 2>/dev/null || break; done
done
wait
for ((j = 0; j < i; j++)); do cat "$TMP/r.$j"; done
echo "@@DONE $(date +%%s.%%N)"
'''


def build_runner(names, kdig_opts, processes=1, start_at=0):
    return RUNNER % {
        "names": "\n".join(names),
        "kdig": " ".join(shlex.quote(o) for o in kdig_opts),
        "processes": max(1, processes),
        "start_at": ("%.3f" % start_at) if start_at else "0",
    }


def run_on_client(client, names, kdig_opts, processes=1, start_at=0):
    """Run the queries on a client; returns (raw output, error or None)."""
    rc, out, err = ssh_run(client["host"], "bash -s",
                           input_text=build_runner(names, kdig_opts, processes, start_at),
                           identity=client["identity"])
    if "@@FATAL" in out:
        return out, out.split("@@FATAL", 1)[1].strip().splitlines()[0]
    if rc != 0:
        return out, "ssh/runner failed (rc %d): %s" % (rc, err or out[-300:])
    return out, None


# ---------------------------------------------------------------------------
# kdig output parsing
# ---------------------------------------------------------------------------

RE_STATUS = re.compile(r"status: ([A-Z0-9]+)")
RE_FLAGS = re.compile(r";; Flags: ([^;]*);")
RE_SIZE = re.compile(r";; Received (\d+) B")
RE_FROM = re.compile(r";; From (\S+)@(\d+)\(([A-Za-z]+)\) in ([\d.]+) ms")
RE_PROBLEM = re.compile(r";; (ERROR|WARNING): (.*)")


def parse_kdig(output):
    row = {"rcode": None, "flags": "", "size": None, "server": None,
           "transport": None, "rtt_ms": None, "error": None, "timeout": False}
    m = RE_STATUS.search(output)
    if m:
        row["rcode"] = m.group(1)
    m = RE_FLAGS.search(output)
    if m:
        row["flags"] = m.group(1).strip()
    m = RE_SIZE.search(output)
    if m:
        row["size"] = int(m.group(1))
    # "transport" is the socket type kdig reports: DoT shows as TCP and DoQ
    # as UDP; a UDP query that fell back to TCP after truncation shows TCP
    m = RE_FROM.search(output)
    if m:
        row["server"] = "%s@%s" % (m.group(1), m.group(2))
        row["transport"] = m.group(3)
        row["rtt_ms"] = float(m.group(4))
    problems = [p for _, p in RE_PROBLEM.findall(output)]
    if row["rtt_ms"] is None and problems:
        row["error"] = "; ".join(problems)
        row["timeout"] = "timeout" in row["error"].lower()
    return row


def parse_runner_output(raw):
    """Split the runner output into per-query rows (+ host/start info)."""
    info = {"host": None, "kdig": None, "start": None}
    rows = []
    current = None
    for line in raw.splitlines():
        if line.startswith("@@HOST "):
            parts = line.split(" ", 2)
            info["host"] = parts[1]
            info["kdig"] = parts[2] if len(parts) > 2 else ""
        elif line.startswith("@@START "):
            info["start"] = float(line.split()[1])
        elif line.startswith("@@BEGIN "):
            _, i, t0, t1, rc, name = line.split(" ", 5)
            current = {"i": int(i), "start": float(t0), "end": float(t1), "rc": int(rc),
                       "qname": name, "lines": []}
        elif line.startswith("@@END ") and current is not None:
            out = "\n".join(current.pop("lines"))
            row = parse_kdig(out)
            row.update(current)
            row["wall_ms"] = round((row["end"] - row["start"]) * 1000, 3)
            if row["rtt_ms"] is None and row["error"] is None:
                row["error"] = "no answer (kdig rc %d)" % row["rc"]
            rows.append(row)
            current = None
        elif current is not None:
            current["lines"].append(line)
    return info, rows


# ---------------------------------------------------------------------------
# client checks
# ---------------------------------------------------------------------------

CHECK_SCRIPT = r'''echo "@@HOST $(hostname)"
echo "@@BASH ${BASH_VERSINFO[0]}.${BASH_VERSINFO[1]}"
for t in kdig awk mktemp; do
    if command -v "$t" >/dev/null 2>&1; then echo "@@TOOL $t ok"; else echo "@@TOOL $t missing"; fi
done
if date +%%N | grep -q '^[0-9]\{9\}$'; then echo "@@TOOL date-ns ok"; else echo "@@TOOL date-ns missing"; fi
command -v kdig >/dev/null 2>&1 || exit 0
echo "@@KDIG $(kdig --version 2>&1 | head -n 1)"
for f in quic tls; do
    if kdig -h 2>&1 | grep -q -- "+\[no\]$f"; then echo "@@FEATURE $f yes"; else echo "@@FEATURE $f no"; fi
done
echo "@@NTP $(timedatectl show -p NTPSynchronized --value 2>/dev/null || echo unknown)"
echo "@@OFFSET $(chronyc tracking 2>/dev/null | awk -F': *' '/^System time/ {print $2}')"
%(queries)s
'''

CHECK_QUERY = r'''echo "@@PROTO %(protocol)s"
kdig %(kdig)s 2>&1
echo "@@PROTOEND %(protocol)s $?"
'''


def check_client(args, client):
    """Run the readiness checks on one client; returns a result dict with
    'errors' and 'warnings' lists."""
    check_args = argparse.Namespace(**vars(args))
    check_args.qtype = "SOA"
    check_args.timeout = min(args.timeout, 5)
    check_args.retry = 1
    queries = "".join(CHECK_QUERY % {
        "protocol": p,
        "kdig": " ".join(shlex.quote(o) for o in kdig_options(check_args, p) + [args.domain])}
        for p in args.protocols)
    result = {"client": client, "errors": [], "warnings": [], "protocols": {},
              "tools": {}, "features": {}}
    rc, out, err = ssh_run(client["host"], "bash -s", input_text=CHECK_SCRIPT % {"queries": queries},
                           identity=client["identity"])
    if rc != 0 and "@@HOST" not in out:
        result["errors"].append("ssh failed: %s" % (err or out or "rc %d" % rc))
        return result

    block, proto = [], None
    for line in out.splitlines():
        key, _, value = line.partition(" ")
        if key == "@@HOST":
            result["host"] = value
        elif key == "@@BASH":
            result["bash"] = value
        elif key == "@@TOOL":
            name, state = value.split()
            result["tools"][name] = state == "ok"
        elif key == "@@KDIG":
            result["kdig"] = value
        elif key == "@@FEATURE":
            name, state = value.split()
            result["features"][name] = state == "yes"
        elif key == "@@NTP":
            result["ntp"] = value.strip()
        elif key == "@@OFFSET":
            result["offset"] = value.strip()
        elif key == "@@PROTO":
            proto, block = value, []
        elif key == "@@PROTOEND" and proto:
            result["protocols"][proto] = parse_kdig("\n".join(block))
            proto = None
        elif proto:
            block.append(line)

    for tool, ok in result["tools"].items():
        if not ok:
            result["errors"].append("%s is missing%s" % (
                tool, " (apt install knot-dnsutils)" if tool == "kdig" else ""))
    try:
        major, minor = (int(x) for x in result.get("bash", "0.0").split("."))
        if (major, minor) < (4, 3):
            result["errors"].append("bash %s is too old (4.3+ needed for mapfile/wait -n)" % result["bash"])
    except ValueError:
        result["errors"].append("cannot determine the bash version")
    for protocol, feature in (("DoQ", "quic"), ("DoT", "tls")):
        if protocol in args.protocols and result["features"].get(feature) is False:
            result["errors"].append("kdig has no %s support (+%s), needed for %s; install a kdig "
                                    "built with it (e.g. Knot DNS from the CZ.NIC repository)"
                                    % (feature.upper(), feature, protocol))
    for protocol in args.protocols:
        r = result["protocols"].get(protocol)
        if r is None:
            if result["tools"].get("kdig"):
                result["errors"].append("%s test query did not run" % protocol)
        elif r["rtt_ms"] is None:
            result["errors"].append("%s query to %s:%s failed: %s" % (
                protocol, args.resolver, args.port or DEFAULT_PORTS[protocol], r["error"]))
    if not args.sequential and len(args.clients_list) > 1:
        if result.get("ntp") not in ("yes",):
            result["warnings"].append("clock not reported as NTP-synchronized (timedatectl: %s); "
                                      "the common start time may be off" % result.get("ntp", "unknown"))
        m = re.match(r"([\d.]+) seconds", result.get("offset") or "")
        if m and float(m.group(1)) > 0.01:
            result["warnings"].append("clock offset %s (chrony)" % result["offset"])
    return result


def check_clients(args, clients):
    """Check all clients in parallel and print a table; returns True when
    every client is ready for every requested protocol."""
    print("Checking %d client(s): tools, kdig features, clock, a %s test query per protocol..."
          % (len(clients), "SOA %s" % args.domain))
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(clients)) as pool:
        results = list(pool.map(lambda c: check_client(args, c), clients))
    ok = True
    for r in results:
        c = r["client"]
        c["kdig"] = r.get("kdig", "")
        protos = ", ".join(
            "%s %s" % (p, ("%.1f ms" % v["rtt_ms"]) if v["rtt_ms"] is not None else "FAILED")
            for p, v in r["protocols"].items())
        print("  %s (%s, %s): %s | bash %s | quic %s, tls %s | ntp %s%s | %s" % (
            c["name"], c["host"], r.get("host", "?"), r.get("kdig", "no kdig"), r.get("bash", "?"),
            "yes" if r["features"].get("quic") else "no", "yes" if r["features"].get("tls") else "no",
            r.get("ntp", "?"), (" (%s)" % r["offset"]) if r.get("offset") else "", protos or "-"))
        for e in r["errors"]:
            print("    ERROR: %s" % e)
        for w in r["warnings"]:
            print("    WARNING: %s" % w)
        ok &= not r["errors"]
    return ok, results


# ---------------------------------------------------------------------------
# experiment
# ---------------------------------------------------------------------------

def warmup(args, clients, algorithm, location, protocol):
    """Warm-up query test.[zone] from every client (fills the resolver
    cache with the zone's DNSKEYs etc.). Returns the clients that succeeded."""
    name = "test.%s" % zone_name(args.domain, algorithm, location)
    opts = kdig_options(args, protocol)

    def one(client):
        for attempt in range(1, args.warmup_tries + 1):
            raw, err = run_on_client(client, [name], opts)
            if err:
                return client, err
            _, rows = parse_runner_output(raw)
            if rows and rows[0]["rtt_ms"] is not None and rows[0]["rcode"] == "NOERROR":
                return client, None
            last = rows[0]["error"] or rows[0]["rcode"] if rows else "no output"
            time.sleep(2)
        return client, "test query %s failed %d times (%s)" % (name, args.warmup_tries, last)

    ok = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(clients)) as pool:
        for client, err in pool.map(one, clients):
            if err:
                print("  WARNING: warm-up on %s failed: %s" % (client["name"], err))
            else:
                ok.append(client)
    if ok:
        print("  Warm-up query %s (%s) OK on %d/%d clients" % (name, protocol, len(ok), len(clients)))
    return ok


def run_combination(args, clients, algorithm, location, protocol, out_dir, timestamp):
    """Run all queries of one combination on all clients; returns a dataframe."""
    combo = "-".join(p for p in [algorithm, location, protocol] if p)
    active = warmup(args, clients, algorithm, location, protocol)
    if not active:
        print("  Skipping %s: the warm-up query failed on every client" % combo)
        return None
    opts = kdig_options(args, protocol)
    print("  kdig %s <name>" % " ".join(opts))
    raw_dir = out_dir / "raw"
    raw_dir.mkdir(exist_ok=True)

    rows = []
    for repeat in range(args.repeat):
        jobs = [(c, query_names(args, c["index"], algorithm, location, protocol, repeat)) for c in active]
        if args.sequential:
            results = []
            for client, names in jobs:
                print("  repeat %d: %s sends %d queries..." % (repeat, client["name"], len(names)))
                results.append((client, run_on_client(client, names, opts, args.processes)))
        else:
            # same start time on every client (their clocks are NTP-synced)
            start_at = time.time() + args.start_delay
            print("  repeat %d: %d clients send %d queries each, starting at %s" % (
                repeat, len(jobs), args.count, datetime.fromtimestamp(start_at).strftime("%H:%M:%S.%f")[:-3]))
            with concurrent.futures.ThreadPoolExecutor(max_workers=len(jobs)) as pool:
                futures = [(c, pool.submit(run_on_client, c, n, opts, args.processes, start_at))
                           for c, n in jobs]
                results = [(c, f.result()) for c, f in futures]

        starts = []
        for client, (raw, err) in results:
            (raw_dir / ("%s-%s-r%d.txt" % (client["name"], combo, repeat))).write_text(raw)
            if err:
                print("  WARNING: %s: %s" % (client["name"], err))
            info, client_rows = parse_runner_output(raw)
            if info["start"]:
                starts.append(info["start"])
            for row in client_rows:
                row.update({"client": client["name"], "client_host": client["host"],
                            "client_idx": client["index"], "algorithm": algorithm,
                            "strategy": location, "protocol": protocol, "repeat": repeat,
                            "label": args.label, "kdig": info["kdig"]})
            ok = sum(1 for r in client_rows if r["rtt_ms"] is not None)
            print("    %s: %d/%d answered" % (client["name"], ok, len(client_rows)))
            rows.extend(client_rows)
        if len(starts) > 1 and not args.sequential:
            print("    start skew between clients: %.1f ms" % ((max(starts) - min(starts)) * 1000))

    if not rows:
        return None
    df = to_dataframe(rows)
    path = out_dir / ("%s-%s-%s.csv" % (args.label, combo or "results", timestamp))
    df.to_csv(path, index=False)
    ok = df["rtt_ms"].notna()
    print("  %s: %d/%d answered, median RTT %.2f ms -> %s" % (
        combo, ok.sum(), len(df), df.loc[ok, "rtt_ms"].median() if ok.any() else float("nan"), path.name))
    return df


def to_dataframe(rows):
    df = pd.DataFrame(rows)
    df["tc"] = df["flags"].fillna("").str.split().apply(lambda f: "tc" in f)
    df["ad"] = df["flags"].fillna("").str.split().apply(lambda f: "ad" in f)
    # column names analyze_ripe.py understands (same as the RIPE results)
    df["result.rt"] = df["rtt_ms"]
    df["result.size"] = df["size"]
    df["prb_id"] = df["client"]
    df["error.timeout"] = df["timeout"].map(lambda t: 1 if t else None)
    df["timestamp"] = df["start"].round(3)
    columns = ["label", "algorithm", "strategy", "protocol", "client", "client_host", "client_idx",
               "repeat", "i", "qname", "timestamp", "start", "end", "rtt_ms", "wall_ms", "rcode",
               "flags", "ad", "tc", "size", "server", "transport", "error", "timeout", "rc", "kdig",
               "result.rt", "result.size", "prb_id", "error.timeout"]
    return df[[c for c in columns if c in df.columns]]


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def parse_clients(args):
    hosts = [h.strip() for h in args.clients.split(",") if h.strip()]
    if args.clients_file:
        for line in Path(args.clients_file).read_text().splitlines():
            line = line.split("#", 1)[0].strip()
            if line:
                hosts.append(line)
    identities = [i.strip() for i in args.client_identity.split(",")] if args.client_identity else []
    if len(identities) not in (0, 1, len(hosts)):
        sys.exit("--client-identity needs one key or one key per client (%d clients)" % len(hosts))
    clients = []
    for index, entry in enumerate(hosts, start=1):
        # clients file lines may be "user@host [identity]"
        parts = entry.split()
        host = parts[0]
        identity = parts[1] if len(parts) > 1 else (
            identities[index - 1] if len(identities) == len(hosts) and identities else
            identities[0] if identities else args.ssh_identity or None)
        clients.append({"index": index, "host": host, "identity": identity,
                        "name": "c%d" % index})
    return clients


def parse_args():
    parser = argparse.ArgumentParser(description="Executes PQC DNS experiments from AWS clients")
    parser.add_argument("-l", "--label", required=True, help="Label for the experiment/files")
    parser.add_argument("--clients", default="", help="Comma-separated ssh hosts of the clients, e.g. ubuntu@ec2-...,ubuntu@ec2-...")
    parser.add_argument("--clients-file", default="", help="File with one client per line: user@host [identity-file]")
    parser.add_argument("--client-identity", default="", help="Private key for the clients: one for all, or comma-separated per client (default: --ssh-identity)")
    parser.add_argument("-r", "--resolver", default="16.50.166.15", help="Resolver IP/hostname as seen from the clients (default: 16.50.166.15)")
    parser.add_argument("-p", "--port", type=int, default=None, help="Resolver port (default: 53 for UDP/TCP, 853 for DoT/DoQ)")
    parser.add_argument("--protocols", default="UDP", help="Comma-separated client protocols: UDP, TCP, DoT, DoQ (default: UDP)")
    parser.add_argument("--algorithms", default="", help="Comma-separated list of algorithms (may be empty)")
    parser.add_argument("--locations", default="", help="Comma-separated list of locations (may be empty)")
    parser.add_argument("--domain", default="hydra-dns.au", help="Base domain (default: hydra-dns.au)")
    parser.add_argument("--prefix", default="q", help="Prefix of the first label (default: q -> q1-udp-0-5.<zone>)")
    parser.add_argument("--qtype", default="A", help="Query type (default: A)")
    parser.add_argument("--count", type=int, default=20, help="Queries per client per repeat (default: 20)")
    parser.add_argument("--repeat", type=int, default=1, help="Number of repeats (default: 1)")
    parser.add_argument("-n", "--processes", type=int, default=1, help="Parallel queries per client (default: 1 = one after another)")
    parser.add_argument("--sequential", action="store_true", help="Run the clients one after another instead of at the same time")
    parser.add_argument("--start-delay", type=float, default=3.0, help="Concurrent mode: seconds between dispatch and the common start time (default: 3)")
    parser.add_argument("--reuse-names", action="store_true", help="Use the same names in every repeat (later repeats hit the resolver cache)")
    parser.add_argument("--spread", type=int, default=5, help="Seconds between combinations (default: 5)")
    parser.add_argument("--timeout", type=int, default=10, help="kdig +timeout in seconds (default: 10)")
    parser.add_argument("--retry", type=int, default=None, help="kdig +retry (default: kdig's default)")
    parser.add_argument("--nodnssec", action="store_true", help="Do not set the DO bit (+dnssec)")
    parser.add_argument("--no-tcp-fallback", "--noretry", dest="no_tcp_fallback", action="store_true",
                        help="Do not retry over TCP when a UDP answer is truncated (kdig +ignore)")
    parser.add_argument("--warmup-tries", type=int, default=5, help="Tries of the warm-up query (default: 5)")
    parser.add_argument("-d", "--description", default="", help="Free text stored in the json")
    parser.add_argument("--output-dir", default=".", help="Directory for results and downloaded data (default: cwd)")
    parser.add_argument("--analyze", action="store_true", help="Summarise and plot the results (analyze_ripe.py) afterwards")
    parser.add_argument("--check-only", action="store_true", help="Only check the clients (tools, kdig QUIC/TLS support, clock, a test query per protocol) and exit")
    parser.add_argument("--yes", action="store_true", help="Do not ask for confirmation")
    add_server_args(parser)
    args = parser.parse_args()
    apply_server_args(args)
    args.algorithms = [a.strip() for a in args.algorithms.split(",") if a.strip()]
    args.locations = [l.strip() for l in args.locations.split(",") if l.strip()]
    protocols = {p.lower(): p for p in PROTOCOLS}
    args.protocols = [protocols.get(p.strip().lower()) or parser.error("unknown protocol %s" % p)
                      for p in args.protocols.split(",") if p.strip()]
    args.clients_list = parse_clients(args)
    if not args.clients_list:
        parser.error("no clients given (--clients or --clients-file)")
    if args.count < 1 or args.repeat < 1 or args.processes < 1:
        parser.error("--count, --repeat and --processes must be at least 1")
    return args


def main():
    args = parse_args()
    clients = args.clients_list
    combinations = [(a, l, p) for a in (args.algorithms or [""])
                    for l in (args.locations or [""]) for p in args.protocols]

    print("Configuration:")
    print("  Clients:      %s" % ", ".join("%s=%s" % (c["name"], c["host"]) for c in clients))
    print("  Resolver:     %s (port %s)" % (args.resolver, args.port or "53/853 by protocol"))
    print("  Combinations: %d (algorithms %s x locations %s x protocols %s)" % (
        len(combinations), args.algorithms or "none", args.locations or "none", args.protocols))
    print("  Queries:      %d per client x %d repeat(s), %d in parallel per client, clients %s" % (
        args.count, args.repeat, args.processes, "one after another" if args.sequential else "at the same time"))
    print("  DNSSEC (DO):  %s, TCP fallback: %s, timeout %ds" % (
        not args.nodnssec, not args.no_tcp_fallback, args.timeout))
    a, l, p = combinations[0]
    print("  Example name: %s" % query_names(args, clients[0]["index"], a, l, p, 0)[0])
    print("  Total:        %d queries" % (len(combinations) * len(clients) * args.count * args.repeat))
    if args.check_only:
        ready, _ = check_clients(args, clients)
        print("All clients are ready" if ready else "Not all clients are ready")
        sys.exit(0 if ready else 1)
    if not args.yes and input("Press Y/y to confirm and run the experiment: ").lower() != "y":
        print("Experiment cancelled by user")
        return

    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    out_dir = Path(args.output_dir) / ("%s-%s" % (args.label, timestamp))
    out_dir.mkdir(parents=True, exist_ok=True)

    # fail fast: every client reachable and ready (tools, kdig QUIC/TLS
    # support, a working test query per protocol), servers reachable
    ready, checks = check_clients(args, clients)
    if not ready:
        sys.exit("Aborting: not all clients are ready (see the errors above)")
    servers = ServerMonitoring(args)
    if not servers.check_connections():
        sys.exit(1)

    corefiles = servers.fetch_corefiles(out_dir)
    metadata = {k: v for k, v in vars(args).items() if k not in ("clients_list",)}
    metadata.update({"timestamp": timestamp, "clients": clients, "corefiles": corefiles,
                     "client_checks": [{k: v for k, v in r.items() if k != "client"} for r in checks],
                     "combinations": ["-".join(x for x in c if x) for c in combinations]})
    meta_path = out_dir / ("%s-%s.json" % (args.label, timestamp))
    meta_path.write_text(json.dumps(metadata, indent=2, default=str))

    servers.start()
    dfs = []
    try:
        for index, (algorithm, location, protocol) in enumerate(combinations):
            if index > 0 and args.spread > 0:
                time.sleep(args.spread)
            print("=== Combination %d/%d: algorithm=%s location=%s protocol=%s ===" % (
                index + 1, len(combinations), algorithm or "none", location or "none", protocol))
            df = run_combination(args, clients, algorithm, location, protocol, out_dir, timestamp)
            if df is not None:
                dfs.append(df)
    except KeyboardInterrupt:
        print("Interrupted, stopping monitoring...")
        servers.stop()
        sys.exit(1)

    servers.stop_and_download(out_dir)

    if not dfs:
        print("Warning: no results were collected")
        return
    df_all = pd.concat(dfs, ignore_index=True)
    results = out_dir / ("%s-%s.csv" % (args.label, timestamp))
    df_all.to_csv(results, index=False)
    print("Experiment finished: %d queries, results in %s" % (len(df_all), results))
    if args.analyze:
        from analyze_ripe import analyze
        analyze(df_all, str(out_dir / "plots"))


if __name__ == "__main__":
    main()
