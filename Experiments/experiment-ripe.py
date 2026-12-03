"""
Orchestrates RIPE Atlas DNS experiments against the PQC CoreDNS testbed.

For every algorithm x location combination it creates RIPE Atlas DNS
measurements querying [prefix].[algorithm]-[location].[domain] (the middle
part is omitted when algorithm/location are not set). Combinations run
sequentially: one combination is waited on before the next one starts.

Measurement modes:
  one-off   (--mode oneoff):   one measurement per iteration i, querying
              [prefix][i].[algorithm]-[location].[domain]. --wait waits for
              each measurement before starting the next (default: False),
  recurring (--mode recurring): a single measurement with --repeats repeats;
              start/end are calculated from --interval (default: 120s) and
              --repeat-spread (default: same as interval).

Probe selection (--nr-probes, or --probes / --reuse-id):
  random probes filtered by --probe-location (WW, a region such as
  South-East, or a comma-separated list of country codes), reusing the
  default stable-IPv4 tags, or probes of a previous measurement, or a
  hardcoded list of probe ids. With random probes only the very first
  measurement gets random probes; its probe ids are then pinned and used for
  all further iterations and algorithm/location combinations, so every
  domain is measured from the same probes.

At most --max-active (default: 20) measurements are active at the same time.

Optionally the script SSHes into the resolver (--resolver-ssh) and the
nameserver (--nameserver-ssh) to download the active CoreFile + config.json,
starts monitor-process.sh (fallback: monitor-v2.sh) there, and after all
measurements finished stops the monitoring and downloads coredns.txt,
cpu/mem/net logs, the pcap and the CoreFiles into --output-dir.

Results are polled (not blindly waited on) via get_ripe_results and stored
per combination as CSV (plus one combined CSV); --analyze writes a summary
and plots via analyze_ripe.py.
"""

import os
import re
import sys
import shlex
import json
import time
import argparse
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import dns.resolver
import pandas as pd
from dotenv import load_dotenv
from ripe.atlas.cousteau import (
  Dns,
  AtlasSource,
  AtlasCreateRequest,
  AtlasStopRequest,
)

from get_ripe_results import (
  FAILED_STATUSES,
  get_measurement,
  get_assigned_probe_count,
  is_measurement_finished,
  probe_ids_of,
  scheduled_probe_count,
  status_name,
  wait_for_measurement_finished,
  wait_for_results,
  get_measurements_with_metadata,
  save_to_csv,
)

load_dotenv()
ATLAS_API_KEY = os.getenv("ATLAS_API_KEY")

# optional private key used for all ssh/scp calls (set via --ssh-identity)
SSH_IDENTITY = None

# where the monitor scripts are searched on the remote hosts (first match);
# the repository is normally checked out as ~/pqc-coredns-testbed
DEFAULT_MONITOR_DIRS = ["~/pqc-coredns-testbed/scripts", "~/pqc-coredns/testbed/scripts"]

MAX_ACTIVE_MEASUREMENTS = 20
DEFAULT_PROBE_TAGS = {
    "include": ["system-ipv4-works", "system-ipv4-stable-30d"],
    "exclude": ["system-v2", "system-v1"],
}
# Atlas "area" source values usable as random-probe locations
KNOWN_AREAS = {"WW", "West", "North-Central", "South-Central", "North-East", "South-East"}


# ---------------------------------------------------------------------------
# query name construction
# ---------------------------------------------------------------------------

def build_query_name(domain, prefix="", algorithm="", location="", iteration=None,
                     probe_id=None, use_probe_macro=False):
    """Build [prefix][iteration].[algorithm]-[location].[domain].

    - prefix defaults to the $p macro (probe id, needs use_macros=True on the
      measurement) when not given; probe_id is only used for explicit
      per-probe query names
    - iteration appends a consecutive number to the prefix: test -> test3
    - the [algorithm]-[location] middle part is omitted if both are empty
    - convert to lower and replace _ with -
    """
    label = prefix
    if not label:
        if probe_id is not None:
            label = str(probe_id)
        elif use_probe_macro:
            label = "$p"
    if iteration is not None:
        label = "%s%d" % (label, iteration)
    middle = "-".join(part for part in [algorithm, location] if part)
    labels = [part for part in [label, middle] if part]
    if not labels:
        return domain
    return ("%s.%s" % (".".join(labels), domain)).replace("_", "-").lower()


def uses_macros(query_name):
    """True when the query name contains an Atlas macro ($p/$r/$t)."""
    return any(macro in query_name for macro in ("$p", "$r", "$t"))


# ---------------------------------------------------------------------------
# probe selection
# ---------------------------------------------------------------------------

def describe_sources(sources):
    """Human-readable description of the probe sources (filter)."""
    lines = []
    for s in sources:
        tags = getattr(s, "tags", None) or {}
        tag_str = "include=%s exclude=%s" % (tags.get("include", []), tags.get("exclude", []))
        lines.append("type=%s value=%s requested=%s tags: %s" % (
            getattr(s, "type", "?"), getattr(s, "value", "?"),
            getattr(s, "requested", "?"), tag_str))
    return lines


def get_assigned_probes(msm_id):
    """Return the list of probe ids Atlas assigned to a measurement."""
    return probe_ids_of(get_measurement(msm_id, with_probes=True))


def format_ids(ids, limit=10):
    """Short representation of a (possibly huge) probe id list."""
    ids = list(ids)
    if len(ids) <= limit:
        return str(ids)
    return "[%s, ... (%d more)]" % (", ".join(map(str, ids[:limit])), len(ids) - limit)


def save_probe_ids(out_dir, name, ids):
    """Write a full probe id list (one id per line) and return the path."""
    if out_dir is None:
        return None
    path = Path(out_dir) / ("probes-%s.txt" % name)
    path.write_text("".join("%d\n" % i for i in sorted(ids)))
    return path


def compare_with_pinned(ids, pinned, what):
    """Print how a set of probe ids relates to the pinned probes."""
    if not pinned:
        return
    ids, pinned = set(ids), set(pinned)
    outside = ids - pinned
    missing = pinned - ids
    print("  %s: %d/%d pinned probes present, %d not pinned%s%s" % (
        what, len(ids & pinned), len(pinned), len(outside),
        ("; missing: %s" % format_ids(sorted(missing))) if missing else "",
        ("; NOT PINNED: %s" % format_ids(sorted(outside))) if outside else ""))


def print_assigned_probes(msm_id, requested=None, pinned=None, out_dir=None,
                          timeout=300, poll_interval=10, stable_polls=6):
    """Wait until Atlas finished scheduling the probes of a measurement,
    print a summary and return (probe ids, scheduled count, status).

    Scheduling is asynchronous and gradual: right after creation the
    measurement is "Specified", and while it is "Scheduled" probes_scheduled
    keeps growing (e.g. 827 -> 999 of 1000). So wait until the requested
    number is reached, the count did not change for `stable_polls` polls, or
    the timeout expires. The probe id list is only returned with
    ?optional_fields=probes, in no particular order.
    """
    deadline = time.time() + timeout
    ids, count, status = [], 0, ""
    last_count, unchanged = None, 0
    while True:
        m = get_measurement(msm_id, with_probes=True)
        if m is not None:
            ids = probe_ids_of(m)
            count = max(scheduled_probe_count(m), len(ids))
            status = status_name(m)
            if status.lower() in FAILED_STATUSES:
                break
            if requested and count >= requested:
                break
            if count and count == last_count:
                unchanged += 1
                if unchanged >= stable_polls:
                    break
            else:
                unchanged = 0
            last_count = count
        if time.time() >= deadline:
            break
        time.sleep(poll_interval)

    path = save_probe_ids(out_dir, msm_id, ids) if ids else None
    print("Measurement %s (status: %s): %d probes scheduled (requested %s): %s%s" % (
        msm_id, status or "unknown", count, requested,
        format_ids(ids) if ids else "probe id list not available yet",
        (" -> full list in %s" % path) if path else ""))
    if ids:
        compare_with_pinned(ids, pinned, "scheduled probes")
    if requested and 0 < count < requested:
        print("WARNING: measurement %s: only %d/%d probes scheduled" % (msm_id, count, requested))
    elif requested and count == 0 and status.lower() not in FAILED_STATUSES:
        print("WARNING: Atlas did not report scheduled probes for measurement %s within %ds"
              % (msm_id, timeout))
    return ids, count, status


def verify_result_probes(df, requested, msm_id, pinned=None):
    """Check on the actual results which probes reported (creation-time
    counts only say what Atlas scheduled)."""
    if df is None or not requested:
        return
    reported = set(int(x) for x in df["prb_id"].dropna().unique()) if "prb_id" in df.columns else set()
    n = len(reported)
    if n >= requested:
        print("Probe check OK for measurement %s: %d/%d probes reported results" % (msm_id, n, requested))
    else:
        print("WARNING: measurement %s: only %d/%d probes reported results" % (msm_id, n, requested))
    compare_with_pinned(reported, pinned, "probes with results")


class ProbeSelection:
    """The probe sources shared by all measurements of an experiment.

    With random probes (area/country filter) only the very first measurement
    gets random probes; right after it is created its probe ids are pinned
    and every later measurement (further iterations and all following
    algorithm/location combinations) uses exactly those probes."""

    def __init__(self, sources, random):
        self.sources = sources
        self.random = random
        self.pinned = None   # probe ids once pinned

    @property
    def requested(self):
        return sum(int(getattr(src, "requested", 0) or 0) for src in self.sources)

    def pin_from(self, msm_id, ids, timeout, poll_interval, out_dir=None):
        """Pin the probes of the first (random) measurement (`ids`: its
        scheduled probe ids, may be empty when Atlas did not publish them)."""
        if not self.random or self.pinned is not None:
            return
        if not ids:
            # the probe id list is not always published right away; the
            # probes that delivered results are the ground truth
            print("Probe ids of measurement %s not published yet, waiting for its results "
                  "to pin the probes..." % msm_id)
            wait_for_measurement_finished(msm_id, timeout=timeout, poll_interval=poll_interval)
            df = wait_for_results(msm_id, timeout=timeout, poll_interval=poll_interval)
            if df is not None and "prb_id" in df.columns:
                ids = sorted(int(x) for x in df["prb_id"].dropna().unique())
        if ids:
            self.pinned = sorted(ids)
            self.sources = [AtlasSource(type="probes", value=",".join(map(str, self.pinned)),
                                        requested=len(self.pinned))]
            path = save_probe_ids(out_dir, "pinned", self.pinned)
            print("Pinned %d probes of measurement %s for all further measurements%s" % (
                len(self.pinned), msm_id, (" (list in %s)" % path) if path else ""))
        else:
            # last resort: let Atlas reuse the probes of that measurement
            self.sources = [AtlasSource(type="msm", value=msm_id, requested=self.requested)]
            self.pinned = []
            print("WARNING: could not determine the probe ids of measurement %s; further "
                  "measurements reuse its probes via an msm source" % msm_id)


def build_sources(nr_probes, probe_location="WW", reuse_id=0, probes=None, tags=None):
    """Build the list of AtlasSource objects (order of preference: explicit
    probe list, reuse of a previous measurement, random probes by location)."""
    tags = tags or DEFAULT_PROBE_TAGS
    probes = probes or []
    if len(probes) > 0:
        print("Using %d probes from list %s" % (len(probes), probes))
        return [AtlasSource(type="probes", value=",".join(map(str, probes)), requested=len(probes))]
    if reuse_id > 0:
        print("Using %d probes from measurement %d" % (nr_probes, reuse_id))
        return [AtlasSource(type="msm", value=reuse_id, requested=nr_probes)]
    if probe_location == "WW":
        print("Using %d random probes world-wide" % nr_probes)
        return [AtlasSource(type="area", value="WW", requested=nr_probes, tags=tags)]
    if probe_location in KNOWN_AREAS:
        print("Using %d random probes from area %s" % (nr_probes, probe_location))
        return [AtlasSource(type="area", value=probe_location, requested=nr_probes, tags=tags)]
    countries = [c.strip() for c in probe_location.split(",") if c.strip()]
    n = nr_probes // len(countries)
    r = nr_probes % len(countries)
    sources = []
    for index, c in enumerate(countries):
        # spread the remainder over the first countries; Atlas rejects
        # sources with requested=0
        requested = n + (1 if index < r else 0)
        if requested == 0:
            continue
        print("Using %d random probes from country %s" % (requested, c))
        sources.append(AtlasSource(type="country", value=c, requested=requested, tags=tags))
    return sources


# ---------------------------------------------------------------------------
# measurement creation / running
# ---------------------------------------------------------------------------

def build_dns_definition(domain, resolver, description, port=53,
                         interval=None, spread=None, use_macros=False):
    kwargs = dict(
        af=4,
        description=description,
        query_class="IN",
        query_type="A",
        query_argument=domain,
        target=resolver,
        port=port,
        use_probe_resolver=False,
        set_rd_bit=True,
        set_nsid_bit=True,
        udp_payload_size=1232,
    )
    if interval is not None:
        kwargs["interval"] = interval
    if spread is not None:
        kwargs["spread"] = spread
    if use_macros:
        kwargs["use_macros"] = True
    return Dns(**kwargs)


def create_measurement(definitions, sources, is_oneoff=True, start_time=None, stop_time=None):
    """Create a measurement and return the list of measurement ids (or None)."""
    atlas_request = AtlasCreateRequest(
        key=ATLAS_API_KEY,
        measurements=definitions,
        sources=sources,
        is_oneoff=is_oneoff,
        start_time=start_time,
        stop_time=stop_time,
    )
    (is_success, response) = atlas_request.create()
    if is_success:
        ids = response["measurements"]
        print("Created measurement(s) %s" % (ids,))
        return ids
    print("Request failed: %s" % (response,))
    return None


def stop_measurement(msm_id):
    (is_success, response) = AtlasStopRequest(key=ATLAS_API_KEY, msm_id=msm_id).create()
    if is_success:
        print("Stopped measurement %s" % (msm_id,))
    else:
        print("Could not stop measurement %s: %s" % (msm_id, response))


class TestQueryFailed(Exception):
    """Raised when the cache warm-up test query fails; aborts the experiment."""


class MeasurementCreationFailed(Exception):
    """Raised when Atlas refuses to create a measurement; aborts the experiment."""


def send_test_query(resolver, domain, port=53, tries=5, retry_delay=2):
    """Send a plain DNS query (outside of RIPE) so the zone is cached.
    Retries up to `tries` times. Returns True on success, False on failure."""
    custom_resolver = dns.resolver.Resolver()
    custom_resolver.nameservers = [resolver]
    custom_resolver.port = port
    for attempt in range(1, tries + 1):
        try:
            custom_resolver.resolve(domain, 'A')
            print("Test query for %s via %s:%d succeeded (attempt %d/%d)" % (
                domain, resolver, port, attempt, tries))
            return True
        except Exception as e:
            print("Test query for %s via %s:%d failed (attempt %d/%d): %s" % (
                domain, resolver, port, attempt, tries, e))
            if attempt < tries:
                time.sleep(retry_delay)
    return False


def wait_and_collect(msm_id, label, algorithm, location, timeout, poll_interval):
    """Poll until the measurement has results, then return them as dataframe."""
    expected = get_assigned_probe_count(msm_id)
    return wait_for_results(msm_id, label=label, algorithm=algorithm,
                            strategy=location, expected_results=expected,
                            timeout=timeout, poll_interval=poll_interval)


def run_combination(algorithm, location, args, probes, out_dir, timestamp, active_ids):
    """Run all measurements for one algorithm x location combination.

    `probes` (ProbeSelection) is shared by all combinations: random probes are
    only drawn for the first measurement, later ones reuse its probes. Combinations are executed sequentially by the caller;
    within a combination at most args.max_active measurements run at the same
    time. Returns (measurement ids, results dataframe or None) for this
    combination.
    """
    combo_label = "-".join(part for part in [algorithm, location] if part)
    created_ids = []
    requested_by_msm = {}
    description = '%s {"label": "%s", "algorithm": "%s", "strategy": "%s"}' % (
        args.description, args.label, algorithm, location)

    def wait_for_active_slot():
        """Block until fewer than max_active measurements are unfinished."""
        while len(active_ids) >= args.max_active:
            for msm_id in list(active_ids):
                if is_measurement_finished(msm_id):
                    active_ids.discard(msm_id)
            if len(active_ids) >= args.max_active:
                time.sleep(args.poll_interval)

    def launch(domain, is_oneoff, duration=None,
               interval=None, spread=None):
        wait_for_active_slot()
        definition = build_dns_definition(domain, args.resolver, description,
                                          port=args.port, interval=interval, spread=spread,
                                          use_macros=uses_macros(domain))
        # warm the cache with a literal name of this combination; $p macros
        # are not resolvable here. abort the experiment if the test query fails
        warmup = build_query_name(args.domain, prefix="test", algorithm=algorithm,
                                  location=location)
        if not send_test_query(args.resolver, warmup, port=args.port):
            print("test query for %s failed. Skipping..." % warmup)
        else:
            start_time = stop_time = None
            if duration is not None:
                # computed right before creation (after waiting for a slot and
                # the warm-up query) and slightly in the future, as Atlas rejects
                # start times in the past.
                # NOTE: cousteau converts times with calendar.timegm(), i.e. as
                # UTC, so pass naive UTC datetimes
                start_aware = datetime.now(timezone.utc) + timedelta(seconds=args.start_delay)
                stop_aware = start_aware + timedelta(seconds=duration)
                print("Recurring measurement window: start=%s stop=%s (local: %s -> %s)" % (
                    start_aware.isoformat(), stop_aware.isoformat(),
                    start_aware.astimezone().isoformat(), stop_aware.astimezone().isoformat()))
                start_time = start_aware.replace(tzinfo=None)
                stop_time = stop_aware.replace(tzinfo=None)
            ids = create_measurement([definition], probes.sources, is_oneoff=is_oneoff,
                                    start_time=start_time, stop_time=stop_time)
            if ids is None:
                raise MeasurementCreationFailed("could not create measurement for %s" % domain)
            created_ids.extend(ids)
            active_ids.update(ids)
            requested = probes.requested
            kept = []
            for msm_id in ids:
                scheduled, count, status = print_assigned_probes(
                    msm_id, requested=requested, pinned=probes.pinned, out_dir=out_dir)
                if status.lower() in FAILED_STATUSES:
                    print("WARNING: measurement %s could not run (status: %s), skipping it"
                          % (msm_id, status))
                elif args.missing_probes == "skip" and requested and count < requested:
                    print("Skipping measurement %s (--missing-probes skip)" % msm_id)
                    stop_measurement(msm_id)
                else:
                    kept.append(msm_id)
                    requested_by_msm[msm_id] = requested
                    probes.pin_from(msm_id, scheduled, args.timeout, args.poll_interval,
                                    out_dir=out_dir)
                    continue
                created_ids.remove(msm_id)
                active_ids.discard(msm_id)
            return kept[0] if kept else None

    # all measurements share the caller's sources; when no --prefix is given
    # the $p macro (probe id) is used as prefix via use_macros=True
    use_probe_macro = not args.prefix
    if args.mode == "recurring":
        # a single measurement whose start/end are calculated from the repeats
        spread = args.repeat_spread if args.repeat_spread is not None else args.interval
        domain = build_query_name(args.domain, prefix=args.prefix,
                                  algorithm=algorithm, location=location,
                                  use_probe_macro=use_probe_macro)
        launch(domain, is_oneoff=False,
               duration=args.interval * args.repeats,
               interval=args.interval, spread=spread)
    else:
        # one-off mode: one measurement per iteration (consecutive naming,
        # test1..testN)
        for i in range(1, args.iterations + 1):
            domain = build_query_name(args.domain, prefix=args.prefix,
                                      algorithm=algorithm, location=location,
                                      iteration=i, use_probe_macro=use_probe_macro)
            msm_id = launch(domain, is_oneoff=True)
            if msm_id is not None and args.wait:
                wait_for_measurement_finished(msm_id, timeout=args.timeout,
                                              poll_interval=args.poll_interval)
                active_ids.discard(msm_id)

    # wait for everything of this combination, then collect the results once
    dfs_results = []
    for msm_id in created_ids:
        wait_for_measurement_finished(msm_id, timeout=args.timeout, poll_interval=args.poll_interval)
        df = wait_and_collect(msm_id, args.label, algorithm, location,
                              args.timeout, args.poll_interval)
        verify_result_probes(df, requested_by_msm.get(msm_id), msm_id, pinned=probes.pinned)
        if df is not None:
            dfs_results.append(df)
        active_ids.discard(msm_id)

    if not dfs_results:
        return created_ids, None
    df_results = pd.concat(dfs_results, ignore_index=True)
    # always add the columns, also when algorithm/location are empty
    df_results["algorithm"] = algorithm
    df_results["strategy"] = location
    df_results["label"] = args.label
    name = combo_label or "results"
    save_to_csv(df_results.to_csv(index=False), timestamp, "%s-%s" % (args.label, name),
                "", "", directory=str(out_dir))
    return created_ids, df_results


# ---------------------------------------------------------------------------
# SSH helpers (resolver / nameserver)
# ---------------------------------------------------------------------------

def _ssh_options(identity=None):
    """Common ssh options; includes the identity file when one is set
    (per-host identity via --resolver-ssh-identity/--nameserver-ssh-identity,
    falling back to --ssh-identity)."""
    options = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=10"]
    key = identity or SSH_IDENTITY
    if key:
        options += ["-i", os.path.expanduser(key)]
    return options


def check_ssh_connection(host, identity=None):
    """Fail fast with a clear message when no ssh connection can be established."""
    cmd = ["ssh"] + _ssh_options(identity) + [host, "true"]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        print("Error: could not establish an ssh connection to %s: %s" % (host, result.stderr.strip()))
        return False
    return True


def ssh_run(host, command, input_text=None, identity=None):
    """Run a command on a remote host via ssh, return (returncode, stdout, stderr)."""
    cmd = ["ssh"] + _ssh_options(identity) + [host, command]
    result = subprocess.run(cmd, capture_output=True, text=True, input=input_text)
    return result.returncode, result.stdout.strip(), result.stderr.strip()


def scp_from(host, remote_path, local_path, identity=None):
    cmd = ["scp"] + _ssh_options(identity) + ["%s:%s" % (host, remote_path), str(local_path)]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        print("scp failed for %s:%s: %s" % (host, remote_path, result.stderr.strip()))
        return False
    return True


def parse_conf_arg(args):
    """Return the -conf value from a coredns argument list. Go flags accept
    '-conf X', '-conf=X', '--conf X' and '--conf=X' (the systemd units in
    this repo use -conf=/path/CoreFile)."""
    for i, arg in enumerate(args):
        if arg in ("-conf", "--conf"):
            return args[i + 1] if i + 1 < len(args) else None
        for flag in ("-conf=", "--conf="):
            if arg.startswith(flag):
                return arg[len(flag):]
    return None


def find_remote_coredns_dir(host, identity=None):
    """(CoreFile directory, CoreFile name) of the running coredns, or None."""
    found = find_remote_coredns(host, identity=identity)
    return (found["dir"], found["file"]) if found else None


def find_remote_coredns(host, identity=None):
    """Find the running coredns and the CoreFile it uses, from
    /proc/<pid>/cmdline (+ cwd for a relative path).
    Returns {"pid", "dir", "file"} or None."""
    rc, out, err = ssh_run(host, "for pid in $(pgrep -x coredns); do "
                                 "echo \"PID $pid\"; "
                                 "echo \"CWD $(readlink /proc/$pid/cwd 2>/dev/null || sudo -n readlink /proc/$pid/cwd 2>/dev/null)\"; "
                                 "tr '\\0' '\\n' < /proc/$pid/cmdline | sed 's/^/ARG /'; done",
                           identity=identity)
    procs = []
    for line in out.splitlines():
        key, _, value = line.partition(" ")
        if key == "PID":
            procs.append({"pid": value, "cwd": "", "args": []})
        elif procs and key == "CWD":
            procs[-1]["cwd"] = value
        elif procs and key == "ARG":
            procs[-1]["args"].append(value)
    if not procs:
        print("No running coredns process found on %s%s" % (host, (": " + err) if err else ""))
        return None
    if len(procs) > 1:
        print("Warning: %d coredns processes on %s, using pid %s" % (len(procs), host, procs[0]["pid"]))
    proc = procs[0]
    conf = parse_conf_arg(proc["args"])
    if not conf:
        # coredns without -conf reads ./Corefile from its working directory
        conf = "Corefile"
    if not conf.startswith("/"):
        if not proc["cwd"]:
            print("coredns on %s uses relative config %s, but its working directory is unknown" % (host, conf))
            return None
        conf = os.path.join(proc["cwd"], conf)
    return {"pid": proc["pid"], "dir": os.path.dirname(conf), "file": os.path.basename(conf)}


def fetch_remote_corefile(host, dest_dir, tag, identity=None):
    """Download the active CoreFile and the settings json (config.json) of a
    remote coredns into dest_dir, renamed to indicate the origin."""
    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    found = find_remote_coredns_dir(host, identity=identity)
    if found is None:
        print("Could not determine active CoreFile on %s" % host)
        return False
    remote_dir, corefile_name = found
    print("Active CoreFile on %s: %s/%s" % (host, remote_dir, corefile_name))
    ok = scp_from(host, os.path.join(remote_dir, corefile_name),
                  dest_dir / ("Corefile.%s" % tag), identity=identity)
    rc, out, err = ssh_run(host, "ls %s/*.json 2>/dev/null | head -1" % shlex.quote(remote_dir), identity=identity)
    if rc == 0 and out:
        ok &= scp_from(host, out, dest_dir / ("config.%s.json" % tag), identity=identity)
    return ok


def _remote_path(path):
    """Quote a remote path for the shell while keeping a leading ~ expandable."""
    if path == "~":
        return "~"
    if path.startswith("~/"):
        return "~/" + shlex.quote(path[2:])
    return shlex.quote(path)


def _monitor_files(label):
    return "/tmp/monitor-%s.out" % label, "/tmp/monitor-%s.pid" % label


def locate_remote_script(host, script, dirs, identity=None):
    """Return the first path dirs/script that exists on the host, or None."""
    for d in dirs:
        path = "%s/%s" % (d.rstrip("/"), script)
        rc, out, err = ssh_run(host, "test -f %s && echo ok" % _remote_path(path), identity=identity)
        if rc == 0 and out == "ok":
            return path
    return None


def start_remote_monitor(host, label, interval=1, pcap=True, script="monitor-process.sh",
                         fallback_script="monitor-v2.sh", monitor_dirs=None,
                         identity=None, startup_wait=5):
    """Start the monitoring script on a remote host in the background and
    verify that it is actually running. Returns the pid, or None when it
    could not be started (the reason is printed).

    The scripts ask for confirmation, so 'y' is fed on stdin. They are run
    with 'bash <script>', so they do not need to be executable."""
    monitor_dirs = monitor_dirs or list(DEFAULT_MONITOR_DIRS)
    coredns = find_remote_coredns(host, identity=identity)
    if coredns is None:
        print("Monitoring on %s: cannot determine the coredns config directory" % host)
        return None
    conf_dir = coredns["dir"]
    out_file, pid_file = _monitor_files(label)

    if pcap:
        rc, _, _ = ssh_run(host, "[ \"$(id -u)\" -eq 0 ] || sudo -n true", identity=identity)
        if rc != 0:
            print("Warning: passwordless sudo is not available on %s; the pcap capture will fail" % host)

    attempts = []
    path = locate_remote_script(host, script, monitor_dirs, identity=identity)
    if path:
        # no -r: coredns does all its work in threads (counted via the
        # process), and short-lived children would only add noise
        attempts.append((path, "coredns -i %d -c %s %s -l %s" % (
            interval, shlex.quote(conf_dir), "-p" if pcap else "", shlex.quote(label))))
    else:
        print("Monitoring on %s: %s not found in %s" % (host, script, ", ".join(monitor_dirs)))
    fallback = locate_remote_script(host, fallback_script, monitor_dirs, identity=identity)
    if fallback:
        attempts.append((fallback, "-c %s -i %d %s -l %s" % (
            shlex.quote(conf_dir), interval, "-p" if pcap else "", shlex.quote(label))))
    elif fallback_script:
        print("Monitoring on %s: %s not found in %s" % (host, fallback_script, ", ".join(monitor_dirs)))

    for path, script_args in attempts:
        cmd = ("printf 'y\\n' | nohup bash %s %s > %s 2>&1 & echo $!"
               % (_remote_path(path), script_args, out_file))
        rc, out, err = ssh_run(host, cmd, identity=identity)
        pid = out.splitlines()[-1].strip() if rc == 0 and out else ""
        if not pid.isdigit():
            print("Monitoring on %s: could not launch %s: %s" % (host, path, err or out))
            continue
        # the launch itself always "succeeds"; give the script time to run
        # its checks and verify that it is still alive and created its folder
        time.sleep(startup_wait)
        rc, status, _ = ssh_run(host, "kill -0 %s 2>/dev/null && echo alive || echo dead; "
                                      "ls -dt %s/experiment_%s_* 2>/dev/null | head -1"
                                % (pid, shlex.quote(conf_dir), shlex.quote(label)), identity=identity)
        lines = status.splitlines()
        alive = bool(lines) and lines[0] == "alive"
        exp_dir = lines[1] if len(lines) > 1 else ""
        _, log, _ = ssh_run(host, "tail -n 20 %s 2>/dev/null" % out_file, identity=identity)
        if not alive:
            print("Monitoring on %s: %s exited right after starting. Output:\n  %s" % (
                host, path, "\n  ".join(log.splitlines()) or "(no output)"))
            continue
        if not exp_dir:
            print("Warning: %s runs on %s (pid %s) but no experiment folder was created yet" % (path, host, pid))
        ssh_run(host, "echo %s > %s" % (pid, pid_file), identity=identity)
        print("Monitoring started on %s with %s (pid %s, folder %s)" % (host, path, pid, exp_dir or "?"))
        if exp_dir:
            check_monitored_pids(host, exp_dir, coredns, identity=identity)
        if pcap:
            _, tcpdump_log, _ = ssh_run(host, "cat %s/tcpdump.log 2>/dev/null" % shlex.quote(exp_dir),
                                        identity=identity) if exp_dir else (0, "", "")
            if "listening on" not in tcpdump_log:
                print("Warning: tcpdump on %s does not seem to capture: %s" % (
                    host, tcpdump_log.strip() or "no tcpdump.log yet"))
        return pid
    print("Could not start monitoring on %s" % host)
    return None


def check_monitored_pids(host, exp_dir, coredns, identity=None):
    """Verify from the monitor's monitor.log that it monitors the coredns
    process whose CoreFile was downloaded (and nothing else)."""
    rc, log, _ = ssh_run(host, "cat %s/monitor.log 2>/dev/null" % shlex.quote(exp_dir), identity=identity)
    monitored = []
    for line in log.splitlines():
        if "WARNING" in line:
            break   # only the start-up block describes the initial processes
        if "monitored pids:" in line:
            monitored = line.split("monitored pids:", 1)[1].split()
        elif "pid=" in line or "cpu source:" in line or "rx/tx:" in line:
            print("  monitor: %s" % line.split("] ", 1)[-1].strip())
    if not monitored:
        print("WARNING: %s: monitor.log does not list the monitored pids "
              "(old monitor-process.sh on the host? run git pull there)" % host)
    elif monitored == [coredns["pid"]]:
        print("  monitor check OK: it monitors coredns pid %s (%s/%s)" % (
            coredns["pid"], coredns["dir"], coredns["file"]))
    elif coredns["pid"] in monitored:
        print("WARNING: %s: monitor watches pids %s, which includes child processes of "
              "coredns pid %s" % (host, monitored, coredns["pid"]))
    else:
        print("WARNING: %s: monitor watches pids %s, but the coredns using %s/%s is pid %s" % (
            host, monitored, coredns["dir"], coredns["file"], coredns["pid"]))


def report_monitor_warnings(host, label, identity=None):
    """Print the warnings the monitor logged (pid changes, process ended)."""
    found = find_remote_coredns_dir(host, identity=identity)
    if found is None:
        return
    rc, out, _ = ssh_run(host, "d=$(ls -dt %s/experiment_%s_* 2>/dev/null | head -1); "
                               "[ -n \"$d\" ] && grep -h WARNING \"$d/monitor.log\" 2>/dev/null"
                         % (shlex.quote(found[0]), shlex.quote(label)), identity=identity)
    for line in out.splitlines():
        print("  monitor on %s: %s" % (host, line.strip()))


def stop_remote_monitor(host, label, identity=None, timeout=15):
    """Stop the monitor script and wait until it finished its cleanup (so the
    pcap is complete before downloading).

    SIGTERM, not SIGINT: background jobs of a non-interactive shell ignore
    SIGINT, and the script cannot trap a signal that was ignored at start."""
    out_file, pid_file = _monitor_files(label)
    rc, pid, _ = ssh_run(host, "cat %s 2>/dev/null" % pid_file, identity=identity)
    pid = pid.strip()
    if not pid.isdigit():
        print("Monitoring on %s: no pid file %s, was it started?" % (host, pid_file))
        return False
    ssh_run(host, "kill -TERM %s 2>/dev/null" % pid, identity=identity)
    deadline = time.time() + timeout
    while time.time() < deadline:
        rc, out, _ = ssh_run(host, "kill -0 %s 2>/dev/null && echo alive || echo dead" % pid, identity=identity)
        if out == "dead":
            ssh_run(host, "rm -f %s" % pid_file, identity=identity)
            print("Monitoring stopped on %s" % host)
            report_monitor_warnings(host, label, identity=identity)
            return True
        time.sleep(1)
    print("Monitoring on %s did not stop within %ds, killing it" % (host, timeout))
    ssh_run(host, "pkill -KILL -P %s 2>/dev/null; kill -KILL %s 2>/dev/null; rm -f %s"
            % (pid, pid, pid_file), identity=identity)
    return False


def download_remote_monitor_data(host, label, dest_dir, tag, identity=None):
    """Download the newest experiment_* folder created by the monitor script."""
    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    out_file, _ = _monitor_files(label)
    scp_from(host, out_file, dest_dir / ("monitor.out.%s" % tag), identity=identity)
    found = find_remote_coredns_dir(host, identity=identity)
    if found is None:
        print("Cannot download monitor data from %s: config directory unknown" % host)
        return False
    conf_dir = found[0]
    rc, out, err = ssh_run(host, "ls -dt %s/experiment_%s_* 2>/dev/null | head -1"
                           % (shlex.quote(conf_dir), shlex.quote(label)), identity=identity)
    if rc != 0 or not out:
        print("No monitor output found on %s for label %s in %s" % (host, label, conf_dir))
        return False
    remote_dir = out
    rc, listing, err = ssh_run(host, "ls %s" % shlex.quote(remote_dir), identity=identity)
    ok = True
    files = [f.strip() for f in listing.splitlines() if f.strip()]
    for f in files:
        ok &= scp_from(host, os.path.join(remote_dir, f), dest_dir / ("%s.%s" % (f, tag)), identity=identity)
    print("Downloaded %d monitor file(s) from %s:%s" % (len(files), host, remote_dir))
    return ok


# ---------------------------------------------------------------------------
# description / analysis
# ---------------------------------------------------------------------------

def build_description(args, resolver_corefile=None, ns_corefile=None):
    """Generate a description stating the algorithms, experiment settings and
    a summary of the resolver and nameserver configuration."""
    lines = [
        "[Hydra DNS] PQC experiment",
        "Algorithms: %s" % (", ".join(args.algorithms) if args.algorithms else "none"),
        "Locations: %s" % (", ".join(args.locations) if args.locations else "none"),
        "Domain: %s" % args.domain,
        "Prefix: %s" % (args.prefix or "$p (probe-id macro)"),
        "Mode: %s" % args.mode,
        "Nr probes: %d" % args.nr_probes,
    ]
    if args.mode == "oneoff":
        lines.append("Iterations: %d (wait=%s)" % (args.iterations, args.wait))
    else:
        lines.append("Repeats: %d, interval: %ds, spread: %ds" % (
            args.repeats, args.interval, args.repeat_spread or args.interval))
    metadata = {
        "label": args.label,
        "algorithm": ",".join(args.algorithms),
        "location": ",".join(args.locations),
        "domain": args.domain,
        "mode": args.mode,
        "nr_probes": args.nr_probes,
    }
    if resolver_corefile:
        lines.append("Resolver CoreFile (%s):" % resolver_corefile)
        lines.extend("  " + l for l in Path(resolver_corefile).read_text().splitlines() if l.strip() and not l.startswith("#"))
    if ns_corefile:
        lines.append("Nameserver CoreFile (%s):" % ns_corefile)
        lines.extend("  " + l for l in Path(ns_corefile).read_text().splitlines() if l.strip() and not l.startswith("#"))
    return "\n".join(lines), metadata


def run_analysis(results, output_dir):
    """Summarise and plot the RIPE results (analyze_ripe.py). analyze.py /
    plot.py are meant for the local testbed output and do not understand
    RIPE Atlas results."""
    from analyze_ripe import analyze
    analyze(results, str(Path(output_dir) / "plots"))


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def parse_args():
    parser = argparse.ArgumentParser(description="Executes PQC experiments on RIPE Atlas")
    parser.add_argument("--algorithms", type=str, default="", help="Comma-separated list of algorithms (may be empty)")
    parser.add_argument("--locations", type=str, default="", help="Comma-separated list of locations (may be empty)")
    parser.add_argument("--domain", default="hydra-dns.au", help="Base domain (default: hydra-dns.au)")
    parser.add_argument("--prefix", default="", help="Query prefix (default: $p macro = probe id)")
    parser.add_argument("-r", "--resolver", default="16.50.166.15", help="DNS resolver IP or hostname (default: 16.50.166.15)")
    parser.add_argument("-p", "--port", type=int, default=53, help="Resolver port (default: 53)")
    parser.add_argument("-l", "--label", required=True, help="Label for the measurements/files")
    parser.add_argument("--spread", type=int, default=60, help="Seconds to spread combination starts over (default: 60)")
    parser.add_argument("--mode", choices=["oneoff", "recurring"], default="oneoff", help="Measurement mode (default: oneoff)")
    parser.add_argument("--iterations", type=int, default=10, help="oneoff: nr of consecutive measurements (default: 10)")
    parser.add_argument("--wait", action="store_true", help="Wait for a measurement to finish before starting the next (default: False)")
    parser.add_argument("--repeats", type=int, default=1, help="recurring: nr of repeats, end = start + interval*repeats (default: 1)")
    parser.add_argument("--interval", type=int, default=120, help="recurring: interval in seconds (default: 120)")
    parser.add_argument("--start-delay", type=int, default=60, help="recurring: start the measurement this many seconds after creation (default: 60)")
    parser.add_argument("--repeat-spread", type=int, default=None, help="recurring: spread in seconds (default: same as interval)")
    parser.add_argument("--nr-probes", type=int, default=5, help="Number of probes (max 1000, default: 5)")
    parser.add_argument("--probe-location", default="WW", help="WW, region (e.g. South-East) or comma-separated country codes (default: WW)")
    parser.add_argument("--reuse-id", type=int, default=0, help="Reuse probes from this measurement id (default: 0)")
    parser.add_argument("--probes", type=str, default="", help="Comma-separated list of probe ids")
    parser.add_argument("--missing-probes", choices=["warn", "skip"], default="warn",
                        help="When Atlas schedules fewer probes than requested: warn and keep the "
                             "measurement (default), or stop and skip it")
    parser.add_argument("--max-active", type=int, default=MAX_ACTIVE_MEASUREMENTS, help="Max active measurements at a time (default: 20)")
    parser.add_argument("--timeout", type=int, default=7200, help="Max seconds to wait for results per measurement (default: 7200)")
    parser.add_argument("--poll-interval", type=int, default=30, help="Seconds between status/result polls (default: 30)")
    parser.add_argument("-d", "--description", default="[Hydra DNS]", help="Base description")
    parser.add_argument("--output-dir", default=".", help="Directory for results and downloaded data (default: cwd)")
    parser.add_argument("--resolver-ssh", default="", help="SSH host of our resolver (enables CoreFile fetch + monitoring)")
    parser.add_argument("--nameserver-ssh", default="", help="SSH host of our nameserver, e.g. hydra-dns.au (optional)")
    parser.add_argument("--no-monitor", action="store_true", help="Do not start/stop remote monitoring")
    parser.add_argument("--monitor-script", default="monitor-process.sh", help="Monitoring script on the remote host")
    parser.add_argument("--monitor-dir", default="", help="Directory of the monitor scripts on the remote hosts (default: search %s)" % ", ".join(DEFAULT_MONITOR_DIRS).replace("%", "%%"))
    parser.add_argument("--monitor-fallback", default="monitor-v2.sh", help="Fallback monitoring script (system-wide)")
    parser.add_argument("--monitor-interval", type=int, default=1, help="Monitoring sample interval in seconds (default: 1)")
    parser.add_argument("--no-pcap", action="store_true", help="Do not capture a pcap while monitoring")
    parser.add_argument("--analyze", action="store_true", help="Summarise and plot the results (analyze_ripe.py) after the experiment")
    parser.add_argument("--ssh-identity", default="", help="Private key file used for ssh/scp (default: ssh agent/config)")
    parser.add_argument("--resolver-ssh-identity", default="", help="Private key for --resolver-ssh (default: --ssh-identity)")
    parser.add_argument("--nameserver-ssh-identity", default="", help="Private key for --nameserver-ssh (default: --ssh-identity)")
    parser.add_argument("--yes", action="store_true", help="Do not ask for confirmation")
    args = parser.parse_args()
    args.algorithms = [a.strip() for a in args.algorithms.split(",") if a.strip()]
    args.locations = [l.strip() for l in args.locations.split(",") if l.strip()]
    args.probe_list = [int(x.strip()) for x in args.probes.split(",") if x.strip()] if args.probes else []
    global SSH_IDENTITY
    SSH_IDENTITY = args.ssh_identity or None
    if args.nr_probes > 1000:
        parser.error("--nr-probes must be 1000 or less")
    if args.max_active > MAX_ACTIVE_MEASUREMENTS:
        parser.error("--max-active must be %d or less" % MAX_ACTIVE_MEASUREMENTS)
    if args.mode == "recurring" and args.repeat_spread is None:
        args.repeat_spread = args.interval
    return args


def preview_domains(args):
    """All query names that will be tested, per combination."""
    combinations = [(a, l) for a in (args.algorithms or [""]) for l in (args.locations or [""])]
    if not args.algorithms and not args.locations:
        combinations = [("", "")]
    use_probe_macro = not args.prefix
    preview = []
    for algorithm, location in combinations:
        if args.mode == "recurring":
            names = [build_query_name(args.domain, prefix=args.prefix, algorithm=algorithm,
                                      location=location, use_probe_macro=use_probe_macro)]
        else:
            names = [build_query_name(args.domain, prefix=args.prefix, algorithm=algorithm,
                                      location=location, iteration=i,
                                      use_probe_macro=use_probe_macro)
                     for i in range(1, args.iterations + 1)]
        preview.append(((algorithm, location), names))
    return preview


def main():
    args = parse_args()

    print("Configuration:")
    print(f"  Resolver:     {args.resolver}:{args.port}")
    print(f"  Domain:       {args.domain}")
    print(f"  Algorithms:   {args.algorithms or 'none'}")
    print(f"  Locations:    {args.locations or 'none'}")
    print(f"  Prefix:       {args.prefix or '$p (probe-id macro)'}")
    print(f"  Mode:         {args.mode}")
    if args.mode == "oneoff":
        print(f"  Iterations:   {args.iterations} (wait={args.wait})")
    else:
        print(f"  Repeats:      {args.repeats}, interval={args.interval}s, spread={args.repeat_spread}s")
    print(f"  Nr probes:    {args.nr_probes} (location filter: {args.probe_location})")
    print(f"  Spread:       {args.spread}s, max active: {args.max_active}")
    print(f"  Output dir:   {args.output_dir}")
    print("  Query names that will be tested:")
    for (algorithm, location), names in preview_domains(args):
        print("    [%s%s] %d name(s), e.g. %s" % (
            algorithm or "no-algorithm", "-" + location if location else "",
            len(names), ", ".join(names[:3]) + (" ..." if len(names) > 3 else "")))

    if not args.yes:
        user_input = input("Press Y/y to confirm and run the experiment: ")
        if user_input.lower() != 'y':
            print("Experiment cancelled by user")
            return

    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    out_dir = Path(args.output_dir) / ("%s-%s" % (args.label, timestamp))
    out_dir.mkdir(parents=True, exist_ok=True)

    # fail fast if an ssh host cannot be reached (per-host identity keys)
    resolver_identity = args.resolver_ssh_identity or args.ssh_identity or None
    nameserver_identity = args.nameserver_ssh_identity or args.ssh_identity or None
    if args.resolver_ssh and not check_ssh_connection(args.resolver_ssh, identity=resolver_identity):
        return
    if args.nameserver_ssh and not check_ssh_connection(args.nameserver_ssh, identity=nameserver_identity):
        return

    # build the probe sources once; the Atlas backend applies the
    # location/tag filters, so no client-side probe selection is needed
    sources = build_sources(args.nr_probes, probe_location=args.probe_location,
                            reuse_id=args.reuse_id, probes=args.probe_list)
    print("Probe source filter:")
    for line in describe_sources(sources):
        print("  " + line)
    if args.probe_list:
        print("Selected probes: %s" % (args.probe_list,))
    elif args.reuse_id > 0:
        reused = get_assigned_probes(args.reuse_id)
        print("Selected probes (from measurement %d): %s" % (args.reuse_id, reused))
    else:
        # area/country sources are only a request; Atlas assigns the
        # concrete probe ids to the first measurement, which are then reused
        print("Random probe selection: the first measurement gets random probes, "
              "all later measurements reuse exactly those probes")

    # fetch CoreFiles from resolver / nameserver
    resolver_corefile = None
    ns_corefile = None
    if args.resolver_ssh:
        if fetch_remote_corefile(args.resolver_ssh, out_dir, "resolver", identity=resolver_identity):
            resolver_corefile = str(out_dir / "Corefile.resolver")
    if args.nameserver_ssh:
        if fetch_remote_corefile(args.nameserver_ssh, out_dir, "nameserver", identity=nameserver_identity):
            ns_corefile = str(out_dir / "Corefile.nameserver")

    description, metadata = build_description(args, resolver_corefile, ns_corefile)
    metadata["measurements"] = []
    (out_dir / ("%s-%s.json" % (args.label, timestamp))).write_text(json.dumps(metadata, indent=2))
    print(description)

    # start monitoring
    # (abort before any Atlas measurement is created when it cannot start,
    # an experiment without the server-side data is of little use)
    if not args.no_monitor:
        monitor_dirs = [args.monitor_dir] if args.monitor_dir else None
        started = []
        failed = []
        for host, identity in [(args.resolver_ssh, resolver_identity),
                               (args.nameserver_ssh, nameserver_identity)]:
            if not host:
                continue
            pid = start_remote_monitor(host, args.label, interval=args.monitor_interval,
                                       pcap=not args.no_pcap, script=args.monitor_script,
                                       fallback_script=args.monitor_fallback,
                                       monitor_dirs=monitor_dirs, identity=identity)
            (started if pid else failed).append((host, identity))
        if failed:
            for host, identity in started:
                stop_remote_monitor(host, args.label, identity=identity)
            print("Aborting: monitoring could not be started on %s (use --no-monitor to run without it)"
                  % ", ".join(h for h, _ in failed))
            sys.exit(1)

    # run all combinations sequentially
    active_ids = set()
    all_ids = []
    probes = ProbeSelection(sources, random=not args.probe_list and args.reuse_id <= 0)
    dfs = []
    combinations = [(a, l) for a in (args.algorithms or [""]) for l in (args.locations or [""])]
    if not args.algorithms and not args.locations:
        combinations = [("", "")]
    try:
        for index, (algorithm, location) in enumerate(combinations):
            if index > 0 and args.spread > 0:
                print("Spreading combination starts over %ds..." % args.spread)
                time.sleep(args.spread)
            print("=== Combination %d/%d: algorithm=%s location=%s ===" % (
                index + 1, len(combinations), algorithm or "none", location or "none"))
            ids, df = run_combination(algorithm, location, args, probes, out_dir, timestamp, active_ids)
            all_ids.extend(ids)
            if df is not None:
                dfs.append(df)
            metadata["measurements"].extend(ids)
            if probes.pinned:
                metadata["probes"] = probes.pinned
            (out_dir / ("%s-%s.json" % (args.label, timestamp))).write_text(json.dumps(metadata, indent=2))

        # every combination already waited for its measurements and collected
        # their results (incl. algorithm/strategy columns); combine them
        if dfs:
            df_all = pd.concat(dfs, ignore_index=True)
            results_csv = save_to_csv(df_all.to_csv(index=False), timestamp, args.label, "", "",
                                      directory=str(out_dir))
            print("All results written to %s" % results_csv)
        else:
            print("Warning: no results were collected")
        if all_ids:
            df_measurements = get_measurements_with_metadata(all_ids, args.label)
            if df_measurements is not None:
                save_to_csv(df_measurements.to_csv(index=False), timestamp, "measurements-%s" % args.label, "", "",
                            directory=str(out_dir))
    except (TestQueryFailed, MeasurementCreationFailed, RuntimeError, KeyboardInterrupt) as e:
        print("Aborting experiment: %s" % (e or type(e).__name__,))
        # do not leave (recurring) measurements running on Atlas
        for msm_id in all_ids + [i for i in active_ids if i not in all_ids]:
            if not is_measurement_finished(msm_id):
                stop_measurement(msm_id)
        if not args.no_monitor:
            if args.resolver_ssh:
                stop_remote_monitor(args.resolver_ssh, args.label, identity=resolver_identity)
            if args.nameserver_ssh:
                stop_remote_monitor(args.nameserver_ssh, args.label, identity=nameserver_identity)
        sys.exit(1)

    # stop monitoring and download the data
    if not args.no_monitor:
        if args.resolver_ssh:
            stop_remote_monitor(args.resolver_ssh, args.label, identity=resolver_identity)
            download_remote_monitor_data(args.resolver_ssh, args.label, out_dir / "Resolver", "resolver",
                                         identity=resolver_identity)
        if args.nameserver_ssh:
            stop_remote_monitor(args.nameserver_ssh, args.label, identity=nameserver_identity)
            download_remote_monitor_data(args.nameserver_ssh, args.label, out_dir / "NS", "nameserver",
                                         identity=nameserver_identity)

    print("Experiment finished. Results in %s (measurement ids: %s)" % (out_dir, all_ids))

    if args.analyze:
        if dfs:
            run_analysis(pd.concat(dfs, ignore_index=True), out_dir)
        else:
            print("Nothing to analyse")


if __name__ == "__main__":
    main()
