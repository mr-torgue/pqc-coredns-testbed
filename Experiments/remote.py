"""
Shared helpers for experiments that use our own servers: ssh/scp to the
resolver and nameserver (and to AWS clients), finding the active CoreFile,
and starting/verifying/stopping the monitor scripts (monitor-process.sh,
fallback monitor-v2.sh) on the servers.

Used by experiment-ripe.py and experiment-aws.py.
"""

import os
import sys
import time
import shlex
import subprocess
from pathlib import Path

# optional private key used for all ssh/scp calls without a per-host key
# (set via --ssh-identity)
SSH_IDENTITY = None

# where the monitor scripts are searched on the remote hosts (first match);
# the repository is normally checked out as ~/pqc-coredns-testbed
DEFAULT_MONITOR_DIRS = ["~/pqc-coredns-testbed/scripts", "~/pqc-coredns/testbed/scripts"]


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
# command line options + high-level monitoring of resolver / nameserver
# ---------------------------------------------------------------------------

def add_server_args(parser):
    """Options for the resolver/nameserver ssh access and monitoring."""
    parser.add_argument("--resolver-ssh", default="", help="SSH host of our resolver (enables CoreFile fetch + monitoring)")
    parser.add_argument("--nameserver-ssh", default="", help="SSH host of our nameserver, e.g. hydra-dns.au (optional)")
    parser.add_argument("--no-monitor", action="store_true", help="Do not start/stop remote monitoring")
    parser.add_argument("--monitor-script", default="monitor-process.sh", help="Monitoring script on the remote host")
    parser.add_argument("--monitor-dir", default="", help="Directory of the monitor scripts on the remote hosts (default: search %s)" % ", ".join(DEFAULT_MONITOR_DIRS).replace("%", "%%"))
    parser.add_argument("--monitor-fallback", default="monitor-v2.sh", help="Fallback monitoring script (system-wide)")
    parser.add_argument("--monitor-interval", type=int, default=1, help="Monitoring sample interval in seconds (default: 1)")
    parser.add_argument("--no-pcap", action="store_true", help="Do not capture a pcap while monitoring")
    parser.add_argument("--ssh-identity", default="", help="Private key file used for ssh/scp (default: ssh agent/config)")
    parser.add_argument("--resolver-ssh-identity", default="", help="Private key for --resolver-ssh (default: --ssh-identity)")
    parser.add_argument("--nameserver-ssh-identity", default="", help="Private key for --nameserver-ssh (default: --ssh-identity)")


def apply_server_args(args):
    """Call after parse_args(): sets the default ssh identity."""
    global SSH_IDENTITY
    SSH_IDENTITY = args.ssh_identity or None


class ServerMonitoring:
    """Resolver / nameserver handling shared by the experiment scripts:
    connection check, CoreFile download, monitoring start/stop/download."""

    def __init__(self, args):
        self.args = args
        self.hosts = []   # (host, identity, tag, download folder)
        if args.resolver_ssh:
            self.hosts.append((args.resolver_ssh, args.resolver_ssh_identity or args.ssh_identity or None,
                               "resolver", "Resolver"))
        if args.nameserver_ssh:
            self.hosts.append((args.nameserver_ssh, args.nameserver_ssh_identity or args.ssh_identity or None,
                               "nameserver", "NS"))
        self.started = []

    def check_connections(self):
        return all(check_ssh_connection(host, identity=identity) for host, identity, _, _ in self.hosts)

    def fetch_corefiles(self, out_dir):
        """Download the active CoreFiles; returns {tag: local path}."""
        corefiles = {}
        for host, identity, tag, _ in self.hosts:
            if fetch_remote_corefile(host, out_dir, tag, identity=identity):
                corefiles[tag] = str(Path(out_dir) / ("Corefile.%s" % tag))
        return corefiles

    def start(self):
        """Start monitoring on all hosts; on any failure stop the started
        ones and exit (an experiment without server-side data is of little
        use)."""
        args = self.args
        if args.no_monitor:
            return
        monitor_dirs = [args.monitor_dir] if args.monitor_dir else None
        failed = []
        for host, identity, _, _ in self.hosts:
            pid = start_remote_monitor(host, args.label, interval=args.monitor_interval,
                                       pcap=not args.no_pcap, script=args.monitor_script,
                                       fallback_script=args.monitor_fallback,
                                       monitor_dirs=monitor_dirs, identity=identity)
            if pid:
                self.started.append((host, identity))
            else:
                failed.append(host)
        if failed:
            self.stop()
            print("Aborting: monitoring could not be started on %s (use --no-monitor to run without it)"
                  % ", ".join(failed))
            sys.exit(1)

    def stop(self):
        for host, identity in self.started:
            stop_remote_monitor(host, self.args.label, identity=identity)
        stopped, self.started = self.started, []
        return stopped

    def stop_and_download(self, out_dir):
        if self.args.no_monitor:
            return
        stopped = dict(self.stop())
        for host, identity, tag, folder in self.hosts:
            if host in stopped:
                download_remote_monitor_data(host, self.args.label, Path(out_dir) / folder, tag,
                                             identity=identity)
