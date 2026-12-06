#!/usr/bin/env python3
"""
Consistency check between the data sources of one experiment directory:
coredns.txt (CoreDNS `log` plugin), the tcpdump capture (*.pcap), the
Corefile and, for RIPE runs, the Atlas results CSVs.

Usage:
    python consistency_check.py DIR [--node resolver|nameserver] [--local-ip IP]
                                    [--csv matches.csv] [--tolerance-ms 5]

DIR is one experiment directory (as used by analyze.py). The resolver data is
read from DIR/Res or DIR/Resolver, the nameserver data from DIR/NS or
DIR/Nameserver; files may carry a .resolver / .nameserver suffix.

What is checked:
  1. capture: link type, time range, packets that could not be decoded.
  2. incoming client queries: number of DNS queries in the pcap (UDP/TCP 53)
     vs. lines in coredns.txt, per protocol; queries only seen on one side;
     retransmissions; queries without a response.
  3. per query: rcode and TC flag in the pcap vs. coredns.txt; the server-side
     time in the pcap (query -> response) vs. the duration CoreDNS logged
     (CoreDNS cannot be slower than the packets it answered).
  4. upstream transports (resolver -> nameservers): DNS messages over UDP/TCP 53,
     DoT (TCP 853) and DoQ (UDP 853) connections, QUIC 0-RTT use, truncated
     upstream answers and TCP retries, and whether that matches the `clients`
     configured in Corefile.resolver.
  5. RIPE results (if present): every Atlas result is matched to the query in
     the pcap with the same name closest in time; reports results that never
     reached us (e.g. answered by a middlebox on the probe's network), clock
     offset between Atlas and the capture, and Atlas RTT vs. server time.
  6. coredns timestamps (only if the log lines carry them) vs. the pcap.

DoQ/DoT payloads are encrypted, so those queries can only be counted per
connection, not matched by name.

--csv writes one row per client query seen in the pcap or in coredns.txt,
with what each source says about it.
"""

import argparse
import base64
import bisect
import csv
import glob
import ipaddress
import os
import re
import statistics
import struct
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone

RES_DIR_NAMES = ("Res", "Resolver")
NS_DIR_NAMES = ("NS", "Nameserver")
DNS_PORT, ENC_PORT = 53, 853
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def find_subdir(directory, names):
    try:
        entries = {e.lower(): e for e in os.listdir(directory) if os.path.isdir(os.path.join(directory, e))}
    except OSError:
        return None
    for n in names:
        if n.lower() in entries:
            return os.path.join(directory, entries[n.lower()])
    return None


def find_files(directory, pattern):
    if not directory:
        return []
    files = set(glob.glob(os.path.join(directory, pattern))) | set(glob.glob(os.path.join(directory, pattern + ".*")))
    return sorted(f for f in files if os.path.isfile(f))


def fmt_ts(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + " UTC" if ts else "N/A"


def stats_line(values, unit="ms"):
    if not values:
        return "n=0"
    s = sorted(values)
    p = lambda q: s[min(len(s) - 1, int(round(q / 100 * (len(s) - 1))))]  # noqa: E731
    return (f"n={len(s)} min={s[0]:.2f} p5={p(5):.2f} median={statistics.median(s):.2f} "
            f"p95={p(95):.2f} max={s[-1]:.2f} {unit}")


class Report:
    def __init__(self):
        self.issues = []

    def section(self, title):
        print(f"\n== {title} ==")

    def info(self, msg):
        print(f"  {msg}")

    def issue(self, msg):
        self.issues.append(msg)
        print(f"  [!] {msg}")


# ---------------------------------------------------------------------------
# DNS wire format
# ---------------------------------------------------------------------------

def read_name(buf, off, depth=0):
    labels = []
    while True:
        if off >= len(buf) or depth > 20:
            raise ValueError("bad name")
        n = buf[off]
        if n == 0:
            return ".".join(labels).lower(), off + 1
        if n & 0xC0 == 0xC0:
            ptr = struct.unpack(">H", buf[off:off + 2])[0] & 0x3FFF
            name, _ = read_name(buf, ptr, depth + 1)
            return ".".join(labels + ([name] if name else [])).lower(), off + 2
        labels.append(buf[off + 1:off + 1 + n].decode("ascii", "replace"))
        off += n + 1


def parse_dns(buf):
    """(id, qr, opcode, tc, rcode, qname, qtype, ancount) or None."""
    if len(buf) < 12:
        return None
    mid, flags, qd, an = struct.unpack(">HHHH", buf[:8])
    qname, qtype = "", 0
    if qd:
        try:
            qname, off = read_name(buf, 12)
            qtype = struct.unpack(">H", buf[off:off + 2])[0]
        except (ValueError, struct.error):
            return None
    return {"id": mid, "qr": bool(flags & 0x8000), "tc": bool(flags & 0x0200),
            "aa": bool(flags & 0x0400), "ad": bool(flags & 0x0020),
            "rcode": RCODES.get(flags & 0xF, str(flags & 0xF)), "qname": qname.rstrip("."),
            "qtype": qtype, "ancount": an, "size": len(buf)}


# ---------------------------------------------------------------------------
# pcap
# ---------------------------------------------------------------------------

def read_pcap(path):
    """Yield (ts, linktype, frame) from a classic pcap file."""
    with open(path, "rb") as f:
        header = f.read(24)
        formats = {b"\xd4\xc3\xb2\xa1": ("<", 1e6), b"\x4d\x3c\xb2\xa1": ("<", 1e9),
                   b"\xa1\xb2\xc3\xd4": (">", 1e6), b"\xa1\xb2\x3c\x4d": (">", 1e9)}
        if header[:4] not in formats:
            raise ValueError(f"{path}: not a classic pcap file (pcapng? convert with: editcap -F pcap in out)")
        endian, frac = formats[header[:4]]
        linktype = struct.unpack(endian + "I", header[20:24])[0] & 0x0FFFFFFF
        record = struct.Struct(endian + "IIII")
        while True:
            h = f.read(16)
            if len(h) < 16:
                return
            sec, sub, incl, _ = record.unpack(h)
            data = f.read(incl)
            yield sec + sub / frac, linktype, data


def ip_payload(linktype, frame):
    """(ethertype-ish version, ip packet) for the supported link types."""
    if linktype == 1:            # Ethernet
        off, etype = 14, struct.unpack(">H", frame[12:14])[0]
        while etype == 0x8100 and len(frame) >= off + 4:  # VLAN
            etype = struct.unpack(">H", frame[off + 2:off + 4])[0]
            off += 4
        return etype, frame[off:]
    if linktype == 113:          # Linux cooked (SLL)
        return struct.unpack(">H", frame[14:16])[0], frame[16:]
    if linktype == 276:          # Linux cooked v2 (SLL2)
        return struct.unpack(">H", frame[0:2])[0], frame[20:]
    if linktype in (101, 12, 14):  # raw IP
        v = frame[0] >> 4 if frame else 0
        return (0x0800 if v == 4 else 0x86DD), frame
    if linktype == 0:            # BSD loopback
        family = struct.unpack("<I", frame[:4])[0]
        return (0x0800 if family == 2 else 0x86DD), frame[4:]
    return None, None


def parse_packet(ts, linktype, frame):
    """dict(ts, src, dst, proto, sport, dport, payload, tcp_flags, seq) or None."""
    etype, pkt = ip_payload(linktype, frame)
    if pkt is None:
        return None
    if etype == 0x0800 and len(pkt) >= 20:
        ihl = (pkt[0] & 0x0F) * 4
        total = struct.unpack(">H", pkt[2:4])[0]
        proto = pkt[9]
        src, dst = str(ipaddress.IPv4Address(pkt[12:16])), str(ipaddress.IPv4Address(pkt[16:20]))
        frag = struct.unpack(">H", pkt[6:8])[0] & 0x1FFF
        if frag:
            return None
        body = pkt[ihl:total if total else None]
    elif etype == 0x86DD and len(pkt) >= 40:
        proto = pkt[6]
        src, dst = str(ipaddress.IPv6Address(pkt[8:24])), str(ipaddress.IPv6Address(pkt[24:40]))
        body = pkt[40:40 + struct.unpack(">H", pkt[4:6])[0]]
    else:
        return None
    if proto == 17 and len(body) >= 8:
        sport, dport = struct.unpack(">HH", body[:4])
        return {"ts": ts, "src": src, "dst": dst, "proto": "udp", "sport": sport, "dport": dport,
                "payload": body[8:], "flags": 0, "seq": 0}
    if proto == 6 and len(body) >= 20:
        sport, dport, seq = struct.unpack(">HHI", body[:8])
        off = (body[12] >> 4) * 4
        return {"ts": ts, "src": src, "dst": dst, "proto": "tcp", "sport": sport, "dport": dport,
                "payload": body[off:], "flags": body[13], "seq": seq}
    return None


class TcpStreams:
    """Minimal in-order reassembly of DNS-over-TCP (2-byte length prefix)."""

    def __init__(self):
        self.buf = {}
        self.next_seq = {}

    def feed(self, p):
        key = (p["src"], p["sport"], p["dst"], p["dport"])
        if p["flags"] & 0x02:  # SYN
            self.next_seq[key] = (p["seq"] + 1) & 0xFFFFFFFF
            self.buf[key] = b""
            return []
        data = p["payload"]
        if not data:
            return []
        expected = self.next_seq.get(key)
        if expected is not None:
            delta = (p["seq"] - expected) & 0xFFFFFFFF
            if delta >= 0x80000000:  # retransmission of old data
                skip = (expected - p["seq"]) & 0xFFFFFFFF
                if skip >= len(data):
                    return []
                data = data[skip:]
            elif delta:  # gap (lost segment): restart the stream here
                self.buf[key] = b""
        self.next_seq[key] = (p["seq"] + len(p["payload"])) & 0xFFFFFFFF
        buf = self.buf.get(key, b"") + data
        msgs = []
        while len(buf) >= 2:
            n = struct.unpack(">H", buf[:2])[0]
            if len(buf) < 2 + n:
                break
            msgs.append(buf[2:2 + n])
            buf = buf[2 + n:]
        self.buf[key] = buf
        return msgs


def load_pcap(path):
    """Decode the capture: DNS messages over UDP/TCP 53 and encrypted flows on 853."""
    dns_msgs, enc_packets, ips = [], [], Counter()
    undecodable, total, linktypes = 0, 0, set()
    tcp = TcpStreams()
    first = last = None
    for ts, linktype, frame in read_pcap(path):
        total += 1
        linktypes.add(linktype)
        first = ts if first is None else min(first, ts)
        last = ts if last is None else max(last, ts)
        p = parse_packet(ts, linktype, frame)
        if p is None:
            undecodable += 1
            continue
        ips[p["src"]] += 1
        ips[p["dst"]] += 1
        ports = (p["sport"], p["dport"])
        if DNS_PORT in ports:
            payloads = [p["payload"]] if p["proto"] == "udp" else tcp.feed(p)
            for payload in payloads:
                d = parse_dns(payload)
                if d is None:
                    undecodable += 1
                    continue
                d.update(ts=ts, src=p["src"], dst=p["dst"], sport=p["sport"], dport=p["dport"],
                         transport=p["proto"])
                dns_msgs.append(d)
        elif ENC_PORT in ports:
            enc_packets.append(p)
    return {"dns": dns_msgs, "enc": enc_packets, "ips": ips, "total": total, "undecodable": undecodable,
            "first": first, "last": last, "linktypes": linktypes}


# ---------------------------------------------------------------------------
# coredns.txt, Corefile, RIPE
# ---------------------------------------------------------------------------

LOG_RE = re.compile(
    r'^(?:(?P<ts>\d{4}-\d\d-\d\d[T ][\d:.]+(?:Z|[+-]\d\d:?\d\d)?)\s+)?\[INFO\]\s+(?P<remote>\S+) - (?P<id>\d+) '
    r'"(?P<type>\S+) (?P<class>\S+) (?P<name>\S+) (?P<proto>\S+) (?P<size>\d+) (?P<do>\S+) (?P<bufsize>\d+)" '
    r'(?P<rcode>\S+) (?P<flags>\S*) (?P<rsize>\d+) (?P<dur>[\d.]+)(?P<unit>[mµu]?s)')
UPSTREAM_RE = re.compile(r'taken querying \[(?P<name>[^\]]*)\] (?P<type>\S+) in zone \[[^\]]*\] on (?P<proto>\w+)://')


def parse_ts(text):
    if not text:
        return None
    text = text.replace(" ", "T")
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).timestamp()


def load_coredns(path):
    entries, upstream, unparsed = [], Counter(), 0
    scale = {"s": 1000.0, "ms": 1.0, "µs": 0.001, "us": 0.001}
    with open(path, errors="replace") as f:
        for line in f:
            m = LOG_RE.search(line)
            if m:
                host, _, port = m.group("remote").rpartition(":")
                entries.append({
                    "ts": parse_ts(m.group("ts")), "client": host.strip("[]"), "port": int(port or 0),
                    "id": int(m.group("id")), "qname": m.group("name").lower().rstrip("."),
                    "qtype": m.group("type"), "proto": m.group("proto"), "rcode": m.group("rcode"),
                    "tc": "tc" in m.group("flags").split(","), "rsize": int(m.group("rsize")),
                    "ms": float(m.group("dur")) * scale[m.group("unit")],
                })
                continue
            u = UPSTREAM_RE.search(line)
            if u:
                upstream[u.group("proto")] += 1
            elif "[INFO]" in line and '"' in line:
                unparsed += 1
    return entries, upstream, unparsed


def corefile_clients(path):
    """[(server block, clients)] from a Corefile (comments ignored)."""
    blocks, current, depth = [], None, 0
    with open(path) as f:
        for raw in f:
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            if depth == 0 and line.endswith("{"):
                current = line[:-1].strip()
            if line.startswith("clients"):
                blocks.append((current, [c.strip('"') for c in line.split()[1:]]))
            depth += line.count("{") - line.count("}")
    return blocks


def load_ripe(directory):
    rows, seen = [], set()
    for path in sorted(glob.glob(os.path.join(directory, "*.csv"))):
        if os.path.basename(path).startswith("measurements-"):
            continue
        with open(path, newline="") as f:
            reader = csv.DictReader(f)
            if not reader.fieldnames or "msm_id" not in reader.fieldnames:
                continue
            for r in reader:
                key = (r.get("msm_id"), r.get("prb_id"), r.get("timestamp"), r.get("from"))
                if key not in seen:
                    seen.add(key)
                    rows.append(r)
    return rows


def abuf_flags(abuf):
    try:
        b = base64.b64decode(abuf)
        return parse_dns(b)
    except Exception:
        return None


# ---------------------------------------------------------------------------
# checks
# ---------------------------------------------------------------------------

def local_ips(pcap, given):
    if given:
        return set(given)
    if not pcap["ips"]:
        return set()
    # every packet of the capture has the capturing host on one side; a
    # resolver's upstream server only appears in part of them
    top = max(pcap["ips"].values())
    return {ip for ip, n in pcap["ips"].items() if n >= 0.8 * top}


QTYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 28: "AAAA", 43: "DS", 48: "DNSKEY"}


def check_upstream_servers(rep, out_q, out_r, n_client):
    """Per upstream server and per repeated question: answers, timeouts,
    truncation and latency, matched by (server, port, id, name, transport)."""
    responses = defaultdict(list)
    for r in out_r:
        responses[(r["src"], r["dport"], r["id"], r["qname"], r["transport"])].append(r)
    servers = defaultdict(lambda: {"sent": 0, "lost": 0, "tc": 0, "stub": 0, "rtt": []})
    questions = defaultdict(lambda: defaultdict(lambda: {"sent": 0, "rtt": []}))
    for q in out_q:
        cands = [r for r in responses.get((q["dst"], q["sport"], q["id"], q["qname"], q["transport"]), [])
                 if r["ts"] >= q["ts"]]
        s = servers[(q["dst"], q["transport"])]
        s["sent"] += 1
        per_server = questions[(q["qname"], q["qtype"])][q["dst"]]
        per_server["sent"] += 1
        if not cands:
            s["lost"] += 1
            continue
        r = min(cands, key=lambda x: x["ts"])
        rtt = (r["ts"] - q["ts"]) * 1000
        s["rtt"].append(rtt)
        per_server["rtt"].append(rtt)
        if r["tc"]:
            s["tc"] += 1
            if r["ancount"] == 0 and r["size"] < 100:
                s["stub"] += 1  # header + question only: typical RRL "slip"

    rep.info("upstream servers (sent / unanswered / truncated / median RTT):")
    for (ip, transport), s in sorted(servers.items(), key=lambda kv: -kv[1]["sent"])[:15]:
        med = f"{statistics.median(s['rtt']):.1f} ms" if s["rtt"] else "-"
        rep.info(f"  {ip:<16} {transport}  {s['sent']:>7} / {s['lost']:>6} / {s['tc']:>6} / {med}")
    for (ip, transport), s in servers.items():
        if s["sent"] >= 50 and s["lost"] / s["sent"] > 0.05:
            rrl = (f"; {s['stub']} of its {s['tc']} truncated answers are empty stubs, the "
                   f"signature of response rate limiting (RRL)") if s["stub"] > 0.5 * max(1, s["tc"]) else ""
            rep.issue(f"{ip} ({transport}) left {s['lost']} of {s['sent']} queries "
                      f"({100 * s['lost'] / s['sent']:.0f}%) unanswered: each costs a full client "
                      f"timeout{rrl}")

    # the same question asked over and over: the answer is not cached
    # (DS/DNSKEY/NS/SOA answers have TTLs of hours; 100 repeats in one run is a cache miss)
    repeated = []
    for (qname, qtype), by_server in sorted(questions.items(), key=lambda kv: -sum(v["sent"] for v in kv[1].values())):
        sent = sum(v["sent"] for v in by_server.values())
        tname = QTYPES.get(qtype, str(qtype))
        if tname in ("DS", "DNSKEY", "NS", "SOA") and sent >= 100:
            repeated.append((qname, tname, sent))
        if sent < max(100, 0.2 * n_client):
            continue
        # does server selection take latency into account?
        meds = {ip: statistics.median(v["rtt"]) for ip, v in by_server.items() if len(v["rtt"]) >= 20}
        shares = {ip: v["sent"] / sent for ip, v in by_server.items() if ip in meds}
        if len(meds) >= 3:
            fast, slow = min(meds, key=meds.get), max(meds, key=meds.get)
            if meds[slow] > 3 * meds[fast] + 20 and shares[slow] >= 0.7 * shares[fast]:
                rep.issue(f"{qname or '.'}/{tname}: servers are used about equally although their "
                          f"RTT ranges from {meds[fast]:.1f} ms ({fast}) to {meds[slow]:.1f} ms "
                          f"({slow}): server selection ignores latency")
    if repeated:
        total = sum(n for _, _, n in repeated)
        per = f" ({total / n_client:.2f} per client query)" if n_client else ""
        rep.issue(f"{len(repeated)} DS/DNSKEY/NS/SOA questions were sent upstream {total} times "
                  f"in total{per}: these answers are not cached")
        for qname, tname, sent in repeated[:5]:
            rep.info(f"  {qname or '.'}/{tname}: {sent} times")
        if len(repeated) > 5:
            rep.info(f"  ... and {len(repeated) - 5} more")


def check(directory, node, given_ips, tolerance, csv_out):
    rep = Report()
    node_dir = find_subdir(directory, RES_DIR_NAMES if node == "resolver" else NS_DIR_NAMES)
    if node_dir is None:
        print(f"No {node} directory in {directory}")
        return 2
    pcaps = find_files(node_dir, "*.pcap")
    logs = find_files(node_dir, "coredns.txt")
    print(f"Directory: {directory}\nNode:      {node} ({node_dir})")
    print(f"pcap:      {', '.join(map(os.path.basename, pcaps)) or 'none'}")
    print(f"coredns:   {', '.join(map(os.path.basename, logs)) or 'none'}")
    if len(pcaps) != 1 or len(logs) != 1:
        print("Need exactly one pcap and one coredns.txt.")
        return 2

    # ---- 1. capture
    rep.section("1. Capture")
    pcap = load_pcap(pcaps[0])
    local = local_ips(pcap, given_ips)
    rep.info(f"link types {sorted(pcap['linktypes'])}, {pcap['total']} packets, "
             f"{fmt_ts(pcap['first'])} -> {fmt_ts(pcap['last'])}")
    rep.info(f"local address(es): {', '.join(sorted(local)) or 'unknown (use --local-ip)'}")
    if pcap["undecodable"]:
        rep.issue(f"{pcap['undecodable']} packets/messages could not be decoded")
    if not local:
        rep.issue("could not determine the local address; pass --local-ip")

    # split DNS messages by direction
    inc_q, inc_r, out_q, out_r = [], [], [], []
    for d in pcap["dns"]:
        if d["dst"] in local and d["dport"] == DNS_PORT:
            (inc_r if d["qr"] else inc_q).append(d)
        elif d["src"] in local and d["sport"] == DNS_PORT:
            (inc_r if d["qr"] else inc_q).append(d)
        elif d["src"] in local and d["dport"] == DNS_PORT:
            (out_r if d["qr"] else out_q).append(d)
        elif d["dst"] in local and d["sport"] == DNS_PORT:
            (out_r if d["qr"] else out_q).append(d)

    # pair incoming queries with responses: (client, client port, id, qname)
    resp_index = defaultdict(list)
    for r in inc_r:
        resp_index[(r["dst"], r["dport"], r["id"], r["qname"])].append(r)
    queries = []
    retrans = Counter()
    for q in sorted(inc_q, key=lambda x: x["ts"]):
        key = (q["src"], q["sport"], q["id"], q["qname"])
        retrans[key] += 1
        cands = [r for r in resp_index.get(key, []) if r["ts"] >= q["ts"]]
        resp = min(cands, key=lambda r: r["ts"]) if cands else None
        queries.append({"q": q, "r": resp, "server_ms": (resp["ts"] - q["ts"]) * 1000 if resp else None})

    # ---- 2. coredns vs pcap counts
    rep.section("2. Client queries: pcap vs coredns.txt")
    entries, upstream_debug, unparsed = load_coredns(logs[0])
    log_protos = Counter(e["proto"] for e in entries)
    pcap_protos = Counter(q["q"]["transport"] for q in queries)
    rep.info(f"coredns.txt: {len(entries)} queries {dict(log_protos)}"
             + (f", {unparsed} [INFO] lines not understood" if unparsed else ""))
    rep.info(f"pcap:        {len(queries)} queries over port 53 {dict(pcap_protos)}, "
             f"{len(inc_r)} responses")
    for proto in sorted(set(log_protos) | set(pcap_protos)):
        a, b = log_protos.get(proto, 0), pcap_protos.get(proto, 0)
        if a != b:
            rep.issue(f"{proto}: coredns.txt logged {a} queries, pcap has {b} (diff {a - b:+d})")
    dup = sum(n - 1 for n in retrans.values() if n > 1)
    if dup:
        rep.info(f"{dup} retransmitted queries in the pcap (same client/port/id/name)")
    unanswered = [x for x in queries if x["r"] is None]
    if unanswered:
        rep.issue(f"{len(unanswered)} queries in the pcap without a response "
                  f"(e.g. {unanswered[0]['q']['qname']} from {unanswered[0]['q']['src']})")
    if pcap["first"] is not None and entries and all(e["ts"] is not None for e in entries):
        lo, hi = min(e["ts"] for e in entries), max(e["ts"] for e in entries)
        rep.info(f"coredns.txt time range {fmt_ts(lo)} -> {fmt_ts(hi)}")

    # match coredns entries to pcap queries (one log line per answered query)
    by_key = defaultdict(list)
    for x in queries:
        q = x["q"]
        by_key[(q["src"], q["sport"], q["id"], q["qname"])].append(x)
    matched, only_log = [], []
    for e in entries:
        cands = by_key.get((e["client"], e["port"], e["id"], e["qname"]))
        if cands:
            x = cands.pop(0)
            x["log"] = e
            matched.append(x)
        else:
            only_log.append(e)
    only_pcap = [x for x in queries if "log" not in x and x["r"] is not None]
    rep.info(f"matched {len(matched)} queries; only in coredns.txt: {len(only_log)} "
             f"({dict(Counter(e['proto'] for e in only_log))}); answered but only in pcap: {len(only_pcap)}")
    if only_log:
        enc_like = sum(1 for e in only_log if e["id"] == 0)
        if enc_like:
            rep.info(f"  {enc_like} of those have message id 0 (DoQ clients, encrypted in the pcap)")
        if len(only_log) - enc_like:
            rep.issue(f"{len(only_log) - enc_like} logged queries not found in the pcap "
                      f"(e.g. {only_log[0]['qname']} from {only_log[0]['client']}:{only_log[0]['port']})")
    if only_pcap:
        rep.issue(f"{len(only_pcap)} answered queries in the pcap are missing from coredns.txt "
                  f"(e.g. {only_pcap[0]['q']['qname']})")

    # ---- 3. per-query consistency
    rep.section("3. Per query: rcode, TC flag and timing")
    rcode_mismatch = [x for x in matched if x["r"] and x["r"]["rcode"] != x["log"]["rcode"]]
    tc_mismatch = [x for x in matched if x["r"] and x["r"]["tc"] != x["log"]["tc"]]
    rep.info(f"rcodes pcap: {dict(Counter(x['r']['rcode'] for x in queries if x['r']))}")
    rep.info(f"rcodes log:  {dict(Counter(e['rcode'] for e in entries))}")
    rep.info(f"truncated responses: pcap {sum(1 for x in queries if x['r'] and x['r']['tc'])}, "
             f"log {sum(1 for e in entries if e['tc'])}")
    if rcode_mismatch:
        rep.issue(f"{len(rcode_mismatch)} queries with a different rcode in pcap and log")
    if tc_mismatch:
        rep.issue(f"{len(tc_mismatch)} queries with a different TC flag in pcap and log")
    aa = sum(1 for x in queries if x["r"] and x["r"]["aa"])
    if node == "resolver" and aa:
        rep.issue(f"{aa} resolver answers have the AA flag set (a recursive resolver is not authoritative)")
    timed = [x for x in matched if x["server_ms"] is not None]
    server = [x["server_ms"] for x in timed]
    logged = [x["log"]["ms"] for x in timed]
    diff = [x["server_ms"] - x["log"]["ms"] for x in timed]
    rep.info(f"server time in pcap:   {stats_line(server)}")
    rep.info(f"duration in log:       {stats_line(logged)}")
    rep.info(f"pcap - log:            {stats_line(diff)}")
    impossible = [d for d in diff if d < -tolerance]
    if impossible:
        rep.issue(f"{len(impossible)} queries where CoreDNS logged a longer duration than the "
                  f"pcap shows (> {tolerance} ms): log and capture clocks or matching are off")
    slow = [d for d in diff if d > 100]
    if slow:
        rep.issue(f"{len(slow)} queries spent > 100 ms in the host outside CoreDNS's measured "
                  f"time (queueing/socket buffers: overload?)")

    # ---- 4. upstream transports
    rep.section("4. Upstream (from this host to other servers)")
    out_proto = Counter(q["transport"] for q in out_q)
    rep.info(f"DNS queries sent over port 53: {dict(out_proto)}, responses {len(out_r)}, "
             f"truncated responses {sum(1 for r in out_r if r['tc'])}")
    check_upstream_servers(rep, out_q, out_r, len(queries))
    flows = defaultdict(lambda: {"packets": 0, "bytes": 0, "first": None, "last": None,
                                 "initial": 0, "zero_rtt": 0, "syn": False})
    for p in pcap["enc"]:
        # a flow is identified by its client end; the server listens on 853
        if p["dport"] == ENC_PORT:
            client, server, from_client = (p["src"], p["sport"]), p["dst"], True
        else:
            client, server, from_client = (p["dst"], p["dport"]), p["src"], False
        if client[0] in local:
            direction = "out"
        elif server in local:
            direction = "in"
        else:
            continue
        f = flows[(p["proto"], direction, client, server)]
        f["packets"] += 1
        f["bytes"] += len(p["payload"])
        f["first"] = p["ts"] if f["first"] is None else f["first"]
        f["last"] = p["ts"]
        if from_client and p["proto"] == "udp" and p["payload"] and p["payload"][0] & 0x80:
            ptype = (p["payload"][0] & 0x30) >> 4
            f["initial"] += ptype == 0
            f["zero_rtt"] += ptype == 1
        if from_client and p["proto"] == "tcp" and p["flags"] & 0x02 and not p["flags"] & 0x10:
            f["syn"] = True
    for direction in ("out", "in"):
        quic = [f for (proto, d, _, _), f in flows.items() if proto == "udp" and d == direction and f["initial"]]
        dot = [f for (proto, d, _, _), f in flows.items() if proto == "tcp" and d == direction and f["syn"]]
        label = "to nameservers" if direction == "out" else "from clients"
        if quic or dot:
            zr = sum(1 for f in quic if f["zero_rtt"])
            rep.info(f"{label}: DoQ connections {len(quic)} (with 0-RTT data: {zr}), "
                     f"DoT connections {len(dot)}")
            if quic:
                rep.info(f"  DoQ connection lifetime: {stats_line([(f['last'] - f['first']) * 1000 for f in quic])}")
                rep.info(f"  DoQ bytes per connection: {stats_line([f['bytes'] for f in quic], 'B')}")
                if direction == "out" and len(quic) >= 10 and zr == 0:
                    rep.issue("no DoQ connection used 0-RTT: every DoQ query pays a full handshake")
    if upstream_debug:
        rep.info(f"upstream exchanges in the debug log: {dict(upstream_debug)}")

    # truncation -> TCP retry for the same name
    tc_names = {r["qname"] for r in out_r if r["tc"]}
    tcp_names = {q["qname"] for q in out_q if q["transport"] == "tcp"}
    if tc_names:
        rep.info(f"{len(tc_names)} names got a truncated UDP answer upstream, "
                 f"{len(tc_names & tcp_names)} of them were retried over TCP")

    corefiles = sorted(glob.glob(os.path.join(directory, "Corefile." + node)))
    if corefiles:
        blocks = corefile_clients(corefiles[0])
        for block, clients in blocks:
            rep.info(f"Corefile block {block!r}: clients {' '.join(clients)}")
        configured = {c for _, cl in blocks for c in cl}
        n_quic = sum(1 for (proto, d, _, _), f in flows.items() if proto == "udp" and d == "out" and f["initial"])
        n_dot = sum(1 for (proto, d, _, _), f in flows.items() if proto == "tcp" and d == "out" and f["syn"])
        if blocks and n_quic and "doq" not in configured:
            rep.issue("DoQ connections to nameservers, but no Corefile block enables doq")
        if blocks and n_dot and "dot" not in configured:
            rep.issue("DoT connections to nameservers, but no Corefile block enables dot")
        if out_proto.get("udp") and blocks and not configured & {"udp", "tcp"}:
            rep.issue("plain DNS sent to nameservers, but the Corefile only enables encrypted clients")
        if blocks and configured & {"doq", "dot"} and configured & {"udp", "tcp"}:
            rep.info("note: encrypted + plain clients = RFC 9539 opportunistic mode: Do53 and DoQ/DoT "
                     "race until DoQ/DoT succeeds once; one failure disables it for 24h")

    # ---- 5. RIPE
    ripe = load_ripe(directory)
    ripe_rows = []
    if ripe:
        rep.section("5. RIPE Atlas results vs pcap")
        by_name = defaultdict(list)
        for x in queries:
            by_name[x["q"]["qname"]].append(x)
        for v in by_name.values():
            v.sort(key=lambda x: x["q"]["ts"])
        offsets, net_ms, unmatched, src_mismatch = [], [], Counter(), 0
        used = set()
        for r in ripe:
            name = (r.get("qname") or "").lower().rstrip(".")
            ts = float(r["timestamp"]) if r.get("timestamp") else None
            cands = by_name.get(name, [])
            best = None
            if ts is not None and cands:
                times = [c["q"]["ts"] for c in cands]
                i = bisect.bisect_left(times, ts)
                near = [c for c in cands[max(0, i - 2):i + 2] if id(c) not in used and abs(c["q"]["ts"] - ts) < 30]
                best = min(near, key=lambda c: abs(c["q"]["ts"] - ts)) if near else None
            rt = float(r["result.rt"]) if r.get("result.rt") else None
            row = {"ripe": r, "match": best}
            ripe_rows.append(row)
            if best is None:
                flags = abuf_flags(r.get("result.abuf")) if r.get("result.abuf") else None
                if (r.get("error.timeout") or "").strip():
                    unmatched["timeout at the probe"] += 1
                elif flags is not None and rt is not None and rt < 20:
                    unmatched["answered within 20 ms by someone else (interception)"] += 1
                elif flags is not None:
                    unmatched["answered, but query not in pcap"] += 1
                else:
                    unmatched["no answer"] += 1
                continue
            used.add(id(best))
            offsets.append(best["q"]["ts"] - ts)
            if r.get("from") and r["from"] != best["q"]["src"]:
                src_mismatch += 1
            if rt is not None and best["server_ms"] is not None:
                net_ms.append(rt - best["server_ms"])
        matched_n = len(ripe) - sum(unmatched.values())
        rep.info(f"{len(ripe)} Atlas results, {matched_n} matched to a query in the pcap")
        for k, v in unmatched.most_common():
            (rep.issue if "pcap" in k else rep.info)(f"{v} results not matched: {k}")
        rep.info(f"capture time - Atlas timestamp: {stats_line(offsets, 's')}")
        if offsets and abs(statistics.median(offsets)) > 2:
            rep.issue("Atlas timestamps and capture clock differ by more than 2 s (median)")
        rep.info(f"Atlas RTT - server time (network part): {stats_line(net_ms)}")
        neg = sum(1 for v in net_ms if v < -tolerance)
        if neg:
            rep.issue(f"{neg} results where the Atlas RTT is shorter than the server time in the pcap")
        if src_mismatch:
            rep.info(f"{src_mismatch} matched results came from another address than the probe's "
                     f"'from' (NAT or a forwarding resolver on the probe's network)")
        extra = len(queries) - len(used)
        if extra:
            rep.info(f"{extra} queries in the pcap have no Atlas result (other traffic, retries, "
                     f"or results Atlas did not report)")

    # ---- CSV
    if csv_out:
        ripe_by_query = {id(row["match"]): row["ripe"] for row in ripe_rows if row["match"] is not None}
        with open(csv_out, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["qname", "client", "client_port", "id", "transport", "pcap_query_ts",
                        "pcap_rcode", "pcap_tc", "pcap_server_ms", "log_rcode", "log_tc", "log_ms",
                        "log_proto", "ripe_prb_id", "ripe_msm_id", "ripe_timestamp", "ripe_rt_ms",
                        "ripe_rcode", "status"])
            for x in queries:
                q, r, e = x["q"], x["r"], x.get("log")
                rr = ripe_by_query.get(id(x))
                status = "ok" if r and e else "unanswered" if not r else "missing_in_log"
                w.writerow([q["qname"], q["src"], q["sport"], q["id"], q["transport"], f"{q['ts']:.6f}",
                            r["rcode"] if r else "", r["tc"] if r else "",
                            f"{x['server_ms']:.3f}" if x["server_ms"] is not None else "",
                            e["rcode"] if e else "", e["tc"] if e else "", f"{e['ms']:.3f}" if e else "",
                            e["proto"] if e else "",
                            rr.get("prb_id") if rr else "", rr.get("msm_id") if rr else "",
                            rr.get("timestamp") if rr else "", rr.get("result.rt") if rr else "",
                            rr.get("rcode") if rr else "", status])
            for e in only_log:
                w.writerow([e["qname"], e["client"], e["port"], e["id"], e["proto"], "", "", "", "",
                            e["rcode"], e["tc"], f"{e['ms']:.3f}", e["proto"], "", "", "", "", "",
                            "missing_in_pcap"])
        print(f"\nPer-query CSV written to {csv_out}")

    print(f"\n{len(rep.issues)} inconsistenc{'y' if len(rep.issues) == 1 else 'ies'} found.")
    return 1 if rep.issues else 0


def main():
    parser = argparse.ArgumentParser(description="Check coredns.txt, pcap and RIPE results for consistency",
                                     formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    parser.add_argument("directory", help="Experiment directory")
    parser.add_argument("--node", choices=("resolver", "nameserver"), default="resolver",
                        help="Which server's data to check (default: resolver)")
    parser.add_argument("--local-ip", action="append", default=[],
                        help="Address(es) of the captured host (default: detected); repeatable")
    parser.add_argument("--tolerance-ms", type=float, default=5.0,
                        help="Allowed timing slack between sources (default: 5 ms)")
    parser.add_argument("--csv", help="Write a per-query CSV")
    args = parser.parse_args()
    sys.exit(check(args.directory, args.node, args.local_ip, args.tolerance_ms, args.csv))


if __name__ == "__main__":
    main()
