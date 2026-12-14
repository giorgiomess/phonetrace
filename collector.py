#!/usr/bin/env python3
"""phonetrace collector.

Follows event streams for one WireGuard peer and stores them in SQLite:
  - conntrack -E   -> flows (start/end, ports, byte counters)
  - conntrack -L   -> every POLL seconds, byte deltas of open flows (flow_bytes),
                      so long-lived connections show *when* their bytes moved
  - tshark nflog   -> DNS answers and TLS/QUIC ClientHello SNI

The NFLOG rules (see nflog.sh) only copy DNS responses and the first few
packets of each :443 connection, so tshark never sees bulk traffic.
"""
import os
import queue
import sqlite3
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
PEER = os.environ.get("PT_PEER", "10.0.11.20")
DB = os.environ.get("PT_DB", os.path.join(HERE, "data", "phonetrace.db"))
NFLOG_GROUP = os.environ.get("PT_NFLOG_GROUP", "7")
TSHARK_ROTATE = 6 * 3600  # restart tshark periodically to bound its memory
POLL = 30                 # seconds between conntrack counter snapshots
ANALYZE_EVERY = 30        # seconds between analyzer runs (labels, windows, sessions; a run takes ~0.2 s)

events: "queue.Queue[tuple]" = queue.Queue(maxsize=50000)


def log(*a):
    print(*a, file=sys.stderr, flush=True)


# --- conntrack ---------------------------------------------------------------

def _ts(v):
    """Kernel conntrack timestamps are in ns since epoch."""
    v = int(v)
    return v / 1e9 if v > 1e15 else float(v)


def parse_flow(line):
    el = ET.fromstring(line)
    kind = el.get("type") or "snapshot"  # table dumps (-L) carry no event type
    if kind not in ("new", "destroy", "snapshot"):
        return None
    f = {"kind": kind}
    for meta in el.findall("meta"):
        d = meta.get("direction")
        if d == "original":
            f["src"] = meta.findtext("layer3/src")
            f["dst"] = meta.findtext("layer3/dst")
            l4 = meta.find("layer4")
            f["proto"] = l4.get("protoname") if l4 is not None else "?"
            f["sport"] = meta.findtext("layer4/sport")
            f["dport"] = meta.findtext("layer4/dport")
            f["pkts_up"] = meta.findtext("counters/packets")
            f["bytes_up"] = meta.findtext("counters/bytes")
        elif d == "reply":
            f["pkts_down"] = meta.findtext("counters/packets")
            f["bytes_down"] = meta.findtext("counters/bytes")
        elif d == "independent":
            f["ct_id"] = int(meta.findtext("id") or 0)
            start, stop = meta.findtext("timestamp/start"), meta.findtext("timestamp/stop")
            f["ts_start"] = _ts(start) if start else None
            f["ts_end"] = _ts(stop) if stop else None
    return f


def conntrack_reader():
    cmd = ["conntrack", "-E", "-e", "NEW,DESTROY", "-s", PEER, "-o", "xml,id"]
    while True:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True, bufsize=1)
        for line in p.stdout:
            if not line.startswith("<flow"):
                continue
            try:
                f = parse_flow(line)
            except ET.ParseError as e:
                log("conntrack parse error:", e)
                continue
            if f:
                f["now"] = time.time()
                events.put(("flow", f))
        log("conntrack exited with", p.wait(), "- restarting in 2s")
        time.sleep(2)


def counter_poller():
    cmd = ["conntrack", "-L", "-s", PEER, "-o", "xml,id"]
    while True:
        time.sleep(POLL)
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=20).stdout
        except subprocess.TimeoutExpired:
            log("conntrack -L timed out")
            continue
        now = time.time()
        for line in out.splitlines():
            if line.startswith("<flow"):
                try:
                    f = parse_flow(line)
                except ET.ParseError:
                    continue
                if f and f.get("bytes_up") is not None:
                    f["now"] = now
                    events.put(("flow", f))


# --- tshark ------------------------------------------------------------------

TSHARK_FIELDS = [
    "frame.time_epoch", "ip.src", "ip.dst",
    "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
    "dns.qry.name", "dns.qry.type", "dns.a", "dns.svcb.svcparam.ipv4hint.ip",
    "dns.cname", "dns.resp.ttl",
    "tls.handshake.extensions_server_name", "tls.handshake.extensions_alpn_str",
    "quic.version",
]


def tshark_reader():
    cmd = ["tshark", "-i", f"nflog:{NFLOG_GROUP}", "-l", "-n", "-Q",
           "-a", f"duration:{TSHARK_ROTATE}",
           "-Y", "dns.flags.response == 1 or tls.handshake.type == 1",
           "-T", "fields", "-E", "separator=/t", "-E", "occurrence=a", "-E", "aggregator=,"]
    for fld in TSHARK_FIELDS:
        cmd += ["-e", fld]
    while True:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True, bufsize=1)
        for line in p.stdout:
            row = dict(zip(TSHARK_FIELDS, line.rstrip("\n").split("\t")))
            try:
                ts = float(row["frame.time_epoch"])
            except (KeyError, ValueError):
                ts = time.time()
            if row.get("dns.qry.name"):
                events.put(("dns", ts, row))
            else:  # the display filter only lets ClientHellos through otherwise
                events.put(("tls", ts, row))
        log("tshark exited with", p.wait(), "- restarting")
        time.sleep(1)


# --- analyzer ------------------------------------------------------------------

def analyzer_loop():
    """Run analyze.run() periodically on its own connection; failures never stop collection."""
    import analyze  # imported here so a bug in it cannot break collector startup
    db = sqlite3.connect(DB, isolation_level=None, timeout=30)
    while True:
        time.sleep(ANALYZE_EVERY)
        try:
            analyze.run(db)
        except Exception as e:
            log("analyzer error:", repr(e))
            if db.in_transaction:
                db.execute("ROLLBACK")


# --- writer ------------------------------------------------------------------

def first(v):
    return v.split(",")[0] if v else None


seen_bytes = {}  # flow id -> (bytes_up, bytes_down, ts of last snapshot) already in flow_bytes


def record_bytes(db, flow_id, ts, up, down, closing_since=None):
    """Store the increase of a flow's cumulative counters since the last snapshot.

    At close (closing_since = flow start) the bytes moved somewhere between the
    last snapshot and the teardown, which often comes minutes after the data
    (idle keep-alive). Place them at the start of that interval instead.
    """
    up, down = int(up or 0), int(down or 0)
    if flow_id not in seen_bytes:
        row = db.execute("SELECT sum(bytes_up), sum(bytes_down), max(ts) FROM flow_bytes WHERE flow_id=?",
                         (flow_id,)).fetchone()
        seen_bytes[flow_id] = (row[0] or 0, row[1] or 0, row[2])
    prev_up, prev_down, prev_ts = seen_bytes[flow_id]
    d_up, d_down = max(0, up - prev_up), max(0, down - prev_down)
    if closing_since is not None:
        ts = min(ts, prev_ts + 1) if prev_ts else closing_since
    if d_up or d_down:
        db.execute("INSERT INTO flow_bytes (flow_id, ts, bytes_up, bytes_down) VALUES (?,?,?,?)",
                   (flow_id, ts, d_up, d_down))
        seen_bytes[flow_id] = (max(up, prev_up), max(down, prev_down), ts)


def write(db, ev):
    kind = ev[0]
    if kind == "flow":
        f = ev[1]
        if f["kind"] == "new":
            db.execute(
                "INSERT INTO flows (ct_id, ts_start, proto, src, sport, dst, dport) VALUES (?,?,?,?,?,?,?)",
                (f["ct_id"], f["ts_start"] or f["now"], f["proto"], f["src"], f["sport"], f["dst"], f["dport"]))
            return
        row = db.execute(
            "SELECT id, ts_start FROM flows WHERE ct_id=? AND ts_end IS NULL AND dst=? AND sport IS ? "
            "ORDER BY id DESC LIMIT 1", (f["ct_id"], f["dst"], f["sport"])).fetchone()
        if f["kind"] == "snapshot":
            if row:
                record_bytes(db, row[0], f["now"], f["bytes_up"], f["bytes_down"])
            return
        counters = (f.get("ts_end") or f["now"], f.get("pkts_up"), f.get("bytes_up"),
                    f.get("pkts_down"), f.get("bytes_down"))
        if row:
            db.execute("UPDATE flows SET ts_end=?, pkts_up=?, bytes_up=?, pkts_down=?, bytes_down=? WHERE id=?",
                       counters + (row[0],))
            if f.get("bytes_up") is not None:
                record_bytes(db, row[0], counters[0], f["bytes_up"], f["bytes_down"], closing_since=row[1])
            seen_bytes.pop(row[0], None)
        else:  # connection opened before the collector started
            db.execute(
                "INSERT INTO flows (ct_id, ts_start, proto, src, sport, dst, dport, ts_end, "
                "pkts_up, bytes_up, pkts_down, bytes_down) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (f["ct_id"], f.get("ts_start") or f["now"], f["proto"], f["src"], f["sport"],
                 f["dst"], f["dport"]) + counters)
    elif kind == "dns":
        ts, r = ev[1], ev[2]
        ttls = [int(t) for t in (r.get("dns.resp.ttl") or "").split(",") if t.isdigit()]
        qname = r["dns.qry.name"].lower()
        db.execute(
            "INSERT INTO dns (ts, client, qname, qtype, cnames, ttl) VALUES (?,?,?,?,?,?)",
            (ts, r.get("ip.dst"), qname, first(r.get("dns.qry.type")),
             r.get("dns.cname") or None, min(ttls) if ttls else None))
        # iOS asks for HTTPS (type 65) records and often connects to their ipv4hint
        ips = (r.get("dns.a") or "").split(",") + (r.get("dns.svcb.svcparam.ipv4hint.ip") or "").split(",")
        for ip in set(filter(None, ips)):
            db.execute("INSERT INTO dns_ip (ts, ip, qname) VALUES (?,?,?)", (ts, ip, qname))
    elif kind == "tls":
        ts, r = ev[1], ev[2]
        quic = bool(r.get("udp.dstport"))
        db.execute(
            "INSERT INTO tls (ts, proto, src, sport, dst, dport, sni, alpn) VALUES (?,?,?,?,?,?,?,?)",
            (ts, "udp" if quic else "tcp", first(r.get("ip.src")),
             first(r.get("udp.srcport" if quic else "tcp.srcport")), first(r.get("ip.dst")),
             first(r.get("udp.dstport" if quic else "tcp.dstport")),
             first(r.get("tls.handshake.extensions_server_name")),
             r.get("tls.handshake.extensions_alpn_str") or None))


def main():
    db = sqlite3.connect(DB, isolation_level=None)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=NORMAL")
    with open(os.path.join(HERE, "schema.sql")) as fh:
        db.executescript(fh.read())

    for target in (conntrack_reader, counter_poller, tshark_reader, analyzer_loop):
        threading.Thread(target=target, daemon=True).start()
    log(f"collecting for peer {PEER} into {DB}")

    while True:
        batch = [events.get()]
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            try:
                batch.append(events.get(timeout=max(0, deadline - time.monotonic())))
            except queue.Empty:
                break
        db.execute("BEGIN")
        for ev in batch:
            try:
                write(db, ev)
            except Exception as e:  # one bad event must not kill the collector
                log("write error:", e, ev)
        db.execute("COMMIT")


if __name__ == "__main__":
    main()
