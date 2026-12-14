"""Flow labelling: hostname + ASN + port -> label from signatures.toml.

Labels have a `kind`:
  app     the user is (probably) using this app in the foreground
  shared  infrastructure shared by several apps (Meta, Google, Apple CDNs);
          the sessionizer resolves it from context
  system  OS / background sync that happens without user interaction
  ads     analytics, telemetry, ad networks
"""
import gzip
import ipaddress
import os
import sqlite3
import tomllib

HERE = os.path.dirname(os.path.abspath(__file__))
SIGNATURES = os.path.join(HERE, "signatures.toml")
LEARNED = os.path.join(HERE, "data", "learned.toml")   # written by `pt.py learn --apply`
ASN_DB = os.path.join(HERE, "data", "asn.db")

# Specificity of each kind of match: the highest-scoring rule wins.
SCORE_DOMAIN = 100   # + length of the matched suffix, so longer suffixes win
SCORE_CIDR = 90
SCORE_ASN_PORT = 60
SCORE_PORT = 40
SCORE_ASN = 20


def build_asn_db(tsv_gz, out=ASN_DB):
    """Build the ASN lookup DB from an iptoasn.com ip2asn-v4.tsv.gz file."""
    tmp = out + ".tmp"
    if os.path.exists(tmp):
        os.remove(tmp)
    db = sqlite3.connect(tmp)
    db.execute("CREATE TABLE asn (start INTEGER PRIMARY KEY, end INTEGER, asn INTEGER, cc TEXT, name TEXT)")
    rows = 0
    with gzip.open(tsv_gz, "rt", encoding="utf-8", errors="replace") as fh:
        batch = []
        for line in fh:
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 5 or parts[2] == "0":  # "Not routed"
                continue
            batch.append((int(ipaddress.IPv4Address(parts[0])), int(ipaddress.IPv4Address(parts[1])),
                          int(parts[2]), parts[3], parts[4]))
            if len(batch) >= 10000:
                db.executemany("INSERT OR REPLACE INTO asn VALUES (?,?,?,?,?)", batch)
                rows += len(batch)
                batch = []
        db.executemany("INSERT OR REPLACE INTO asn VALUES (?,?,?,?,?)", batch)
        rows += len(batch)
    db.commit()
    db.close()
    os.replace(tmp, out)
    return rows


class AsnLookup:
    def __init__(self, path=ASN_DB):
        self.db = sqlite3.connect(f"file:{path}?mode=ro", uri=True) if os.path.exists(path) else None
        self.cache = {}

    def __call__(self, ip):
        """-> (asn, cc, name) or (None, None, None)."""
        if ip in self.cache:
            return self.cache[ip]
        res = (None, None, None)
        try:
            n = int(ipaddress.IPv4Address(ip))
        except ValueError:
            n = None
        if self.db is not None and n is not None:
            row = self.db.execute(
                "SELECT end, asn, cc, name FROM asn WHERE start <= ? ORDER BY start DESC LIMIT 1", (n,)).fetchone()
            if row and row[0] >= n:
                res = row[1:]
        self.cache[ip] = res
        return res


def _parse_port(spec):
    """'udp/3478-3497' -> ('udp', 3478, 3497)."""
    proto, ports = spec.split("/")
    lo, _, hi = ports.partition("-")
    return proto, int(lo), int(hi or lo)


class Signatures:
    def __init__(self, path=SIGNATURES, learned=LEARNED):
        with open(path, "rb") as fh:
            cfg = tomllib.load(fh)
        self.labels = cfg["labels"]
        rules = cfg["rule"]
        if learned and os.path.exists(learned):
            # after the hand-written rules: on equal specificity the first match wins
            with open(learned, "rb") as fh:
                rules = rules + tomllib.load(fh).get("rule", [])
        self.rules = []
        for r in rules:
            if r["label"] not in self.labels:
                raise ValueError(f"rule uses undefined label {r['label']!r}")
            self.rules.append({
                "label": r["label"],
                "domains": [d.lower().lstrip(".") for d in r.get("domains", [])],
                "asns": set(r.get("asns", [])),
                "ports": [_parse_port(p) for p in r.get("ports", [])],
                "cidrs": [ipaddress.ip_network(c) for c in r.get("cidrs", [])],
            })

    def match(self, host, asn, proto, dport, ip=None):
        """-> (label, score) of the most specific matching rule, or (None, 0)."""
        best, best_score = None, 0
        host = (host or "").lower()
        try:
            addr = ipaddress.ip_address(ip) if ip else None
        except ValueError:
            addr = None
        for r in self.rules:
            if r["cidrs"] and addr is not None and any(addr in n for n in r["cidrs"]):
                if SCORE_CIDR > best_score:
                    best, best_score = r["label"], SCORE_CIDR
            port_ok = any(p == proto and lo <= (dport or -1) <= hi for p, lo, hi in r["ports"])
            if r["domains"] and host:
                for d in r["domains"]:
                    if host == d or host.endswith("." + d):
                        score = SCORE_DOMAIN + len(d)
                        if score > best_score:
                            best, best_score = r["label"], score
            if r["asns"] and asn in r["asns"]:
                if r["ports"]:
                    score = SCORE_ASN_PORT if port_ok else 0
                else:
                    score = SCORE_ASN
                if score > best_score:
                    best, best_score = r["label"], score
            elif r["ports"] and not r["asns"] and not r["domains"] and not r["cidrs"] and port_ok:
                if SCORE_PORT > best_score:
                    best, best_score = r["label"], SCORE_PORT
        return best, best_score

    def kind(self, label):
        return self.labels.get(label, {}).get("kind", "unknown")
