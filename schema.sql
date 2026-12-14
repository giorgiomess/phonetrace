-- phonetrace: raw observations of the iPhone's traffic through the WireGuard tunnel.

-- One row per conntrack connection. Inserted on NEW, completed on DESTROY
-- (end time + byte/packet counters, which need nf_conntrack_acct=1).
CREATE TABLE IF NOT EXISTS flows (
    id          INTEGER PRIMARY KEY,
    ct_id       INTEGER NOT NULL,
    ts_start    REAL    NOT NULL,
    ts_end      REAL,
    proto       TEXT    NOT NULL,
    src         TEXT    NOT NULL,
    sport       INTEGER,
    dst         TEXT    NOT NULL,
    dport       INTEGER,
    pkts_up     INTEGER,
    bytes_up    INTEGER,
    pkts_down   INTEGER,
    bytes_down  INTEGER
);
CREATE INDEX IF NOT EXISTS flows_ts   ON flows(ts_start);
CREATE INDEX IF NOT EXISTS flows_open ON flows(ct_id) WHERE ts_end IS NULL;

-- DNS responses sent to the phone (passive DNS).
CREATE TABLE IF NOT EXISTS dns (
    id      INTEGER PRIMARY KEY,
    ts      REAL NOT NULL,
    client  TEXT NOT NULL,
    qname   TEXT NOT NULL,
    qtype   INTEGER,
    cnames  TEXT,
    ttl     INTEGER
);
CREATE INDEX IF NOT EXISTS dns_ts ON dns(ts);

-- Exploded A records: which name resolved to which IP, and when.
CREATE TABLE IF NOT EXISTS dns_ip (
    ts      REAL NOT NULL,
    ip      TEXT NOT NULL,
    qname   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS dns_ip_ip ON dns_ip(ip, ts);

-- TLS / QUIC ClientHello: the SNI the phone asked for on a given 5-tuple.
CREATE TABLE IF NOT EXISTS tls (
    id      INTEGER PRIMARY KEY,
    ts      REAL NOT NULL,
    proto   TEXT NOT NULL,
    src     TEXT NOT NULL,
    sport   INTEGER,
    dst     TEXT NOT NULL,
    dport   INTEGER,
    sni     TEXT,
    alpn    TEXT
);
CREATE INDEX IF NOT EXISTS tls_tuple ON tls(dst, dport, sport);

CREATE INDEX IF NOT EXISTS tls_dst_ts ON tls(dst, ts);

-- Flows with the best available hostname, in decreasing order of confidence:
--   sni     ClientHello seen on this very 5-tuple
--   dns     most recent DNS answer (A or HTTPS ipv4hint) for the destination IP
--   sni_ip  most recent SNI seen towards the same IP in the last hour; covers
--           QUIC connection migration, where the new 5-tuple has no ClientHello
DROP VIEW IF EXISTS flows_named;
CREATE VIEW flows_named AS
SELECT *,
       COALESCE(sni, dns, sni_ip) AS host,
       CASE WHEN sni IS NOT NULL THEN 'sni'
            WHEN dns IS NOT NULL THEN 'dns'
            WHEN sni_ip IS NOT NULL THEN 'sni_ip' END AS host_src
FROM (
  SELECT f.*,
         (SELECT t.sni FROM tls t
           WHERE t.dst = f.dst AND t.dport = f.dport AND t.sport = f.sport
             AND t.proto = f.proto AND t.ts BETWEEN f.ts_start - 5 AND f.ts_start + 30
           ORDER BY t.ts DESC LIMIT 1) AS sni,
         (SELECT d.qname FROM dns_ip d
           WHERE d.ip = f.dst AND d.ts <= f.ts_start + 1
           ORDER BY d.ts DESC LIMIT 1) AS dns,
         (SELECT t.sni FROM tls t
           WHERE t.dst = f.dst AND t.sni IS NOT NULL
             AND t.ts BETWEEN f.ts_start - 3600 AND f.ts_start + 1
           ORDER BY t.ts DESC LIMIT 1) AS sni_ip
  FROM flows f
);

-- Output of `pt.py label`: one row per flow, recomputed with --rebuild when
-- signatures.toml or the ASN database change.
CREATE TABLE IF NOT EXISTS flow_labels (
    flow_id   INTEGER PRIMARY KEY REFERENCES flows(id),
    host      TEXT,
    host_src  TEXT,
    asn       INTEGER,
    as_name   TEXT,
    cc        TEXT,
    label     TEXT,
    kind      TEXT,
    score     INTEGER
);
CREATE INDEX IF NOT EXISTS flow_labels_label ON flow_labels(label);

-- Output of analyze.py: one row per minute, and the smoothed sessions.
CREATE TABLE IF NOT EXISTS windows (
    ts         INTEGER PRIMARY KEY,
    state      TEXT NOT NULL,
    kind       TEXT NOT NULL,
    score      REAL,
    conf       REAL,
    bytes      INTEGER,
    new_flows  INTEGER,
    detail     TEXT
);
CREATE TABLE IF NOT EXISTS sessions (
    id          INTEGER PRIMARY KEY,
    ts_start    INTEGER NOT NULL,
    ts_end      INTEGER NOT NULL,
    state       TEXT NOT NULL,
    kind        TEXT NOT NULL,
    title       TEXT,
    bytes       INTEGER,
    new_flows   INTEGER,
    conf        REAL,
    windows     INTEGER,
    bg_windows  INTEGER
);
CREATE INDEX IF NOT EXISTS sessions_ts ON sessions(ts_start);

-- Byte deltas of flows over time (conntrack counter snapshots every ~30 s plus
-- the final counters at DESTROY). Sum per flow = flows.bytes_up/bytes_down.
CREATE TABLE IF NOT EXISTS flow_bytes (
    flow_id     INTEGER NOT NULL REFERENCES flows(id),
    ts          REAL    NOT NULL,
    bytes_up    INTEGER NOT NULL,
    bytes_down  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS flow_bytes_ts   ON flow_bytes(ts);
CREATE INDEX IF NOT EXISTS flow_bytes_flow ON flow_bytes(flow_id);

-- Ground truth from iOS Shortcuts automations ("when <app> is opened/closed"
-- -> GET /api/truth?app=<label>&e=open|close). Temporary: used by
-- `pt.py eval`, `pt.py learn` and `pt.py tune` during the training period.
CREATE TABLE IF NOT EXISTS truth_events (
    id      INTEGER PRIMARY KEY,
    ts      REAL NOT NULL,
    app     TEXT NOT NULL,
    event   TEXT NOT NULL CHECK (event IN ('open', 'close')),
    source  TEXT
);
CREATE INDEX IF NOT EXISTS truth_ts ON truth_events(ts);

-- Phase 5 shadow mode: the learned classifier's state per minute (written by ml.py live)
CREATE TABLE IF NOT EXISTS ml_windows (
    ts      INTEGER PRIMARY KEY,  -- window start (epoch, multiple of 60)
    state   TEXT NOT NULL,        -- app label, "web" or "rest"
    conf    REAL,                 -- probability of that state
    top     TEXT                  -- JSON {state: probability} of the top candidates
);
