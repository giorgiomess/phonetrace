#!/usr/bin/env python3
"""phonetrace web UI: a read-only JSON API over the SQLite DB plus one static page.

  GET /                          timeline page (static/index.html)
  GET /api/labels                label -> {title, kind}
  GET /api/sessions?from=&to=[&source=ml]
                                 sessions overlapping [from, to) (epoch seconds), from the
                                 rule system (default) or from the learned model
  GET /api/windows?from=&to=     per-minute windows
  GET /api/hosts?from=&to=       top hosts by traffic in [from, to)
  GET /api/flows?limit=          most recent connections (live log)
  GET /api/truth?app=&e=open|close   record a ground-truth event (iOS Shortcuts)
  GET /api/truth_intervals?from=&to= ground-truth app intervals
  GET /api/eval?from=&to=        per-app precision/recall against the ground truth
                                 (+ "ml": the learned model, only on minutes the model that
                                 classified them was not trained on, and the rules on the same minutes)
  GET /api/ml_windows?from=&to=  per-minute states of the learned model (shadow mode)
  GET /api/ml_meta               when/what the model was trained on
"""
import json
import os
import sqlite3
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import labels
import truth

HERE = os.path.dirname(os.path.abspath(__file__))
DB = os.environ.get("PT_DB", os.path.join(HERE, "data", "phonetrace.db"))
BIND = os.environ.get("PT_WEB_BIND", "0.0.0.0")
PORT = int(os.environ.get("PT_WEB_PORT", "8790"))
INDEX = os.path.join(HERE, "static", "index.html")
ML_META = os.path.join(HERE, "data", "ml.json")


def query(sql, params=()):
    db = sqlite3.connect(f"file:{DB}?mode=ro", uri=True, timeout=10)
    db.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in db.execute(sql, params)]
    finally:
        db.close()


def rng(qs):
    now = time.time()
    to = float(qs.get("to", [now])[0])
    frm = float(qs.get("from", [to - 86400])[0])
    return frm, to


def api_labels(qs):
    sigs = labels.Signatures()
    out = {k: {"title": v.get("title", k), "kind": v.get("kind")} for k, v in sigs.labels.items()}
    out["web"] = {"title": "Navigazione web / altro", "kind": "app"}
    out["rest"] = {"title": "Riposo", "kind": "rest"}
    return out


def api_sessions(qs):
    frm, to = rng(qs)
    if qs.get("source", ["rules"])[0] == "ml":
        return ml_sessions(frm, to)
    return query("SELECT ts_start, ts_end, state, kind, title, bytes, new_flows, conf, windows, bg_windows "
                 "FROM sessions WHERE ts_end > ? AND ts_start < ? ORDER BY ts_start", (frm, to))


def ml_sessions(frm, to):
    """Runs of equal per-minute model states -> sessions shaped like the rules' ones.
    A lone rest minute inside one app's run is folded into it (display only:
    evaluation uses the raw minutes)."""
    try:
        rows = query("SELECT m.ts, m.state, m.conf, w.bytes, w.new_flows FROM ml_windows m "
                     "LEFT JOIN windows w ON w.ts = m.ts WHERE m.ts >= ? AND m.ts < ? ORDER BY m.ts",
                     (frm - 60, to))
    except sqlite3.OperationalError:
        return []
    for i in range(1, len(rows) - 1):
        a, b, c = rows[i - 1], rows[i], rows[i + 1]
        if (b["state"] == "rest" and a["state"] == c["state"] != "rest"
                and b["ts"] - a["ts"] == 60 and c["ts"] - b["ts"] == 60):
            b["state"] = a["state"]
    sigs = labels.Signatures()
    title = lambda s: "Riposo" if s == "rest" else "Navigazione web / altro" if s == "web" else \
        sigs.labels.get(s, {}).get("title", s)
    out = []
    for r in rows:
        cur = out[-1] if out else None
        if cur and cur["state"] == r["state"] and r["ts"] == cur["ts_end"]:
            cur["ts_end"] += 60
        else:
            cur = {"ts_start": r["ts"], "ts_end": r["ts"] + 60, "state": r["state"],
                   "kind": "rest" if r["state"] == "rest" else "app", "title": title(r["state"]),
                   "bytes": 0, "new_flows": 0, "conf": 0.0, "windows": 0, "bg_windows": 0}
            out.append(cur)
        cur["bytes"] += r["bytes"] or 0
        cur["new_flows"] += r["new_flows"] or 0
        cur["conf"] += r["conf"] or 0
        cur["windows"] += 1
    for c in out:
        c["conf"] /= c["windows"]
    return [c for c in out if c["ts_end"] > frm]


def api_windows(qs):
    frm, to = rng(qs)
    rows = query("SELECT ts, state, kind, score, conf, bytes, new_flows, detail FROM windows "
                 "WHERE ts >= ? AND ts < ? ORDER BY ts", (frm, to))
    for r in rows:
        r["detail"] = json.loads(r["detail"] or "{}")
    return rows


def api_hosts(qs):
    frm, to = rng(qs)
    limit = int(qs.get("limit", [40])[0])
    # bytes from counter snapshots in range; flows without snapshots (older data)
    # fall back to their total if they started in range
    return query(
        "SELECT coalesce(l.host, f.dst) AS host, l.host_src, l.label, l.kind, l.asn, l.as_name, "
        "       group_concat(DISTINCT f.proto || '/' || f.dport) AS ports, "
        "       count(DISTINCT CASE WHEN f.ts_start >= ? AND f.ts_start < ? THEN f.id END) AS conns, "
        "       sum(coalesce(b.bytes_down, CASE WHEN f.ts_start >= ? AND f.ts_start < ? AND NOT EXISTS "
        "           (SELECT 1 FROM flow_bytes x WHERE x.flow_id = f.id) THEN f.bytes_down END, 0)) AS down, "
        "       sum(coalesce(b.bytes_up, CASE WHEN f.ts_start >= ? AND f.ts_start < ? AND NOT EXISTS "
        "           (SELECT 1 FROM flow_bytes x WHERE x.flow_id = f.id) THEN f.bytes_up END, 0)) AS up "
        "FROM flows f JOIN flow_labels l ON l.flow_id = f.id "
        "LEFT JOIN flow_bytes b ON b.flow_id = f.id AND b.ts >= ? AND b.ts < ? "
        "WHERE f.dport IS NOT 53 AND f.ts_start < ? AND coalesce(f.ts_end, ?) >= ? "
        "GROUP BY 1 HAVING conns > 0 OR down + up > 0 ORDER BY down + up DESC, conns DESC LIMIT ?",
        (frm, to, frm, to, frm, to, frm, to, to, to, frm, limit))


def api_flows(qs):
    limit = min(int(qs.get("limit", [150])[0]), 1000)
    return query(
        "SELECT f.id, f.ts_start, f.ts_end, f.proto, f.dst, f.dport, l.host, l.host_src, l.label, l.kind, "
        "       l.asn, l.as_name, "
        "       coalesce((SELECT sum(bytes_down) FROM flow_bytes b WHERE b.flow_id = f.id), f.bytes_down) AS down, "
        "       coalesce((SELECT sum(bytes_up) FROM flow_bytes b WHERE b.flow_id = f.id), f.bytes_up) AS up "
        "FROM flows f LEFT JOIN flow_labels l ON l.flow_id = f.id "
        "WHERE f.dport IS NOT 53 ORDER BY f.ts_start DESC LIMIT ?", (limit,))


def api_truth(qs):
    app = qs.get("app", [""])[0].strip().lower()
    event = qs.get("e", qs.get("event", [""]))[0].strip().lower()
    if app not in labels.Signatures().labels and app != "web":
        raise ValueError(f"unknown app {app!r}")
    if event not in ("open", "close"):
        raise ValueError("e must be open or close")
    db = sqlite3.connect(DB, timeout=10)
    try:
        db.execute("INSERT INTO truth_events (ts, app, event, source) VALUES (?,?,?, 'shortcuts')",
                   (time.time(), app, event))
        db.commit()
    finally:
        db.close()
    return {"ok": True, "app": app, "event": event}


def api_truth_intervals(qs):
    frm, to = rng(qs)
    db = sqlite3.connect(f"file:{DB}?mode=ro", uri=True, timeout=10)
    try:
        return [{"app": a, "from": t0, "to": t1} for a, t0, t1 in truth.intervals(db, frm, to) if t1 > frm]
    finally:
        db.close()


def api_eval(qs):
    frm, to = rng(qs)
    db = sqlite3.connect(f"file:{DB}?mode=ro", uri=True, timeout=10)
    out = {}
    try:
        out = truth.eval_range(db, frm, to) or {}
        # the model is only judged on minutes its classifying model had not seen in training
        pred = dict(db.execute("SELECT ts, state FROM ml_windows WHERE ts >= ? AND ts < ? "
                               "AND model_until IS NOT NULL AND ts >= model_until", (frm, to)))
        tr = {w: t for w, t in truth.truth_over(db, frm, to).items() if w in pred} if pred else {}
        if tr:
            out["ml"] = truth.evaluate(tr, pred)
            out["ml"]["from"] = min(tr)
            # the rules on exactly the same minutes, for a fair comparison
            out["ml"]["rules"] = truth.evaluate(tr, truth.pred_from_sessions(db, min(tr), max(tr) + 60))
        return out
    except sqlite3.OperationalError:     # no ml_windows yet
        return out
    finally:
        db.close()


def api_ml_windows(qs):
    frm, to = rng(qs)
    try:
        rows = query("SELECT ts, state, conf, top FROM ml_windows WHERE ts >= ? AND ts < ? ORDER BY ts", (frm, to))
    except sqlite3.OperationalError:     # table created by the first `ml.py live` run
        return []
    for r in rows:
        r["top"] = json.loads(r["top"] or "{}")
    return rows


def api_ml_meta(qs):
    try:
        with open(ML_META) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


ROUTES = {"/api/labels": api_labels, "/api/sessions": api_sessions, "/api/windows": api_windows,
          "/api/hosts": api_hosts, "/api/flows": api_flows, "/api/truth": api_truth,
          "/api/truth_intervals": api_truth_intervals, "/api/eval": api_eval,
          "/api/ml_windows": api_ml_windows, "/api/ml_meta": api_ml_meta}


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlparse(self.path)
        if url.path in ("/", "/index.html"):
            with open(INDEX, "rb") as fh:
                return self._send(200, fh.read(), "text/html; charset=utf-8")
        fn = ROUTES.get(url.path)
        if not fn:
            return self._send(404, b"not found", "text/plain")
        try:
            body = json.dumps(fn(parse_qs(url.query))).encode()
        except (ValueError, sqlite3.Error) as e:
            return self._send(400, json.dumps({"error": str(e)}).encode(), "application/json")
        self._send(200, body, "application/json")

    def log_message(self, fmt, *args):  # keep the journal quiet
        pass


if __name__ == "__main__":
    print(f"phonetrace UI on http://{BIND}:{PORT}", flush=True)
    ThreadingHTTPServer((BIND, PORT), Handler).serve_forever()
