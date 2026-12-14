#!/usr/bin/env python3
"""phonetrace CLI.

  pt.py update-asn [--file ip2asn-v4.tsv.gz]   download/build the ASN database
  pt.py label [--rebuild]                      label flows (hostname + ASN + signatures)
  pt.py flows [--since 30m] [--label X]        recent labelled flows
  pt.py unknown [--since 24h]                  what the signatures don't cover yet
  pt.py summary [--since 2h] [--bucket 5m]     top labels per time bucket
  pt.py analyze [--full]                       label + recompute windows/sessions
  pt.py sessions [--since 12h]                 activity timeline

  ground truth (training period, from iOS Shortcuts or added by hand):
  pt.py truth [--since 24h]                    list truth events
  pt.py truth-add APP HH:MM HH:MM [--date D]   add a known interval (e.g. a manual test)
  pt.py truth-from HH:MM [--date D]            Shortcuts automations are complete from this time on
  pt.py eval [--since 7d] [--tolerance 1]      per-app precision / recall
  pt.py learn [--apply]                        mine new rules -> data/learned.toml
  pt.py tune [--apply]                         grid-search parameters -> data/params.json
"""
import argparse
import json
import os
import sqlite3
import sys
import time
import urllib.request

import analyze
import labels
import truth

HERE = os.path.dirname(os.path.abspath(__file__))
DB = os.environ.get("PT_DB", os.path.join(HERE, "data", "phonetrace.db"))
ASN_URL = "https://iptoasn.com/data/ip2asn-v4.tsv.gz"

# the server runs in UTC; show times where the phone lives
os.environ["TZ"] = os.environ.get("PT_TZ", "Europe/Rome")
time.tzset()


def connect():
    db = sqlite3.connect(DB, timeout=30, isolation_level=None)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA busy_timeout=30000")
    with open(os.path.join(HERE, "schema.sql")) as fh:
        db.executescript(fh.read())
    return db


def duration(s):
    units = {"s": 1, "m": 60, "h": 3600, "d": 86400}
    return float(s[:-1]) * units[s[-1]] if s[-1] in units else float(s)


def fmt_bytes(n):
    n = n or 0
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f}{unit}" if unit == "B" else f"{n:.1f}{unit}"
        n /= 1024


def hhmm(ts):
    return time.strftime("%H:%M:%S", time.localtime(ts))


def table(rows, cols):
    rows = [[("" if v is None else str(v)) for v in r] for r in rows]
    widths = [max([len(c)] + [len(r[i]) for r in rows]) for i, c in enumerate(cols)]
    print("  ".join(c.ljust(w) for c, w in zip(cols, widths)))
    print("  ".join("-" * w for w in widths))
    for r in rows:
        print("  ".join(v.ljust(w) for v, w in zip(r, widths)))


# --- commands ------------------------------------------------------------------

def cmd_update_asn(args):
    src = args.file
    if not src:
        os.makedirs(os.path.join(HERE, "data", "asn"), exist_ok=True)
        src = os.path.join(HERE, "data", "asn", "ip2asn-v4.tsv.gz")
        print(f"downloading {ASN_URL}")
        urllib.request.urlretrieve(ASN_URL, src)
    n = labels.build_asn_db(src)
    print(f"{n} ranges -> {labels.ASN_DB}; run `pt.py label --rebuild` to apply")


def cmd_label(args):
    print(f"labelled {analyze.label_pending(connect(), rebuild=args.rebuild)} flows")


def cmd_analyze(args):
    print(f"{analyze.run(connect(), full=args.full)} sessions recomputed")


def cmd_sessions(args):
    db = connect()
    rows = db.execute("SELECT * FROM sessions WHERE ts_end > ? ORDER BY ts_start",
                      (time.time() - duration(args.since),)).fetchall()
    table([(f"{hhmm(r['ts_start'])[:5]} -> {hhmm(r['ts_end'])[:5]}", f"{r['windows']}m",
            r["title"], f"{r['conf']:.0%}" if r["kind"] == "app" else "", r["new_flows"], fmt_bytes(r["bytes"]))
           for r in rows],
          ["from -> to", "dur", "activity", "conf", "conns", "traffic"])


def cmd_truth(args):
    db = connect()
    rows = db.execute("SELECT ts, app, event, source FROM truth_events WHERE ts > ? ORDER BY ts",
                      (time.time() - duration(args.since),)).fetchall()
    table([(time.strftime("%d/%m %H:%M:%S", time.localtime(r["ts"])), r["app"], r["event"], r["source"] or "")
           for r in rows], ["time", "app", "event", "source"])


def cmd_truth_add(args):
    sigs = labels.Signatures()
    if args.app not in sigs.labels and args.app != "web":
        sys.exit(f"unknown app label {args.app!r}")
    day = args.date or time.strftime("%Y-%m-%d")
    t0, t1 = (time.mktime(time.strptime(f"{day} {t}", "%Y-%m-%d %H:%M")) for t in (args.start, args.end))
    db = connect()
    db.executemany("INSERT INTO truth_events (ts, app, event, source) VALUES (?,?,?, 'manual')",
                   [(t0, args.app, "open"), (t1, args.app, "close")])
    print(f"{args.app}: {day} {args.start} -> {args.end}")


def cmd_truth_from(args):
    day = args.date or time.strftime("%Y-%m-%d")
    ts = time.mktime(time.strptime(f"{day} {args.time}", "%Y-%m-%d %H:%M"))
    truth.set_config(shortcuts_from=ts)
    print(f"Shortcuts ground truth observed from {day} {args.time}")


def print_eval(res):
    table([(a, r["truth_min"], r["tp"], r["fp"], r["fn"], f'{r["precision"]:.0%}', f'{r["recall"]:.0%}', f'{r["f1"]:.2f}')
           for a, r in sorted(res["apps"].items(), key=lambda x: -x[1]["truth_min"])],
          ["app", "truth min", "tp", "fp", "fn", "precision", "recall", "f1"])
    print(f"\nmacro-F1 {res['macro_f1']:.2f} over {res['windows']} minutes")


def cmd_eval(args):
    db = connect()
    res = truth.eval_range(db, time.time() - duration(args.since), tolerance=args.tolerance)
    if not res:
        sys.exit("no ground truth yet")
    print_eval(res)
    if args.confusion:
        print("\ntruth > predicted (minutes):")
        for k, n in res["confusion"].items():
            print(f"  {k:40} {n}")


def cmd_learn(args):
    props = truth.learn(connect())
    table([(p["type"], p["value"], p["app"], p["flows"], p["windows"], f'{p["share"]:.0%}', p["current"] or "-")
           for p in props], ["type", "value", "-> app", "flows", "minutes", "share", "now labelled"])
    if args.apply and props:
        print(f"written {truth.write_learned(props)}; run `pt.py label --rebuild && pt.py analyze --full`")


def cmd_tune(args):
    db = connect()
    current = analyze.load_params()
    results = truth.tune(db, args.tolerance)
    if not results:
        sys.exit("no ground truth yet")
    cur = next((r for r in results if all(r[1][k] == current[k] for k in r[1])), None)
    print(f"current parameters: macro-F1 {cur[0]:.2f}" if cur else "current parameters are outside the grid")
    table([(f"{f1:.3f}",) + tuple(p.values()) for f1, p, _ in results[:8]], ["macro-F1"] + list(results[0][1]))
    best_f1, best, best_res = results[0]
    if args.apply:
        if cur and best_f1 <= cur[0]:
            print("no improvement over the current parameters; nothing written")
            return
        os.makedirs(os.path.dirname(analyze.PARAMS_FILE), exist_ok=True)
        with open(analyze.PARAMS_FILE, "w") as fh:
            json.dump({"params": best, "macro_f1": best_f1, "minutes": best_res["windows"],
                       "tuned_at": time.strftime("%Y-%m-%d %H:%M")}, fh, indent=2)
        print(f"written {analyze.PARAMS_FILE}; run `pt.py analyze --full`")


def cmd_flows(args):
    db = connect()
    q = ("SELECT f.ts_start, f.proto, f.dst, f.dport, f.bytes_down, f.bytes_up, l.host, l.host_src, "
         "l.asn, l.as_name, l.label, l.kind FROM flows f JOIN flow_labels l ON l.flow_id = f.id "
         "WHERE f.ts_start > ? AND f.dport <> 53")
    params = [time.time() - duration(args.since)]
    if args.label:
        q += " AND l.label = ?"
        params.append(args.label)
    q += " ORDER BY f.ts_start DESC LIMIT ?"
    params.append(args.limit)
    rows = db.execute(q, params).fetchall()
    table([(hhmm(r["ts_start"]), f'{r["proto"]}/{r["dport"]}', r["dst"], r["host"] or "",
            r["host_src"] or "", f'AS{r["asn"]} {(r["as_name"] or "")[:22]}' if r["asn"] else "",
            r["label"] or "?", r["kind"] or "", fmt_bytes(r["bytes_down"]), fmt_bytes(r["bytes_up"]))
           for r in reversed(rows)],
          ["time", "port", "dst", "host", "via", "asn", "label", "kind", "down", "up"])


def cmd_unknown(args):
    db = connect()
    rows = db.execute(
        "SELECT COALESCE(l.host, '(' || f.dst || ')') AS what, l.asn, l.as_name, l.label, "
        "count(*) n, sum(coalesce(f.bytes_down,0)) down "
        "FROM flows f JOIN flow_labels l ON l.flow_id = f.id "
        "WHERE f.ts_start > ? AND f.dport <> 53 AND (l.label IS NULL OR l.kind = 'shared' AND l.score < 100) "
        "GROUP BY what ORDER BY n DESC LIMIT ?",
        (time.time() - duration(args.since), args.limit)).fetchall()
    table([(r["what"], f'AS{r["asn"]}' if r["asn"] else "", (r["as_name"] or "")[:30],
            r["label"] or "?", r["n"], fmt_bytes(r["down"])) for r in rows],
          ["host / ip", "asn", "as name", "label", "flows", "down"])


def cmd_summary(args):
    db = connect()
    bucket = int(duration(args.bucket))
    rows = db.execute(
        "SELECT CAST(f.ts_start / ? AS INTEGER) * ? AS b, COALESCE(l.label, '?') label, l.kind, "
        "count(*) n, sum(coalesce(f.bytes_down,0) + coalesce(f.bytes_up,0)) bytes "
        "FROM flows f JOIN flow_labels l ON l.flow_id = f.id "
        "WHERE f.ts_start > ? AND f.dport <> 53 GROUP BY b, label ORDER BY b, bytes DESC",
        (bucket, bucket, time.time() - duration(args.since))).fetchall()
    buckets = {}
    for r in rows:
        buckets.setdefault(r["b"], []).append(r)
    out = []
    for b, rs in buckets.items():
        apps = [r for r in rs if r["kind"] == "app"]
        top = ", ".join(f'{r["label"]} {fmt_bytes(r["bytes"])}' for r in rs[:4])
        out.append((f"{hhmm(b)[:5]}-{hhmm(b + bucket)[:5]}", sum(r["n"] for r in rs),
                    fmt_bytes(sum(r["bytes"] for r in rs)), apps[0]["label"] if apps else "-", top))
    table(out, ["window", "flows", "traffic", "top app", "top labels (bytes)"])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("update-asn"); p.add_argument("--file"); p.set_defaults(fn=cmd_update_asn)
    p = sub.add_parser("label"); p.add_argument("--rebuild", action="store_true"); p.set_defaults(fn=cmd_label)
    p = sub.add_parser("flows"); p.add_argument("--since", default="30m"); p.add_argument("--label")
    p.add_argument("--limit", type=int, default=60); p.set_defaults(fn=cmd_flows)
    p = sub.add_parser("unknown"); p.add_argument("--since", default="24h")
    p.add_argument("--limit", type=int, default=40); p.set_defaults(fn=cmd_unknown)
    p = sub.add_parser("summary"); p.add_argument("--since", default="2h"); p.add_argument("--bucket", default="5m")
    p.set_defaults(fn=cmd_summary)
    p = sub.add_parser("analyze"); p.add_argument("--full", action="store_true"); p.set_defaults(fn=cmd_analyze)
    p = sub.add_parser("sessions"); p.add_argument("--since", default="12h"); p.set_defaults(fn=cmd_sessions)
    p = sub.add_parser("truth"); p.add_argument("--since", default="24h"); p.set_defaults(fn=cmd_truth)
    p = sub.add_parser("truth-add"); p.add_argument("app"); p.add_argument("start"); p.add_argument("end")
    p.add_argument("--date"); p.set_defaults(fn=cmd_truth_add)
    p = sub.add_parser("truth-from"); p.add_argument("time"); p.add_argument("--date"); p.set_defaults(fn=cmd_truth_from)
    p = sub.add_parser("eval"); p.add_argument("--since", default="7d"); p.add_argument("--tolerance", type=int, default=1)
    p.add_argument("--confusion", action="store_true"); p.set_defaults(fn=cmd_eval)
    p = sub.add_parser("learn"); p.add_argument("--apply", action="store_true"); p.set_defaults(fn=cmd_learn)
    p = sub.add_parser("tune"); p.add_argument("--apply", action="store_true")
    p.add_argument("--tolerance", type=int, default=1); p.set_defaults(fn=cmd_tune)
    args = ap.parse_args()
    args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
