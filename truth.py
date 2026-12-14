"""Ground truth (iOS Shortcuts open/close events) -> evaluation, rule learning, tuning.

Meant for a training period: once `pt.py eval` is stable, the Shortcuts
automations can be removed. What stays is data/learned.toml (rules mined here)
and data/params.json (parameters chosen by `tune`).
"""
import itertools
import json
import os
import time
from collections import Counter, defaultdict

import analyze
import labels

WINDOW = analyze.WINDOW
MAX_OPEN = 2 * 3600         # safety cap for an "open" whose "close" got lost (Shortcuts is trusted otherwise)
MIN_OVERLAP = 10            # seconds of an app inside a window to call it that app's window (a quick glance counts)
LEARNED = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "learned.toml")
CONFIG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "truth.json")  # {"shortcuts_from": ts}
NONE = "-"                  # truth for "no instrumented app in the foreground"
UNKNOWN = "?"               # a "close" without its "open": the app was open since some unknown time


# --- truth -------------------------------------------------------------------

def intervals(db, start, end):
    """-> [(app, t0, t1)]. An app is in the foreground from its open until its close,
    or until another app opens, whichever comes first."""
    ev = db.execute("SELECT ts, app, event FROM truth_events WHERE ts >= ? AND ts < ? ORDER BY ts",
                    (start - MAX_OPEN, end)).fetchall()
    out = []
    for i, (ts, app, e) in enumerate(ev):
        if e == "close":
            # matching open? (the last event for this app before this close)
            prev_app = [x for x in ev[:i] if x[1] == app]
            if prev_app and prev_app[-1][2] == "close" and ts - prev_app[-1][0] < 60:
                continue  # the automation fired twice
            if not prev_app or prev_app[-1][2] != "open":
                since = ev[i - 1][0] if i else ts - MAX_OPEN
                out.append((UNKNOWN, since, ts))
            continue
        if e != "open":
            continue
        t1 = ts + MAX_OPEN
        for ts2, app2, e2 in ev[i + 1:]:
            if (app2 == app and e2 == "close") or (app2 != app and e2 == "open") or (app2 == app and e2 == "open"):
                t1 = ts2
                break
        out.append((app, ts, min(t1, end)))
    return out


MANUAL_GAP = 15 * 60        # manual events further apart than this are separate tests


def segments(db, now=None):
    """Time spans during which the truth is known -> [(start, end)].

    Manual intervals (`pt.py truth-add`) only cover their own test: each group of
    nearby manual events is one segment, from the first open to the last close.
    Shortcuts automations observe continuously from their first event on, until
    MAX_OPEN after the last one (they may have been removed since).
    """
    now = now or time.time()
    segs = []
    manual = [r[0] for r in db.execute("SELECT ts FROM truth_events WHERE source = 'manual' ORDER BY ts")]
    for ts in manual:
        if segs and ts - segs[-1][1] <= MANUAL_GAP:
            segs[-1][1] = ts
        else:
            segs.append([ts, ts])
    row = db.execute("SELECT min(ts), max(ts) FROM truth_events WHERE source IS NOT 'manual'").fetchone()
    if row[0] is not None:
        # the first automations fire while they are being set up: observe from `truth-from`
        start = max(row[0], get_config().get("shortcuts_from", 0))
        segs.append([start, min(now, row[1] + MAX_OPEN)])
    return [(a, b) for a, b in segs if b > a]


def get_config():
    try:
        with open(CONFIG) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def set_config(**kw):
    cfg = get_config()
    cfg.update(kw)
    with open(CONFIG, "w") as fh:
        json.dump(cfg, fh, indent=2)


def truth_over(db, start=None, end=None):
    """{window_ts: app or NONE} for every known window in [start, end)."""
    out = {}
    for a, b in segments(db):
        a, b = max(a, start or a), min(b, end or b)
        if b > a:
            out.update(truth_windows(intervals(db, a, b), a, b))
    return out


def truth_windows(ivs, start, end):
    """-> {window_ts: app or NONE}"""
    out = {}
    for w in range(int(start // WINDOW * WINDOW), int(end), WINDOW):
        best, best_s = NONE, 0
        for app, t0, t1 in ivs:
            ov = min(t1, w + WINDOW) - max(t0, w)
            if ov > best_s:
                best, best_s = app, ov
        if best == UNKNOWN:
            continue  # not evaluated: we don't know what was open
        out[w] = best if best_s >= MIN_OVERLAP else NONE
    return out


# --- evaluation --------------------------------------------------------------

def evaluate(truth, pred, tolerance=1):
    """Per-app precision/recall on minute windows.

    truth/pred: {window_ts: state}. Only instrumented apps (those with truth events)
    are scored; predictions of other apps, web or rest never count as false positives
    of an instrumented app. With tolerance=k, a miss within k windows of a matching
    window is forgiven (transitions are fuzzy by a minute either way).
    """
    apps = {t for t in truth.values() if t not in (NONE, UNKNOWN)}
    ts = sorted(truth)
    idx = {w: i for i, w in enumerate(ts)}
    near = lambda d, w, a: any(d.get(ts[j]) == a for j in range(max(0, idx[w] - tolerance),
                                                                min(len(ts), idx[w] + tolerance + 1)))
    stats = {a: Counter() for a in apps}
    confusion = Counter()
    for w in ts:
        t, p = truth[w], pred.get(w, "rest")
        confusion[(t, p)] += 1
        for a in apps:
            if t == a and p == a:
                stats[a]["tp"] += 1
            elif p == a and t != a and not near(truth, w, a):
                stats[a]["fp"] += 1
            elif t == a and p != a and not near(pred, w, a):
                stats[a]["fn"] += 1
    res = {}
    for a, c in stats.items():
        prec = c["tp"] / (c["tp"] + c["fp"]) if c["tp"] + c["fp"] else 0.0
        rec = c["tp"] / (c["tp"] + c["fn"]) if c["tp"] + c["fn"] else 0.0
        f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
        res[a] = {"precision": prec, "recall": rec, "f1": f1, "truth_min": sum(1 for v in truth.values() if v == a),
                  "tp": c["tp"], "fp": c["fp"], "fn": c["fn"]}
    macro = sum(r["f1"] for r in res.values()) / len(res) if res else 0.0
    return {"apps": res, "macro_f1": macro, "windows": len(ts),
            "confusion": {f"{t}>{p}": n for (t, p), n in confusion.most_common(25)}}


def pred_from_sessions(db, start, end):
    pred = {}
    for s0, s1, state in db.execute("SELECT ts_start, ts_end, state FROM sessions WHERE ts_end > ? AND ts_start < ?",
                                    (start, end)):
        for w in range(int(s0), int(s1), WINDOW):
            pred[w] = state
    return pred


def eval_range(db, start=None, end=None, tolerance=1):
    truth = truth_over(db, start, end)
    if not truth:
        return None
    return evaluate(truth, pred_from_sessions(db, min(truth), max(truth) + WINDOW), tolerance)


# --- rule learning -------------------------------------------------------------

def group_key(host, asn):
    """Registrable-ish domain of a host, or the ASN for flows without a name."""
    if host:
        parts = host.lower().rstrip(".").split(".")
        n = 3 if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in ("co", "com", "net", "org", "ac", "gov", "edu") else 2
        return "domain", ".".join(parts[-n:])
    if asn:
        return "asn", asn
    return None, None


def learn(db, min_flows=5, min_windows=3, min_share=0.8):
    """Mine hosts/ASNs that show up almost only while one instrumented app is open
    and that the current signatures don't attribute to an app. -> list of proposals."""
    truth = truth_over(db)
    if not truth:
        return []
    c0, end = min(truth), max(truth) + WINDOW
    sigs = labels.Signatures()
    seen = defaultdict(Counter)          # key -> app -> flows
    seen_w = defaultdict(lambda: defaultdict(set))
    current = {}
    for ts, host, asn, label, kind in db.execute(
            "SELECT f.ts_start, l.host, l.asn, l.label, l.kind FROM flows f JOIN flow_labels l ON l.flow_id = f.id "
            "WHERE f.dport IS NOT 53 AND f.ts_start >= ? AND f.ts_start < ?", (c0, end)):
        w = int(ts // WINDOW * WINDOW)
        if w not in truth:
            continue
        key = group_key(host, asn)
        if key[0] is None:
            continue
        seen[key][truth[w]] += 1
        seen_w[key][truth[w]].add(w)
        current.setdefault(key, (label, kind))
    out = []
    for key, cnt in seen.items():
        total = sum(cnt.values())
        app, n = max(((a, c) for a, c in cnt.items() if a != NONE), key=lambda x: x[1], default=(None, 0))
        if not app or n < min_flows or len(seen_w[key][app]) < min_windows or n / total < min_share:
            continue
        label, kind = current[key]
        if kind == "app" and label == app:
            continue  # already right
        if app not in sigs.labels and app != "web":
            continue
        out.append({"type": key[0], "value": key[1], "app": app, "flows": n, "share": round(n / total, 2),
                    "windows": len(seen_w[key][app]), "current": label})
    return sorted(out, key=lambda r: (-r["flows"]))


def write_learned(proposals):
    lines = ["# Rules learned by `pt.py learn` from Shortcuts ground truth.",
             f"# Generated {time.strftime('%Y-%m-%d %H:%M')}. Edit or delete freely; loaded after signatures.toml.", ""]
    for p in proposals:
        if p["app"] == "web":
            continue  # web is the absence of an app signature: nothing to add
        val = json.dumps(p["value"]) if p["type"] == "domain" else str(p["value"])
        lines += [f"# {p['flows']} flows in {p['windows']} min, {p['share']:.0%} while {p['app']} was open"
                  f" (was: {p['current'] or 'unlabelled'})",
                  "[[rule]]", f'label = "{p["app"]}"',
                  f"{'domains' if p['type'] == 'domain' else 'asns'} = [{val}]", ""]
    with open(LEARNED, "w") as fh:
        fh.write("\n".join(lines))
    return LEARNED


# --- parameter tuning ----------------------------------------------------------

GRID = {
    "SMALL_FLOW_BYTES": [0, 16 * 1024, 32 * 1024],     # 0 = every new connection counts 1
    "SMALL_FLOW_WEIGHT": [0.0, 0.25, 0.5],
    "BLIP_RATIO": [0.0, 1.0],
    "MAINT_AFTER": [0, 2, 5],
    "APP_THRESHOLD": [3.0, 4.0, 5.0],
    "BYTE_WEIGHT": [0.3, 0.5, 0.8],
    "GAP_MERGE": [1, 2],
    "BURST_MAX_WINDOWS": [1, 3],
    "BURST_MAX_BYTES": [150 * 1024, 500 * 1024, 2 * 1024 * 1024],
    "PERSIST_BYTES": [10 ** 12, 4 * 1024, 10 * 1024, 25 * 1024],   # 10**12 = persistence off
}


def tune(db, tolerance=1):
    """Grid search of analyzer parameters, maximising macro-F1 against the truth."""
    truth = truth_over(db)
    if not truth:
        return None
    # analyse each segment with some margin, so smoothing sees the context
    sigs, spans = labels.Signatures(), []
    for a, b in segments(db):
        a, b = int(a // WINDOW * WINDOW) - 10 * WINDOW, int(b // WINDOW * WINDOW) + 10 * WINDOW
        spans.append((a, b, analyze.build_windows(db, a, b, sigs)))
    keys = list(GRID)
    results = []
    for combo in itertools.product(*(GRID[k] for k in keys)):
        params = dict(zip(keys, combo))
        analyze.set_params(params)
        pred = {}
        for a, b, built in spans:
            windows, states = analyze.predict(built, a, b)
            pred.update({w["ts"]: st for w, st in zip(windows, states)})
        res = evaluate(truth, pred, tolerance)
        results.append((res["macro_f1"], params, res))
    analyze.load_params()
    results.sort(key=lambda r: -r[0])
    return results
