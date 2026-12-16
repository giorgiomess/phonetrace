#!/usr/bin/env python3
"""Phase 5: the learned per-minute classifier (the main estimate), trained on the Shortcuts ground truth.

  .venv/bin/python ml.py build            per-minute features + truth -> data/features.npz
  .venv/bin/python ml.py train [--split YYYY-MM-DD] [--no-rules]
                                          train on minutes before the split, test after it,
                                          against the rule system on the same minutes
  .venv/bin/python ml.py fit              train on the last TRAIN_DAYS of truth -> data/model.pkl, data/ml.json
  .venv/bin/python ml.py live             phonetrace-ml.service: classify the last hours every
                                          minute -> table ml_windows; retrain weekly
  .venv/bin/python ml.py replay [--since YYYY-MM-DD]
                                          rebuild ml_windows history as the weekly retrains would
                                          have seen it: each week classified by a model trained
                                          only on the weeks before it

Every minute in ml_windows records the cut-off of the model that classified it
(model_until): minutes before it were part of that model's training data, so only
minutes at or after it count when the model is evaluated.

Features come from the same raw windows as analyze.py (new connections, bytes and
flow sizes per signature label), plus context: what each label did in the minutes
around this one and how *continuously* it moved bytes (a chat being read trickles
every minute; a locked phone wakes up in bursts). The rule system's own state for the
minute is an optional extra feature, so the model can learn where to trust it.

Runs at low priority on 2 threads: the server also carries Xray and other services.
"""
import os
os.environ.setdefault("OMP_NUM_THREADS", "2")       # before numpy/sklearn are imported
os.environ["TZ"] = os.environ.get("PT_TZ", "Europe/Rome")

import argparse
import json
import math
import sqlite3
import sys
import time

import numpy as np

import analyze
import labels
import truth

HERE = os.path.dirname(os.path.abspath(__file__))
DB = os.environ.get("PT_DB", os.path.join(HERE, "data", "phonetrace.db"))
FEATURES = os.path.join(HERE, "data", "features.npz")
WINDOW = analyze.WINDOW
DAY = 86400
MARGIN = 10 * WINDOW        # extra minutes on each side of a day so its context features are complete
CTX = 2                     # minutes of context on each side
CONT = 5                    # minutes looked at for continuity
BIG_FLOW = 32 * 1024
REST = "rest"

time.tzset()
os.nice(19)


def connect():
    return sqlite3.connect(f"file:{DB}?mode=ro", uri=True, timeout=30)


def label_list(sigs):
    # "lan" carries the Shortcuts automations' own calls to the web UI (one per truth
    # event): the measuring instrument, it would leak the answer into the features
    # history-page icons were "unknown" / "cdn" browsing before being told apart: same column
    return sorted(set(sigs.labels) - {"lan", analyze.PREVIEW_LABEL}) + ["unknown"]


ALIAS = {analyze.PREVIEW_LABEL: "unknown"}


def raw_matrix(built, ts_list, lbls):
    """-> (bytes, new, big) arrays [minutes x labels]"""
    win, _ = built
    idx = {lb: i for i, lb in enumerate(lbls)}
    shape = (len(ts_list), len(lbls))
    b, n, g = np.zeros(shape, np.float32), np.zeros(shape, np.float32), np.zeros(shape, np.float32)
    for r, w in enumerate(ts_list):
        for lb, v in win.get(w, {}).items():
            c = idx.get(ALIAS.get(lb, lb))
            if c is None:
                continue
            b[r, c] += v["bytes"]
            n[r, c] += v["new"]
            g[r, c] += sum(1 for s in v["sizes"] if s >= BIG_FLOW)
    return b, n, g


def shifted_mean(a, offsets):
    out = np.zeros_like(a)
    for k in offsets:
        out += np.roll(a, -k, axis=0)   # row r gets row r+k (edges are inside the day margin)
    return out / len(offsets)


def day_features(db, sigs, lbls, states, day0):
    """Features for every minute of one day -> (ts, X, names)."""
    return range_features(db, sigs, lbls, states, day0, day0 + DAY)


def range_features(db, sigs, lbls, states, start, end):
    """Features for every minute in [start, end) -> (ts, X, names). Minutes near `end`
    have no future context yet: live predictions for them are provisional."""
    start, end = int(start // WINDOW * WINDOW), int(end)
    a, b = start - MARGIN, end + MARGIN
    built = analyze.build_windows(db, a, b, sigs)
    ts_list = list(range(int(a), int(b), WINDOW))
    byt, new, big = raw_matrix(built, ts_list, lbls)
    lb = np.log2(1 + byt / 1024)
    active = (byt > 0).astype(np.float32)
    prev, nxt = range(-CTX, 0), range(1, CTX + 1)
    blocks = {
        "kb": lb, "new": new, "big": big,
        "kb_prev": shifted_mean(lb, prev), "kb_next": shifted_mean(lb, nxt),
        "new_prev": shifted_mean(new, prev), "new_next": shifted_mean(new, nxt),
        "cont_prev": shifted_mean(active, range(-CONT, 0)), "cont_next": shifted_mean(active, range(1, CONT + 1)),
    }
    names = [f"{k}:{l}" for k in blocks for l in lbls]
    X = np.hstack(list(blocks.values()))
    hours = np.array([time.localtime(w).tm_hour + time.localtime(w).tm_min / 60 for w in ts_list], np.float32)
    tot_kb, tot_new = np.log2(1 + byt.sum(1) / 1024), new.sum(1)
    glob = np.column_stack([np.sin(hours / 24 * 2 * math.pi), np.cos(hours / 24 * 2 * math.pi),
                            tot_kb, tot_new, (byt > 0).sum(1),
                            shifted_mean(tot_kb[:, None], prev)[:, 0], shifted_mean(tot_kb[:, None], nxt)[:, 0]])
    names += ["hour_sin", "hour_cos", "tot_kb", "tot_new", "n_labels", "tot_kb_prev", "tot_kb_next"]
    # the rule system's final state for the minute, one-hot (kept separate: can be switched off)
    rule = dict(db.execute("SELECT ts, state FROM windows WHERE ts >= ? AND ts < ?", (a, b)).fetchall())
    sidx = {s: i for i, s in enumerate(states)}
    R = np.zeros((len(ts_list), len(states)), np.float32)
    for r, w in enumerate(ts_list):
        s = rule.get(w)
        if s in sidx:
            R[r, sidx[s]] = 1
    X = np.hstack([X, glob, R])
    names += [f"rule:{s}" for s in states]
    keep = slice(MARGIN // WINDOW, MARGIN // WINDOW + len(range(start, end, WINDOW)))
    return np.array(ts_list[keep]), X[keep], names


def build_dataset(db, verbose=False, start=None, end=None, rules=True):
    """Every minute with known truth in [start, end) -> (ts, X, y, names).
    rules=False leaves the rule-state columns out day by day (less memory)."""
    sigs = labels.Signatures()
    lbls = label_list(sigs)
    states = sorted({r[0] for r in db.execute("SELECT DISTINCT state FROM windows")}) if rules else []
    tr = truth.truth_over(db, start, end)
    first = time.mktime(time.strptime(time.strftime("%Y-%m-%d", time.localtime(min(tr))), "%Y-%m-%d"))
    last = max(tr)
    ts_all, X_all, y_all, names = [], [], [], None
    day = first
    while day <= last:
        t0 = time.time()
        ts, X, names = day_features(db, sigs, lbls, states, day)
        rows = [i for i, w in enumerate(ts) if w in tr]
        if rows:
            ts_all.append(ts[rows]); X_all.append(X[rows]); y_all += [tr[w] for w in ts[rows]]
        if verbose:
            print(f"{time.strftime('%d/%m', time.localtime(day))}: {len(rows):5d} labelled minutes "
                  f"({time.time() - t0:.1f}s)", flush=True)
        day = time.mktime(time.localtime(day + DAY + 3600)[:3] + (0, 0, 0, 0, 0, -1))  # next local midnight (DST-safe)
    y = np.array(y_all)
    return np.concatenate(ts_all), np.vstack(X_all), np.where(y == truth.NONE, REST, y), names


def without_rules(X, names):
    cols = [i for i, n in enumerate(names) if not n.startswith("rule:")]
    return X[:, cols], [names[i] for i in cols]


def fit_model(X, y):
    from sklearn.ensemble import HistGradientBoostingClassifier
    # balance classes a little (sqrt of inverse frequency): rest outnumbers chat apps 5:1
    classes, counts = np.unique(y, return_counts=True)
    w_cls = {c: (counts.max() / n) ** 0.5 for c, n in zip(classes, counts)}
    model = HistGradientBoostingClassifier(max_iter=300, learning_rate=0.08, max_leaf_nodes=31,
                                           l2_regularization=1.0, early_stopping=True, validation_fraction=0.15,
                                           random_state=0)
    return model.fit(X, y, sample_weight=np.array([w_cls[c] for c in y]))


def cmd_build(args):
    ts, X, y, names = build_dataset(connect(), verbose=True)
    np.savez_compressed(FEATURES, ts=ts, X=X, y=y, names=np.array(names))
    print(f"-> {FEATURES}: {len(ts)} minutes x {len(names)} features")


def cmd_train(args):
    d = np.load(FEATURES, allow_pickle=False)
    ts, X, y, names = d["ts"], d["X"], d["y"], list(d["names"])
    if args.no_rules:
        X, names = without_rules(X, names)
    split = time.mktime(time.strptime(args.split, "%Y-%m-%d"))
    tr_m, te_m = ts < split, ts >= split
    print(f"train {tr_m.sum()} min (until {args.split}), test {te_m.sum()} min, {X.shape[1]} features")
    t0 = time.time()
    model = fit_model(X[tr_m], y[tr_m])
    print(f"trained in {time.time() - t0:.0f}s, {model.n_iter_} iterations")

    pred_ml = dict(zip(ts[te_m].tolist(), model.predict(X[te_m])))
    tr_test = {w: (truth.NONE if c == REST else c) for w, c in zip(ts[te_m].tolist(), y[te_m])}
    db = connect()
    pred_rules = truth.pred_from_sessions(db, int(ts[te_m].min()), int(ts[te_m].max()) + WINDOW)
    rows = []
    for name, pred in (("rules (frozen)", pred_rules), ("ML", pred_ml)):
        r1, r0 = truth.evaluate(tr_test, pred, 1), truth.evaluate(tr_test, pred, 0)
        rows.append((name, r1, r0))
        print(f"{name:15} macro-F1 {r1['macro_f1']:.2f} (±1 min)  {r0['macro_f1']:.2f} (exact)")
    apps = sorted(rows[0][1]["apps"], key=lambda a: -rows[0][1]["apps"][a]["truth_min"])
    print(f"\n{'app':12} {'min':>5}  {'rules P/R/F1':>16}  {'ML P/R/F1':>16}")
    for a in apps:
        f = lambda r: f'{r["precision"]:.0%}/{r["recall"]:.0%}/{r["f1"]:.2f}'
        print(f"{a:12} {rows[0][1]['apps'][a]['truth_min']:5}  {f(rows[0][1]['apps'][a]):>16}  {f(rows[1][1]['apps'][a]):>16}")
    # "is the phone being used for an instrumented app" (binary)
    for name, pred in (("rules", pred_rules), ("ML", pred_ml)):
        use = lambda s: s not in (REST, truth.NONE, None)
        tp = sum(1 for w, t in tr_test.items() if t != truth.NONE and use(pred.get(w, REST)))
        pos = sum(1 for t in tr_test.values() if t != truth.NONE)
        fp = sum(1 for w, t in tr_test.items() if t == truth.NONE and use(pred.get(w, REST)))
        print(f"in-use detection {name:5}: recall {tp / pos:.0%}, false 'in use' {fp / (len(tr_test) - pos):.0%}")


# --- live (shadow mode) ----------------------------------------------------------

MODEL = os.path.join(HERE, "data", "model.pkl")
META = os.path.join(HERE, "data", "ml.json")    # read by web.py (which has no sklearn)
LIVE_EVERY = 60             # seconds between live passes
LIVE_SPAN = 3 * 3600        # re-predict this far back each pass: byte counters and future context arrive late
BACKFILL = 7 * DAY          # predicted once when the service starts
RETRAIN_AGE = 7 * DAY       # retrain on the latest truth…
RETRAIN_HOUR = 4            # …at this local hour, when the phone is asleep
TRAIN_DAYS = 42             # rolling training window: bounded memory (~50k minutes), and the
                            # model follows iOS and app updates instead of remembering old habits


def fit_all(db):
    """Train on the labelled minutes of the last TRAIN_DAYS (rule features left out)
    -> data/model.pkl + data/ml.json."""
    import pickle
    t0 = time.time()
    ts, X, y, names = build_dataset(db, start=time.time() - TRAIN_DAYS * DAY, rules=False)
    model = fit_model(X, y)
    until = int(ts.max()) + WINDOW
    with open(MODEL + ".tmp", "wb") as fh:
        pickle.dump({"model": model, "names": names, "until": until}, fh)
    os.replace(MODEL + ".tmp", MODEL)
    meta = {"trained_at": time.time(), "trained_from": float(ts.min()), "trained_until": float(until),
            "minutes": int(len(ts)), "classes": sorted(model.classes_.tolist()), "iterations": int(model.n_iter_),
            "seconds": round(time.time() - t0)}
    with open(META, "w") as fh:
        json.dump(meta, fh, indent=2)
    return model, names, meta


def load_model():
    import pickle
    with open(MODEL, "rb") as fh:
        m = pickle.load(fh)
    return m["model"], m["names"], m.get("until", int(os.path.getmtime(MODEL)))


def predict_range(db, model, names, start, end, model_until):
    """Classify every minute in [start, end) and store it in ml_windows."""
    if end - start < WINDOW:
        return 0
    sigs = labels.Signatures()
    ts, X, all_names = range_features(db, sigs, label_list(sigs), [], start, end)
    col = {n: i for i, n in enumerate(all_names)}
    X = np.column_stack([X[:, col[n]] if n in col else np.zeros(len(ts), np.float32) for n in names])
    proba = model.predict_proba(X)
    classes = model.classes_
    rows = []
    for w, p in zip(ts.tolist(), proba):
        top = np.argsort(p)[::-1][:3]
        rows.append((w, str(classes[top[0]]), float(p[top[0]]),
                     json.dumps({str(classes[k]): round(float(p[k]), 3) for k in top if p[k] >= 0.05}), int(model_until)))
    wdb = sqlite3.connect(DB, timeout=30)
    try:
        wdb.executemany("INSERT OR REPLACE INTO ml_windows (ts, state, conf, top, model_until) VALUES (?,?,?,?,?)",
                        rows)
        wdb.commit()
    finally:
        wdb.close()
    return len(rows)


def ensure_table():
    db = sqlite3.connect(DB, timeout=30)
    try:
        db.execute("CREATE TABLE IF NOT EXISTS ml_windows (ts INTEGER PRIMARY KEY, state TEXT NOT NULL, "
                   "conf REAL, top TEXT, model_until INTEGER)")
        if "model_until" not in {r[1] for r in db.execute("PRAGMA table_info(ml_windows)")}:
            db.execute("ALTER TABLE ml_windows ADD COLUMN model_until INTEGER")
        db.commit()
    finally:
        db.close()


def cmd_fit(args):
    model, names, meta = fit_all(connect())
    print(f"-> {MODEL}: {meta['minutes']} minutes, {len(names)} features, {meta['iterations']} iterations, "
          f"{meta['seconds']}s; classes: {', '.join(meta['classes'])}")


def cmd_live(args):
    """Each minute is classified once by the model in service at the time (re-done for
    LIVE_SPAN while its data is still arriving), never again by a later model that
    was trained on it."""
    ensure_table()
    if not os.path.exists(MODEL):
        print("no model yet: training on the truth so far", flush=True)
        fit_all(connect())
    model, names, until = load_model()
    loaded = os.path.getmtime(MODEL)
    now = time.time()
    last = connect().execute("SELECT max(ts) FROM ml_windows").fetchone()[0]
    # only what is missing or still settling, never minutes this model was trained on
    # (unless they were never classified at all)
    start = max(now - BACKFILL, min(max(last - LIVE_SPAN, until), last + 60)) if last else now - BACKFILL
    n = predict_range(connect(), model, names, start, now, until)
    print(f"caught up {n} minutes", flush=True)
    while True:
        time.sleep(LIVE_EVERY)
        try:
            now = time.time()
            age = now - os.path.getmtime(MODEL)
            if age > RETRAIN_AGE and time.localtime(now).tm_hour == RETRAIN_HOUR:
                _, _, meta = fit_all(connect())
                print(f"retrained: {meta['minutes']} minutes in {meta['seconds']}s", flush=True)
            if os.path.getmtime(MODEL) != loaded:    # new model (retrained here or by `ml.py fit`)
                model, names, until = load_model()
                loaded = os.path.getmtime(MODEL)
                print("model reloaded", flush=True)
            predict_range(connect(), model, names, max(now - LIVE_SPAN, until), now, until)
        except Exception as e:  # keep the service alive; the next pass retries
            print(f"error: {e!r}", flush=True)


def cmd_replay(args):
    """Weekly walk-forward over the history, then the live model takes over from its cut-off."""
    ensure_table()
    _, _, live_until = load_model()
    first = time.mktime(time.strptime(args.since, "%Y-%m-%d")) + RETRAIN_HOUR * 3600
    t0 = time.time()
    ts, X, y, names = build_dataset(connect(), start=first - TRAIN_DAYS * DAY, end=live_until, rules=False)
    print(f"dataset: {len(ts)} minutes ({time.time() - t0:.0f}s)", flush=True)
    cut = first
    while cut < live_until:
        nxt = min(time.mktime(time.localtime(cut + 7 * DAY + 3600)[:3] + (RETRAIN_HOUR, 0, 0, 0, 0, -1)), live_until)
        m = (ts >= cut - TRAIN_DAYS * DAY) & (ts < cut)
        model = fit_model(X[m], y[m])
        n = predict_range(connect(), model, names, cut, nxt, cut)
        print(f"{time.strftime('%d/%m %H:%M', time.localtime(cut))} -> {time.strftime('%d/%m %H:%M', time.localtime(nxt))}: "
              f"trained on {m.sum()} min, classified {n}", flush=True)
        cut = nxt


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("build").set_defaults(fn=cmd_build)
    p = sub.add_parser("train")
    p.add_argument("--split", default="2026-11-19")
    p.add_argument("--no-rules", action="store_true", help="leave the rule system's state out of the features")
    p.set_defaults(fn=cmd_train)
    sub.add_parser("fit").set_defaults(fn=cmd_fit)
    sub.add_parser("live").set_defaults(fn=cmd_live)
    p = sub.add_parser("replay")
    p.add_argument("--since", default="2026-11-20")
    p.set_defaults(fn=cmd_replay)
    args = ap.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
