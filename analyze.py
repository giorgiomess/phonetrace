"""phonetrace analyzer: labelled flows -> per-minute windows -> activity sessions.

Each window gets a state:
  <app label>  an app with enough activity (new connections + traffic)
  web          browsing: hosts without a signature, generic CDNs, Safari
               suggestions, Google page resources (fonts, ajax) out of app context
  background   only system / telemetry traffic (sync, location, iCloud…)
  idle         no traffic at all

Shared labels (meta, google) are attributed to a matching app only when that app
shows its own traffic in the same or adjacent windows, so graph.facebook.com
next to cdninstagram.com counts as Instagram; otherwise Google goes to "web".
"web" competes with the apps on the same score. Windows are then smoothed and
merged into sessions.
"""
import json
import math
import bisect
import os
import time
from collections import defaultdict

import labels

WINDOW = 60                 # seconds
RECOMPUTE = 6 * 3600        # re-analyse the last hours on each run: byte counters arrive when flows close
LABEL_DELAY = 30            # seconds: give the SNI/DNS of a new flow time to arrive

# Tunable parameters: defaults here, overridden by data/params.json (`pt.py tune`).
APP_THRESHOLD = 3.0         # minimum score for a window to count as "using <app>"
BYTE_WEIGHT = 0.5           # weight of log2(KB) against the number of new connections
GAP_MERGE = 2               # idle/background windows tolerated inside one app session
BURST_MAX_WINDOWS = 3       # an app run this short, with little traffic, between rest windows…
BURST_MAX_BYTES = 150 * 1024  # …is a background wake-up (push, refresh), not real use
CONTEXT = 2                 # windows on each side used to resolve shared labels
PERSIST_BYTES = 10 * 1024   # an app session continues through quiet minutes while its own
                            # (already open) connections still move this many bytes: reading
                            # and typing in a chat app opens no new connections
PERSIST_WEB_GAP = 3         # web minutes allowed between the app and the persisted minute
SMALL_FLOW_BYTES = 16 * 1024  # a new connection carrying less than this in total (keep-alive, reconnect,
SMALL_FLOW_WEIGHT = 0.25      # push wake-up) counts this much instead of 1 as foreground evidence
MAINT_AFTER = 0             # extra minutes after app-update downloads during which app activity is background
                            # (5 hid real use: updates can also run while the phone is in use)
MAINT_MIN_BYTES = 1 << 20   # app-update bytes in a window that mark iOS maintenance (locked + charging)
BLIP_RATIO = 0.0            # a lone minute of app B between two of app A becomes A when its score is
                            # below BLIP_RATIO x (sum of the neighbours' scores); 0 = never
TUNABLE = ("SMALL_FLOW_BYTES", "SMALL_FLOW_WEIGHT", "MAINT_AFTER", "BLIP_RATIO", "APP_THRESHOLD", "BYTE_WEIGHT", "GAP_MERGE", "BURST_MAX_WINDOWS", "BURST_MAX_BYTES", "CONTEXT",
           "PERSIST_BYTES")
DEFAULTS = {k: globals()[k] for k in TUNABLE}
PARAMS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "params.json")

SHARED_TO_APPS = {
    "meta": {"instagram", "facebook", "whatsapp", "threads", "messenger"},
    "google": {"youtube", "gmail", "google-maps"},
    "microsoft": {"outlook", "teams"},
}
# evidence of browsing; the icons of a history page are not visits to those sites, but they
# do mean Safari is open on that page (the Shortcuts truth says "web" in those minutes)
WEB_LABELS = {"apple-search", "cdn", "unknown", "history-preview"}
REST_STATES = {"idle", "background"}


def set_params(params):
    """Set tunable parameters (missing keys fall back to the defaults)."""
    g = globals()
    for k in TUNABLE:
        g[k] = params.get(k, DEFAULTS[k])


def load_params():
    try:
        with open(PARAMS_FILE) as fh:
            set_params(json.load(fh).get("params", {}))
    except (OSError, ValueError):
        set_params({})
    return {k: globals()[k] for k in TUNABLE}


def eff_new(v):
    """New connections weighted by how much they carried: WhatsApp reconnecting its
    chat socket every minute while locked (7–12 KB each) is not someone using it."""
    return sum(1.0 if s >= SMALL_FLOW_BYTES else SMALL_FLOW_WEIGHT for s in v["sizes"])


def score(new_flows, nbytes):
    """New connections are the strongest foreground signal; bytes add on a log scale."""
    return new_flows + BYTE_WEIGHT * math.log2(1 + nbytes / 1024)


# --- labelling -----------------------------------------------------------------

def label_pending(db, sigs=None, asn=None, rebuild=False):
    sigs, asn = sigs or labels.Signatures(), asn or labels.AsnLookup()
    rows = db.execute(
        "SELECT id, proto, dst, dport, host, host_src FROM flows_named "
        "WHERE (? OR id NOT IN (SELECT flow_id FROM flow_labels)) AND ts_start < ?",
        (rebuild, time.time() - LABEL_DELAY)).fetchall()
    out = []
    for r in rows:
        as_num, cc, as_name = asn(r[2])
        label, sc = sigs.match(r[4], as_num, r[1], r[3], ip=r[2])
        out.append((r[0], r[4], r[5], as_num, as_name, cc, label, sigs.kind(label) if label else None, sc))
    db.execute("BEGIN")
    if rebuild:
        db.execute("DELETE FROM flow_labels")
    db.executemany("INSERT OR REPLACE INTO flow_labels VALUES (?,?,?,?,?,?,?,?,?)", out)
    inherit_call_media(db, sigs, [r[0] for r in rows])
    if rebuild:
        mark_previews(db, sigs, 0, time.time() - PREVIEW_SETTLE)
    db.execute("COMMIT")
    return len(out)


CALL_APPS = ("imo", "whatsapp", "telegram", "messenger", "signal", "teams", "zoom", "discord")
CALL_LOOKBACK = 60          # s between a call app's UDP setup flow and the peer-to-peer media flow


def inherit_call_media(db, sigs, ids):
    """Peer-to-peer call media goes straight to the other party's IP (any ISP, any
    country): no signature can name it. An unnamed high-port UDP flow that starts
    right after a call app's own UDP flow (relay / STUN, not QUIC) is that call."""
    ph = ",".join("?" * len(CALL_APPS))
    for i in range(0, len(ids), 500):
        chunk = ids[i:i + 500]
        for fid, app in db.execute(
                f"SELECT f.id, (SELECT a.label FROM flows g JOIN flow_labels a ON a.flow_id = g.id "
                f"   WHERE a.label IN ({ph}) AND g.proto = 'udp' AND g.dport NOT IN (53, 123, 443) "
                f"   AND g.ts_start BETWEEN f.ts_start - ? AND f.ts_start + 5 ORDER BY g.ts_start DESC LIMIT 1) "
                f"FROM flows f JOIN flow_labels l ON l.flow_id = f.id "
                f"WHERE f.id IN ({','.join('?' * len(chunk))}) AND f.proto = 'udp' AND f.dport >= 1024 "
                f"AND l.host IS NULL AND (l.label IS NULL OR l.label = 'voip-media')",
                (*CALL_APPS, CALL_LOOKBACK, *chunk)).fetchall():
            if app:
                db.execute("UPDATE flow_labels SET label = ?, kind = ?, host_src = 'call-p2p' WHERE flow_id = ?",
                           (app, sigs.kind(app), fid))


# --- history previews ------------------------------------------------------------
# Pages that list visited sites make Safari fetch every site's icon at once: one short
# connection per site, all in the same second or two. Those are not visits. Google
# "My Activity" (myactivity.google.com, CNAME history.l.google.com) is one.

PREVIEW_TRIGGERS = ("myactivity.google.com", "history.l.google.com")
PREVIEW_LABEL = "history-preview"   # in WEB_LABELS: still browsing, just not those sites
PREVIEW_CANDIDATES = ("unknown", "cdn")   # labels that would otherwise count as browsing
PREVIEW_SPAN = 30            # s after the page (or after the last preview) in which previews arrive
PREVIEW_LEAD = 2             # s a preview may precede the page event we see (DNS/TLS ordering)
PREVIEW_GAP = 3              # s between consecutive sites of one burst
PREVIEW_MIN_SITES = 3        # sites in a burst: one site right after the page is a click, not a preview
PREVIEW_MAX_FLOWS = 3        # connections per site (QUIC attempt + TCP fallback + http->https)
PREVIEW_MAX_BYTES = 1 << 20  # per site: Safari may fetch the whole page to find its icon
PREVIEW_STRAY_BYTES = 128 << 10  # a straggler after the burst is one icon (iCloud Private Relay is not)
PREVIEW_FOLLOWUP = 600       # s: a site contacted again within this was really visited
PREVIEW_SESSION_GAP = 300    # s between page events of one stay on the page
PREVIEW_SETTLE = PREVIEW_FOLLOWUP + 2 * PREVIEW_SPAN   # how old a page event must be to be judged

_SLD = {"co", "com", "ac", "gv", "gov", "org", "net", "edu", "or", "ne", "go"}


def site_of(host):
    """Registrable domain, roughly: cdn.images.example.com -> example.com, www.example.gv.at -> example.gv.at."""
    parts = host.lower().rstrip(".").split(".")
    n = 3 if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in _SLD else 2
    return ".".join(parts[-n:])


def find_previews(events, flows):
    """events: sorted page-event times; flows: (id, ts, host, label, bytes) sorted by ts,
    covering the stays on the page plus PREVIEW_FOLLOWUP after them. -> set of flow ids."""
    marked = set()
    stays = []
    for t in events:
        if stays and t - stays[-1][1] <= PREVIEW_SESSION_GAP:
            stays[-1][1] = t
        else:
            stays.append([t, t])
    times = [f[1] for f in flows]
    for t0, t1 in stays:
        a, b = t0 - PREVIEW_LEAD, t1 + 2 * PREVIEW_SPAN
        inside = flows[bisect.bisect_left(times, a):bisect.bisect_right(times, b)]
        after = flows[bisect.bisect_right(times, b):bisect.bisect_right(times, b + PREVIEW_FOLLOWUP)]
        followed = {site_of(f[2]) for f in after}
        by_site = defaultdict(list)
        for f in inside:
            by_site[site_of(f[2])].append(f)
        # sites that look like an icon fetch: few short connections, nothing afterwards
        ok = {st: fl for st, fl in by_site.items()
              if st not in followed and len(fl) <= PREVIEW_MAX_FLOWS
              and sum(f[4] for f in fl) <= PREVIEW_MAX_BYTES
              and all(f[3] in PREVIEW_CANDIDATES for f in fl)}
        firsts = sorted((fl[0][1], st) for st, fl in ok.items())
        # bursts: >= PREVIEW_MIN_SITES sites a few seconds apart, while the page is open (scrolling
        # reuses the open connection to the page: a later burst need not follow a visible event)
        confirmed, last = set(), None
        i = 0
        while i < len(firsts):
            j = i
            while j + 1 < len(firsts) and firsts[j + 1][0] - firsts[j][0] <= PREVIEW_GAP:
                j += 1
            start = firsts[i][0]
            if j - i + 1 >= PREVIEW_MIN_SITES and start <= t1 + PREVIEW_SPAN:
                confirmed.update(st for _, st in firsts[i:j + 1])
                last = firsts[j][0]
            elif last is not None and start - last <= PREVIEW_SPAN:
                # stragglers of a confirmed burst (icons of rows scrolled into view)
                small = [st for _, st in firsts[i:j + 1] if sum(f[4] for f in ok[st]) <= PREVIEW_STRAY_BYTES]
                confirmed.update(small)
                if small:
                    last = firsts[j][0]
            i = j + 1
        for st in confirmed:
            marked.update(f[0] for f in ok[st])
    return marked


def mark_previews(db, sigs, start, end):
    """Relabel the icon fetches of history pages in [start, end) as PREVIEW_LABEL.
    `end` must be at least PREVIEW_SETTLE in the past. Caller handles the transaction."""
    trig = ",".join("?" * len(PREVIEW_TRIGGERS))
    events = sorted(r[0] for r in db.execute(
        f"SELECT ts FROM dns WHERE ts >= ? AND ts < ? AND qname IN ({trig}) "
        f"UNION SELECT f.ts_start FROM flows f JOIN flow_labels l ON l.flow_id = f.id "
        f"WHERE f.ts_start >= ? AND f.ts_start < ? AND l.host IN ({trig})",
        (start - PREVIEW_SPAN, end, *PREVIEW_TRIGGERS, start - PREVIEW_SPAN, end, *PREVIEW_TRIGGERS)))
    if not events:
        return 0
    flows = db.execute(
        "SELECT f.id, f.ts_start, l.host, coalesce(l.label, 'unknown'), "
        "       max(coalesce(f.bytes_up, 0) + coalesce(f.bytes_down, 0), "
        "           (SELECT coalesce(sum(b.bytes_up + b.bytes_down), 0) FROM flow_bytes b WHERE b.flow_id = f.id)) "
        "FROM flows f JOIN flow_labels l ON l.flow_id = f.id "
        "WHERE f.ts_start >= ? AND f.ts_start < ? AND l.host IS NOT NULL AND f.dport IS NOT 53 "
        "ORDER BY f.ts_start",
        (events[0] - PREVIEW_LEAD, events[-1] + 2 * PREVIEW_SPAN + PREVIEW_FOLLOWUP)).fetchall()
    # a flow already marked keeps its candidate status on a re-run
    flows = [(i, t, h, "unknown" if lb == PREVIEW_LABEL else lb, b) for i, t, h, lb, b in flows]
    ids = [i for i in find_previews(events, flows)]
    db.executemany("UPDATE flow_labels SET label = ?, kind = ?, host_src = 'preview' WHERE flow_id = ?",
                   [(PREVIEW_LABEL, sigs.kind(PREVIEW_LABEL), i) for i in ids])
    return len(ids)


# --- windows -------------------------------------------------------------------

def build_windows(db, start, end, sigs):
    """-> {window_ts: {label: {"new": n, "bytes": b, "hosts": set}}}, kind per label."""
    rows = db.execute(
        "SELECT f.ts_start, f.ts_end, coalesce(f.bytes_down,0) + coalesce(f.bytes_up,0), "
        "       coalesce(l.label, 'unknown'), coalesce(l.kind, 'unknown'), l.host, "
        "       EXISTS (SELECT 1 FROM flow_bytes b WHERE b.flow_id = f.id), "
        "       (SELECT coalesce(sum(b.bytes_up + b.bytes_down), 0) FROM flow_bytes b WHERE b.flow_id = f.id) "
        "FROM flows f JOIN flow_labels l ON l.flow_id = f.id "
        "WHERE f.dport IS NOT 53 AND f.ts_start < ? AND coalesce(f.ts_end, f.ts_start) >= ?",
        (end, start)).fetchall()
    win = defaultdict(lambda: defaultdict(lambda: {"new": 0, "bytes": 0.0, "hosts": set(), "sizes": []}))
    kinds = {}
    for ts0, ts1, nbytes, label, kind, host, has_deltas, measured in rows:
        kinds[label] = kind
        if ts0 >= start:
            w = int(ts0 // WINDOW * WINDOW)
            win[w][label]["new"] += 1
            win[w][label]["sizes"].append(max(nbytes, measured))
            if host:
                win[w][label]["hosts"].add(host)
        if nbytes and ts1 and not has_deltas:
            # spread the flow's bytes uniformly over its lifetime
            dur = max(ts1 - ts0, 1.0)
            w = int(max(ts0, start) // WINDOW * WINDOW)
            while w < min(ts1, end):
                overlap = min(ts1, w + WINDOW) - max(ts0, w)
                if overlap > 0:
                    win[w][label]["bytes"] += nbytes * overlap / dur
                w += WINDOW
    # measured byte deltas (counter snapshots) where we have them
    for ts, nbytes, label, kind in db.execute(
            "SELECT b.ts, b.bytes_up + b.bytes_down, coalesce(l.label, 'unknown'), coalesce(l.kind, 'unknown') "
            "FROM flow_bytes b JOIN flows f ON f.id = b.flow_id JOIN flow_labels l ON l.flow_id = f.id "
            "WHERE f.dport IS NOT 53 AND b.ts >= ? AND b.ts < ?", (start, end)):
        kinds[label] = kind
        win[int(ts // WINDOW * WINDOW)][label]["bytes"] += nbytes
    return win, kinds


def classify(win, kinds, start, end):
    """-> list of window dicts in time order."""
    ts_list = list(range(int(start // WINDOW * WINDOW), int(end), WINDOW))

    # direct app scores per window
    app_scores = {w: {lb: score(eff_new(v), v["bytes"]) for lb, v in win.get(w, {}).items()
                      if kinds.get(lb) == "app" and lb not in WEB_LABELS} for w in ts_list}

    out = []
    for i, w in enumerate(ts_list):
        cur = win.get(w, {})
        scores = dict(app_scores[w])
        ctx = defaultdict(float)
        for j in range(max(0, i - CONTEXT), min(len(ts_list), i + CONTEXT + 1)):
            for lb, s in app_scores[ts_list[j]].items():
                ctx[lb] += s / (1 + abs(i - j))
        # apps with their own traffic in this or an adjacent window
        present = {a for j in range(max(0, i - 1), min(len(ts_list), i + 2))
                   for a, s in app_scores[ts_list[j]].items() if s > 0}
        web = 0.0
        for lb, v in cur.items():
            s = score(eff_new(v), v["bytes"])
            if lb in WEB_LABELS:
                web += s
            elif lb in SHARED_TO_APPS:
                cands = {a: ctx[a] for a in SHARED_TO_APPS[lb] & present}
                if cands:
                    target = max(cands, key=cands.get)
                    scores[target] = scores.get(target, 0) + s
                elif lb == "google":
                    web += s  # fonts.googleapis.com & co. are page resources
                else:
                    scores[lb] = scores.get(lb, 0) + s
        if web > 0:
            scores["web"] = web
        total_bytes = sum(v["bytes"] for v in cur.values())
        total_new = sum(v["new"] for v in cur.values())
        top = max(scores, key=scores.get) if scores else None
        if top and scores[top] >= APP_THRESHOLD:
            state, kind = top, "app"
            conf = scores[top] / sum(s for s in scores.values() if s > 0)
        elif cur:
            state, kind, conf = "background", "rest", 1.0
        else:
            state, kind, conf = "idle", "rest", 1.0
        out.append({
            "ts": w, "state": state, "kind": kind, "score": round(scores.get(state, 0), 2),
            "conf": round(conf, 2), "bytes": int(total_bytes), "new_flows": total_new,
            "app_bytes": {lb: v["bytes"] for lb, v in cur.items() if kinds.get(lb) == "app"},
            "maintenance": cur.get("app-updates", {}).get("bytes", 0) >= MAINT_MIN_BYTES,
            "detail": {lb: round(s, 1) for lb, s in sorted(scores.items(), key=lambda x: -x[1])[:4]},
        })
    return out


def smooth(windows):
    """Absorb short interruptions: A x A -> A A A, background bursts -> rest, and up to
    GAP_MERGE rest windows inside A … A. Sets w["bg_app"] on windows turned into rest."""
    states = [w["state"] for w in windows]
    n = len(states)
    # iOS maintenance (app updates while locked and charging): the apps it wakes up
    # around the downloads are background, not use
    for i in [i for i, w in enumerate(windows) if w.get("maintenance")]:
        for k in range(max(0, i - 1), min(n, i + MAINT_AFTER + 1)):
            if states[k] not in REST_STATES:
                windows[k]["bg_app"] = states[k]
                states[k] = "background"
    # single-window blips of another app between two equal states
    for i in range(1, n - 1):
        if states[i - 1] == states[i + 1] != states[i] and states[i] not in REST_STATES:
            if windows[i]["score"] < BLIP_RATIO * (windows[i - 1]["score"] + windows[i + 1]["score"]):
                states[i] = states[i - 1]
    # short low-traffic app runs surrounded by rest: apps woken up in background
    # (e.g. Telegram racing 25 tiny MTProto connections after a push)
    i = 0
    while i < n:
        if states[i] in REST_STATES:
            i += 1
            continue
        j = i
        while j < n and states[j] == states[i]:
            j += 1
        neighbours = [states[k] for k in (i - 1, j) if 0 <= k < n]
        if (neighbours and all(x in REST_STATES for x in neighbours) and j - i <= BURST_MAX_WINDOWS
                and sum(w["bytes"] for w in windows[i:j]) < BURST_MAX_BYTES and j < n):
            for k in range(i, j):
                windows[k]["bg_app"] = states[k]
                states[k] = "background"
        i = j
    # persistence: rest windows right after an app session stay that app while the
    # app's own connections keep moving data (chatting). Suspended apps go silent.
    # A short web interlude (a link opened from a chat) does not break the chain.
    last_app, last_i = None, -10
    for i in range(n):
        st = states[i]
        if st not in REST_STATES and st != "web":
            last_app, last_i = st, i
        elif (st in REST_STATES and last_app and i - last_i <= 1 + PERSIST_WEB_GAP
                and all(states[k] in ("web", last_app) for k in range(last_i + 1, i))
                and windows[i]["app_bytes"].get(last_app, 0) >= PERSIST_BYTES):
            states[i] = last_app
            windows[i]["persisted"] = True
            last_i = i
    # short rest gaps inside the same app session
    i = 0
    while i < n:
        if states[i] in REST_STATES:
            j = i
            while j < n and states[j] in REST_STATES:
                j += 1
            if 0 < i and j < n and j - i <= GAP_MERGE and states[i - 1] == states[j]:
                for k in range(i, j):
                    states[k] = states[i - 1]
            i = j
        else:
            i += 1
    # background and idle are both "rest": merge them into one state for sessions
    return ["rest" if s in REST_STATES else s for s in states]


def sessions_from(windows, states):
    sessions = []
    for w, st in zip(windows, states):
        if sessions and sessions[-1]["state"] == st and sessions[-1]["ts_end"] == w["ts"]:
            s = sessions[-1]
            s["ts_end"] = w["ts"] + WINDOW
            s["bytes"] += w["bytes"]
            s["new_flows"] += w["new_flows"]
            s["windows"] += 1
            s["conf_sum"] += w["conf"] if w["state"] == st else 0.3
            if w["state"] == "background" or w.get("bg_app"):
                s["bg_windows"] += 1
        else:
            sessions.append({"ts_start": w["ts"], "ts_end": w["ts"] + WINDOW, "state": st,
                             "bytes": w["bytes"], "new_flows": w["new_flows"], "windows": 1,
                             "conf_sum": w["conf"] if w["state"] == st else 0.3,
                             "bg_windows": int(w["state"] == "background" or bool(w.get("bg_app"))),
                             "bg_apps": []})
            s = sessions[-1]
        if w.get("bg_app") and w["bg_app"] not in s["bg_apps"]:
            s["bg_apps"].append(w["bg_app"])
    return sessions


# --- driver --------------------------------------------------------------------

def run(db, full=False, now=None):
    """Label pending flows and recompute windows + sessions for the recent past."""
    sigs = labels.Signatures()
    label_pending(db, sigs)
    now = now or time.time()
    first = db.execute("SELECT min(ts_start) FROM flows").fetchone()[0]
    if first is None:
        return 0
    start = first if full else max(first, now - RECOMPUTE)
    # icon fetches of history pages, once it is clear nobody went on to visit those sites
    db.execute("BEGIN")
    mark_previews(db, sigs, start, now - PREVIEW_SETTLE)
    db.execute("COMMIT")
    # never cut a session in half: restart from the beginning of the one we land in
    row = db.execute("SELECT min(ts_start) FROM sessions WHERE ts_end > ?", (start,)).fetchone()
    if row[0] is not None and not full:
        start = min(start, row[0])
    start = int(start // WINDOW * WINDOW)
    end = int(now // WINDOW * WINDOW)  # only complete windows

    load_params()
    windows, states = predict(build_windows(db, start, end, sigs), start, end)
    sessions = sessions_from(windows, states)

    db.execute("BEGIN")
    db.execute("DELETE FROM windows WHERE ts >= ?", (start,))
    db.execute("DELETE FROM sessions WHERE ts_start >= ?", (start,))
    db.executemany(
        "INSERT INTO windows (ts, state, kind, score, conf, bytes, new_flows, detail) VALUES (?,?,?,?,?,?,?,?)",
        [window_row(w, st) for w, st in zip(windows, states)])
    db.executemany(
        "INSERT INTO sessions (ts_start, ts_end, state, kind, title, bytes, new_flows, conf, windows, bg_windows) "
        "VALUES (?,?,?,?,?,?,?,?,?,?)",
        [(s["ts_start"], s["ts_end"], s["state"], "rest" if s["state"] == "rest" else "app",
          title(sigs, s), int(s["bytes"]), s["new_flows"], round(s["conf_sum"] / s["windows"], 2),
          s["windows"], s["bg_windows"]) for s in sessions])
    db.execute("COMMIT")
    return len(sessions)


def window_row(w, final):
    """Row for the windows table: the *final* (smoothed) state of the minute, so that
    the UI shows what the sessions say; the raw per-minute guess stays in detail."""
    detail = dict(w["detail"])
    if final == "rest":
        state = w["state"] if w["state"] in REST_STATES else "background"
        kind = "rest"
    else:
        state, kind = final, "app"
    if w["state"] != state:
        detail["_raw"] = w["state"]
    if w.get("bg_app"):
        detail["_bg"] = w["bg_app"]
    return (w["ts"], state, kind, w["score"], w["conf"], w["bytes"], w["new_flows"], json.dumps(detail))


def predict(built, start, end):
    """(win, kinds) from build_windows -> (windows, smoothed states). No DB access,
    so `pt.py tune` can re-run it with many parameter sets."""
    win, kinds = built
    windows = classify(win, kinds, start, end)
    return windows, smooth(windows)


def title(sigs, s):
    if s["state"] == "rest":
        if s["bg_apps"]:
            names = ", ".join(sigs.labels.get(a, {}).get("title", "web" if a == "web" else a) for a in s["bg_apps"])
            return f"Riposo · {names} in background"
        return "Riposo (sync in background)" if s["bg_windows"] else "Riposo"
    if s["state"] == "web":
        return "Navigazione web / altro"
    return sigs.labels.get(s["state"], {}).get("title", s["state"])
