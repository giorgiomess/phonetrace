# phonetrace

**What is my phone doing?** phonetrace watches the encrypted traffic of one iPhone, without
decrypting anything, and rebuilds a minute-by-minute timeline of what the phone was used for:

> 13:15 → 13:18 · Instagram · 84 MB · 91%
> 13:18 → 13:21 · Rest (sync in background)
> 13:21 → 13:24 · Telegram
> 00:28 → 02:09 · IMO (video call, peer-to-peer)

It runs on a small home server, works anywhere the phone has a connection (the phone reaches
the server through WireGuard), and uses only metadata: which servers the phone talks to, when,
and how much. Identifying apps from encrypted traffic is a well-studied research problem
(e.g. AppScanner, EuroS&P 2016; FlowPrint, NDSS 2020); phonetrace is a practical, end-to-end take on it for a single personal device, from packet
capture to a learned classifier evaluated on days it never saw.


## Contents

- [How it works](#how-it-works)
- [Results](#results)
- [What the traffic revealed](#what-the-traffic-revealed)
- [Requirements](#requirements)
- [Installation](#installation)
- [Ground truth with iOS Shortcuts](#ground-truth-with-ios-shortcuts)
- [Usage](#usage)
- [Web UI and API](#web-ui-and-api)
- [Project layout](#project-layout)
- [Privacy and ethics](#privacy-and-ethics)
- [Limitations](#limitations)

## How it works

### Architecture

```mermaid
flowchart LR
    phone["iPhone<br/>WireGuard full tunnel"] -->|wg0| server
    subgraph server["Home server"]
        direction TB
        ct["conntrack events<br/>+ byte counters"] --> db[(SQLite)]
        nf["NFLOG: DNS answers +<br/>first packets of :443"] --> ts["tshark<br/>DNS · TLS SNI · QUIC SNI"] --> db
        db --> lab["labelling<br/>SNI/DNS · ASN · ports<br/>→ signatures.toml"]
        lab --> rules["per-minute windows<br/>rules + smoothing<br/>→ sessions"]
        lab --> ml["ML classifier<br/>(main estimate)"]
        rules --> ui["web UI :8790"]
        ml --> ui
    end
    sc["iOS Shortcuts<br/>app opened / closed"] -->|ground truth| db
```

### 1. Capture (`collector.py`, `nflog.sh`)

The phone sends **all** its traffic through a WireGuard tunnel to the server (`AllowedIPs =
0.0.0.0/0, ::/0`), with the server's resolver as DNS. Three streams are recorded for the
phone's tunnel address:

| Source | What it gives | How |
|---|---|---|
| `conntrack -E` | every connection: start, end, 5-tuple, byte and packet counters | kernel connection tracking, with `nf_conntrack_acct` and `nf_conntrack_timestamp` on |
| `conntrack -L` every 30 s | byte deltas of open connections | so a 2-hour connection shows *when* its bytes moved, not just its total |
| `tshark` on NFLOG | DNS answers (incl. `HTTPS` records and their IP hints), TLS **SNI**, QUIC **SNI** | `iptables` copies only DNS responses and the first 6–8 packets of each `:443` flow to NFLOG, so tshark never sees bulk traffic; QUIC Initial packets are decrypted by tshark (their keys are public by design) |

Everything goes into SQLite. Each connection then gets a hostname: the SNI of the same
5-tuple, otherwise the DNS name that resolved to its IP, otherwise an SNI seen recently for the
same IP (this covers QUIC connection migration, which changes the 5-tuple and carries no SNI).

### 2. Labelling (`labels.py`, `signatures.toml`)

Each connection is matched against hand-written signatures, the most specific rule wins:

`domain suffix (100+) > CIDR (90) > ASN + port (60) > port (40) > ASN (20)`

ASNs come from an offline [iptoasn.com](https://iptoasn.com) database (`pt.py update-asn`).
Labels have a kind:

- **app**: the user is using that app (Instagram, Telegram, WhatsApp, Spotify, Reddit, IMO, …)
- **shared**: infrastructure behind several apps (Meta, Google, Microsoft), attributed to whichever
  of its apps is active in the surrounding minutes
- **system**: iOS doing its own thing (iCloud, push, location, app updates, Siri, time sync)
- **ads**: analytics and telemetry

One rule is not a signature: **peer-to-peer calls**. IMO, WhatsApp and Telegram calls often send
their media straight to the other person's IP, on any network in any country, so no signature can
name it. An unnamed high-port UDP flow that starts within 60 s of the app's own UDP call setup
inherits the app's label (`inherit_call_media` in `analyze.py`).

A second one handles **history pages**. Opening Google "My Activity" (`myactivity.google.com`,
CNAME `history.l.google.com`) in Safari makes the phone fetch the icon of every site listed, all at
once: within a second or two, a DNS A + HTTPS query and one short TLS connection per site, to
sites that are then never contacted again. Those are not visits. While the page is open, a burst
of at least 3 such sites (at most 3 connections and 1 MB each, nothing from the same site in the
next 10 minutes) is relabelled `history-preview` (`mark_previews` in `analyze.py`), once the
10 minutes have passed. The minutes themselves stay "web": the ground truth confirms Safari is
in use, and counting the icons as browsing evidence is what keeps those minutes right.

The burst alone is not a signature. Across the history, bursts of this shape with no history
page around them are ordinary page loads (trackers and ads on many domains, links opened from
Instagram, images in emails), so the rule only applies near a known history page. YouTube's
history loads its thumbnails from YouTube's own servers and needs nothing.

### 3. Rules and sessions (`analyze.py`)

Traffic is cut into one-minute windows. Each app gets a score

```
score = new connections (small ones weighted down) + 0.5 · log2(1 + KB)
```

and the best app above a threshold wins the minute; generic CDNs and unnamed hosts compete as
"web". Smoothing then removes what is not real use: short background wake-ups (a push that
briefly wakes an app), iOS maintenance (app updates while the phone charges), and it lets a chat
session continue through quiet minutes when its already-open connections still move bytes.
Consecutive minutes become sessions. The analysis runs every 30 s over the last 6 hours, so
late byte counters correct recent minutes.

### 4. Ground truth (`truth.py`)

To measure accuracy, iOS **Shortcuts automations** call the server whenever an app is opened or
closed ([setup below](#ground-truth-with-ios-shortcuts)). That gives a per-minute label of the app
in the foreground. Evaluation is per app, per minute, with precision, recall and F1, and a ±1
minute tolerance for transitions. `pt.py tune` grid-searches the rule parameters and
`pt.py learn` mines hosts that only appear while one app is open.

The automations are meant to be temporary: they train and test the classifier, then can be
switched off.

### 5. Learned classifier (`ml.py`, Phase 5)

A gradient-boosted tree classifier (scikit-learn `HistGradientBoostingClassifier`) predicts the
state of each minute from about 460 features computed from the same raw windows:

- per label: KB moved, new connections, large connections;
- context: the same values averaged over the 2 minutes before and after;
- **continuity**: in how many of the surrounding 5 minutes each label moved bytes. This is the
  feature the rules lacked: reading a chat trickles a few KB *every* minute, while a locked phone
  wakes up in bursts;
- time of day and totals.

The model first ran for three weeks in **shadow mode** next to the rules; since it beat them on
every week it had not seen, it drives the timeline and the rules are shown as a comparison strip
(a switch in the UI turns them back on).

- It **retrains itself weekly** at 04:00 on a **rolling 6-week window** (~50k labelled minutes):
  memory stays bounded and the model follows iOS and app updates instead of old habits.
- Every minute is classified **once**, by the model in service at that time, and stores that
  model's training cut-off (`model_until`). A later model never rewrites minutes it was trained
  on, so the accuracy shown in the UI is always measured on minutes the classifying model had
  never seen. `ml.py replay` rebuilds the history the same way, week by week.
- Training takes about 5 minutes on two cores of an i5-6500T at minimum priority, with ~650 MB of
  RAM; no GPU is needed.

## Results

All numbers below are **held out**: measured on days that neither the rules nor the model were
tuned or trained on. Macro-F1 averages the F1 of each instrumented app, ±1 minute tolerance.

**Rules, frozen for 25 days** (31k minutes with known truth): macro-F1 **0.50**, stable from
week to week (0.43–0.58). Strong on heavy apps (Reddit 0.92, IMO 0.89, Instagram 0.82), weak on
chat apps used quietly (Telegram 0.66, WhatsApp 0.50).

**Learned classifier vs rules, walk-forward** (the headline result). The weekly retraining was
replayed exactly: each week is classified by a model trained only on the weeks before it, and the
rules (frozen) are scored on the same minutes. 21k unseen minutes, 27 Nov – 14 Dec:

| | Rules | ML |
|---|---|---|
| **macro-F1** (±1 min) | 0.60 | **0.84** |
| macro-F1, exact minute | 0.54 | **0.77** |
| Telegram | 0.72 | **0.96** |
| Instagram | 0.85 | **0.95** |
| WhatsApp | 0.49 | **0.88** |
| IMO | 0.88 | **0.97** |
| YouTube | 0.77 | **0.99** |
| Spotify | 0.43 | **0.79** |
| "an app is in use": minutes found | 80% | **96%** |
| "in use" said wrongly | 11% | **4%** |

Week by week the model went 0.77 → 0.85 → 0.89 as its training data grew, while the rules stayed
between 0.53 and 0.60. Where the two disagree, the model is right ten times as often (3,281
minutes against 347).

The first experiment, before shadow mode: trained on the first 19 days, tested on the next 8
(10k minutes):

| | Rules | ML |
|---|---|---|
| **macro-F1** | 0.48 | **0.75** |
| Telegram | 0.66 | **0.94** |
| Instagram | 0.84 | **0.95** |
| WhatsApp | 0.62 | **0.91** |
| Spotify | 0.67 | **0.84** |
| Reddit | 0.92 | **1.00** |
| "an app is in use": minutes found | 76% | **92%** |
| "in use" said wrongly | 13% | **4%** |

With only 12 days of training and 15 days of test the model still leads (0.68 vs 0.50). Apps with
only a few minutes of truth (Outlook, Lime, Teams) are not reliable either way.

## What the traffic revealed

Some findings along the way, several of them the reason for a rule:

- **The measuring instrument leaks.** Every Shortcuts automation is an HTTP call that travels
  through the very tunnel being analysed: about 4,000 connections that announce "an app was just
  opened". The model must not see them (they are excluded from the features), or it learns the
  answer instead of the behaviour.
- **Live rule tweaks overfit.** A rule written for one evening (app updates while the phone was
  locked and charging) hid real Instagram use the next time an update ran while the phone was in
  hand. Since then rules were frozen and judged only on new days.
- **iOS Shortcuts is not a perfect ground truth.** "Is Opened" does not fire when switching apps
  with a swipe; calls answered from the lock screen go through CallKit and never "open" the app;
  locking the screen does fire "Is Closed".
- **Peer-to-peer calls**: a 100-minute IMO video call sent 1.6 GB straight to the other party's
  ISP and only a few KB to IMO's own servers.
- **Background noise looks like use**: WhatsApp reconnects its chat socket every 30–60 s while
  locked; LinkedIn's background refresh opens four QUIC connections in one second; iOS downloads
  app updates while charging; unlocking the phone triggers a burst of Apple location requests.

## Requirements

- Linux server with WireGuard, `iptables`, `conntrack` and a recent `tshark` (with QUIC dissection)
- Python ≥ 3.11 (standard library only, `tomllib`); for `ml.py`: `numpy`, `scikit-learn`
  (`requirements-ml.txt`)
- An iPhone with the WireGuard app; the iOS Shortcuts app for the ground truth

Resources: a few percent of one core; about 250 MB of RAM, most of it tshark (restarted every
6 hours to keep it bounded). The database grows by about 8 MB per day of normal use.

## Installation

The examples assume the project lives in `/opt/phonetrace` and runs as user `phonetrace`
(adjust the unit files otherwise).

```sh
sudo apt install wireguard conntrack tshark iptables python3 python3-venv
sudo useradd --system --home /opt/phonetrace --groups wireshark phonetrace
sudo git clone https://github.com/<you>/phonetrace /opt/phonetrace
sudo mkdir /opt/phonetrace/data && sudo chown -R phonetrace: /opt/phonetrace

# per-connection byte counters and timestamps
printf 'net.netfilter.nf_conntrack_acct = 1\nnet.netfilter.nf_conntrack_timestamp = 1\n' \
  | sudo tee /etc/sysctl.d/90-phonetrace.conf && sudo sysctl --system

# ASN database (~20 MB)
sudo -u phonetrace python3 /opt/phonetrace/pt.py update-asn
```

**WireGuard.** Add a peer for the phone to an existing `wg0` (or create one) and give the phone a
full-tunnel profile:

```ini
[Interface]
PrivateKey = <phone private key>
Address = 10.0.11.20/32
DNS = <a resolver on the server or LAN, so DNS answers are visible>

[Peer]
PublicKey = <server public key>
Endpoint = <your public hostname>:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
```

The server must forward and NAT the peer's traffic as for any WireGuard VPN. Set the phone's
tunnel address in the units with `PT_PEER` (default `10.0.11.20`).

**Services.**

```sh
sudo cp /opt/phonetrace/systemd/phonetrace-collector.service /opt/phonetrace/systemd/phonetrace-web.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now phonetrace-collector phonetrace-web
```

The collector adds its NFLOG rules on start and removes them on stop (`nflog.sh`). It needs
`CAP_NET_ADMIN` and `CAP_NET_RAW`, which the unit grants without running as root.

**Optional, the learned classifier**, once a week or two of ground truth exists:

```sh
cd /opt/phonetrace
sudo -u phonetrace python3 -m venv .venv
sudo -u phonetrace .venv/bin/pip install -r requirements-ml.txt
sudo cp systemd/phonetrace-ml.service /etc/systemd/system/ && sudo systemctl daemon-reload
sudo systemctl enable --now phonetrace-ml
```

The ML unit runs at `Nice=19`, idle I/O priority, at most one core and 1 GB of RAM, so the server's
other services always come first.

### Configuration

| Variable | Default | Used by |
|---|---|---|
| `PT_PEER` | `10.0.11.20` | collector, `nflog.sh`: the phone's tunnel address |
| `PT_WG_IF` | `wg0` | `nflog.sh` |
| `PT_NFLOG_GROUP` | `7` | collector, `nflog.sh` |
| `PT_DB` | `data/phonetrace.db` | everything |
| `PT_WEB_BIND`, `PT_WEB_PORT` | `0.0.0.0`, `8790` | web UI |
| `PT_TZ` | `Europe/Rome` | CLI, ML: time zone for display and day boundaries |

Rule parameters chosen by `pt.py tune --apply` are stored in `data/params.json`.

## Ground truth with iOS Shortcuts

In the Shortcuts app, create two personal automations for each app to measure:

1. **Automation → App → "Is Opened"** → choose the app → *Run Immediately*.
2. Action **Get Contents of URL**: `http://<server>:8790/api/truth?app=<label>&e=open`
3. The same with **"Is Closed"** and `e=close`.

`<label>` is the label name in `signatures.toml` (`instagram`, `telegram`, `whatsapp`, …).
The server must be reachable from the phone, which it is through the tunnel. Then mark when the
automations are complete, so the setup period is not judged:

```sh
python3 pt.py truth-from 15:07
```

Intervals known by other means can be added by hand: `pt.py truth-add imo 19:08 19:35`.

## Usage

```text
pt.py update-asn [--file ip2asn-v4.tsv.gz]   download/build the ASN database
pt.py label [--rebuild]                      label flows (hostname + ASN + signatures)
pt.py flows [--since 30m] [--label X]        recent labelled flows
pt.py unknown [--since 24h]                  what the signatures don't cover yet
pt.py summary [--since 2h] [--bucket 5m]     top labels per time bucket
pt.py analyze [--full]                       label + recompute windows/sessions
pt.py sessions [--since 12h]                 activity timeline

pt.py truth [--since 24h]                    list ground-truth events
pt.py truth-add APP HH:MM HH:MM [--date D]   add a known interval
pt.py truth-from HH:MM [--date D]            Shortcuts automations are complete from this time on
pt.py eval [--since 7d] [--tolerance 1]      per-app precision / recall
pt.py learn [--apply]                        mine new rules -> data/learned.toml
pt.py tune [--apply]                         grid-search parameters -> data/params.json

.venv/bin/python ml.py build                 per-minute features + truth -> data/features.npz
.venv/bin/python ml.py train --split DATE    train before DATE, test after, against the rules
.venv/bin/python ml.py fit                   train on the last 6 weeks of truth -> data/model.pkl
.venv/bin/python ml.py live                  live classification (what phonetrace-ml.service runs)
.venv/bin/python ml.py replay [--since D]    rebuild the ML history week by week, walk-forward
```

## Web UI and API

`http://<server>:8790/` shows, for a day or the last hours:

- the session timeline from the ML model (or from the rules, with the switch in the header), with
  a per-minute traffic strip whose tooltips explain each decision (model probability, rule
  scores, background wake-ups);
- the other system's strip and the Shortcuts truth underneath, to compare the three;
- a log of sessions ("estimated activity on Instagram"), time per app, accuracy against the truth
  (rules vs ML only on minutes unseen by the model) and the hosts behind any selected session;
- a live tab with the latest connections, their hostname, label and bytes.

The UI is a single static page over a read-only JSON API (`web.py`, standard library only):
`/api/sessions`, `/api/windows`, `/api/hosts`, `/api/flows`, `/api/truth_intervals`, `/api/eval`,
`/api/ml_windows`, `/api/ml_meta` (all take `from` / `to` epoch seconds), and
`/api/truth?app=&e=open|close`, the only write, used by the Shortcuts automations.
It has no authentication: keep it on the LAN or the tunnel.

## Project layout

```text
collector.py        conntrack + tshark readers, writer thread, periodic analyzer
nflog.sh            iptables NFLOG rules (DNS answers, first packets of :443)
schema.sql          SQLite schema and the flows_named view (hostname resolution)
labels.py           ASN database and signature matching
signatures.toml     labels and rules (domains, ASNs, ports, CIDRs)
analyze.py          per-minute windows, rules, smoothing, sessions, P2P call rule
truth.py            ground truth, evaluation, rule mining, parameter tuning
pt.py               command-line interface
ml.py               learned classifier: features, training, shadow mode
web.py              JSON API + static UI
static/index.html   the timeline page
systemd/            unit files for the collector, web UI and ML service
```

`data/` (database, ASN table, truth, models) is created at runtime and never committed.

## Privacy and ethics

phonetrace was built to observe **my own phone**, with my own traffic, on my own server. It
decrypts nothing and stores only metadata, but metadata is revealing: a minute-by-minute record
of which apps someone uses, when they sleep and whom they call is sensitive data. Running it on
someone else's device without their informed consent is a privacy violation and illegal in most
countries. The repository contains no traffic data; the database stays on the server.

## Limitations

- **Encrypted Client Hello (ECH)** and iCloud Private Relay hide hostnames; as they spread,
  signatures will rely more on ASNs and the classifier on traffic shape.
- Switching apps faster than about a minute is below the resolution of the windows.
- Ground truth comes from one person and one phone; the signatures and the model are tuned to my
  apps and habits and would need retraining for anyone else.
- iOS and app updates change traffic patterns (concept drift): the weekly retraining and an
  occasional week with the Shortcuts automations back on are how to notice.

## License

[MIT](LICENSE)
