# SIEM Tool

A production-quality **Security Information and Event Management** (SIEM) system built as a full-stack portfolio project.

```
┌─────────────────────────────────────────────────────────┐
│                      SIEM Architecture                  │
│                                                         │
│  ┌──────────────┐   parse    ┌──────────────────────┐  │
│  │  Log Files   │──────────▶ │  Python Ingestion    │  │
│  │  auth.log    │            │  auth_log_parser     │  │
│  │  access.log  │            │  web_log_parser      │  │
│  └──────────────┘            └──────────┬───────────┘  │
│                                         │ INSERT OR     │
│                                         │ IGNORE        │
│                              ┌──────────▼───────────┐  │
│  ┌──────────────┐            │     SQLite (WAL)     │  │
│  │  Rule Engine │──────────▶ │     data/siem.db     │  │
│  │  SSH BruteF  │  evaluate  │                      │  │
│  │  Cred Stuff  │            │  log_events          │  │
│  │  WebScanner  │◀──────────▶│  alerts              │  │
│  │  HighReqRate │  alert     │  rule_state          │  │
│  └──────────────┘            └──────────┬───────────┘  │
│                                         │ SELECT        │
│                              ┌──────────▼───────────┐  │
│                              │  Node.js Express API │  │
│                              │  /api/stats          │  │
│                              │  /api/events         │  │
│                              │  /api/alerts         │  │
│                              │  /api/health         │  │
│                              └──────────┬───────────┘  │
│                                         │ serves        │
│                              ┌──────────▼───────────┐  │
│                              │  Web Dashboard       │  │
│                              │  Vanilla JS + Charts │  │
│                              │  Dark Theme UI       │  │
│                              └──────────────────────┘  │
└─────────────────────────────────────────────────────────┘
```

---

## Features

- **Real-time log ingestion** — watches log files with inotify/watchdog, parses new lines immediately
- **Zero-duplicate storage** — `INSERT OR IGNORE` with `UNIQUE(source_file, raw_line)` constraint
- **Four detection rules** — SSH brute force, credential stuffing, web scanner, high request rate
- **Alert deduplication** — open alerts are updated in-place within a 5-minute window
- **WAL mode SQLite** — concurrent Python writes and Node.js reads without blocking
- **REST API** — filtering, pagination, and PATCH for alert acknowledgement
- **Live dashboard** — auto-refreshes every 10 seconds, four tabs, Chart.js visualisations
- **Dark professional UI** — responsive, no frameworks, pure vanilla JS

---

## Quick Start

**1. Clone the repository**
```bash
git clone https://github.com/YOUR_USERNAME/siem-tool.git
cd siem-tool
```

**2. Generate sample logs (triggers all four rules)**
```bash
python3 scripts/generate_sample_logs.py
```

**3. Start the Python ingestion engine**
```bash
cd python
pip install -r requirements.txt
python main.py
```
Leave this running. It will ingest the sample logs and fire detection rules every 10 seconds.

**4. Start the Node.js dashboard** (new terminal)
```bash
cd node
npm install        # installs express, better-sqlite3, cors
npm start
```

**5. Open your browser**
```
http://localhost:3000
```

---

## Detection Rules

| Rule ID              | Trigger                                                          | Severity |
|----------------------|------------------------------------------------------------------|----------|
| `SSH_BRUTE_FORCE`    | ≥ 5 failed SSH logins from one IP within 60 seconds             | HIGH     |
| `CREDENTIAL_STUFFING`| ≥ 3 SSH failures from one IP followed by a success within 5 min | CRITICAL |
| `WEB_SCANNER`        | ≥ 10 HTTP 404 responses from one IP within 60 seconds           | MEDIUM   |
| `HIGH_REQUEST_RATE`  | ≥ 100 HTTP requests (any status) from one IP within 60 seconds  | LOW      |

All thresholds and windows are configurable via environment variables (see `.env.example`).

---

## Project Structure

```
siem-tool/
├── README.md
├── .gitignore
├── .env.example
│
├── python/                      # Ingestion engine + rule evaluator
│   ├── main.py                  # Entry point — watcher thread + rule engine
│   ├── config.py                # Dataclass config (env-overridable)
│   ├── requirements.txt
│   ├── db/
│   │   ├── connection.py        # Thread-safe SQLite (threading.local)
│   │   └── schema.py            # DDL + initialisation
│   ├── ingestion/
│   │   ├── base_parser.py       # ABC with normalise_timestamp helper
│   │   ├── auth_log_parser.py   # Parses SSH failed/success + sudo
│   │   └── web_log_parser.py    # Parses NCSA Combined Log Format
│   ├── engine/
│   │   ├── base_rule.py         # ABC with get/update last_checked helpers
│   │   ├── rule_engine.py       # Runs all rules on a fixed interval
│   │   ├── alert_writer.py      # Dedup-aware alert persistence
│   │   └── rules/
│   │       ├── ssh_brute_force.py
│   │       ├── credential_stuffing.py
│   │       ├── web_scanner.py
│   │       └── high_request_rate.py
│   └── watcher/
│       └── file_watcher.py      # watchdog-based tail with byte offset tracking
│
├── node/                        # REST API + web dashboard
│   ├── server.js                # Express app wiring
│   ├── package.json
│   └── src/
│       ├── config.js
│       ├── db.js                # better-sqlite3 singleton
│       ├── routes/
│       │   ├── health.js        # GET /api/health
│       │   ├── stats.js         # GET /api/stats
│       │   ├── events.js        # GET /api/events
│       │   └── alerts.js        # GET /api/alerts  PATCH /api/alerts/:id
│       ├── middleware/
│       │   ├── errorHandler.js
│       │   └── requestLogger.js
│       └── public/
│           ├── index.html       # Single-page dashboard
│           ├── css/dashboard.css
│           └── js/
│               ├── api.js       # Fetch wrappers
│               ├── charts.js    # Chart.js helpers
│               ├── alerts.js    # Alert table + acknowledge
│               └── main.js      # Boot, polling, tab management
│
├── data/
│   └── sample_logs/
│       ├── auth.log             # Generated SSH/sudo events
│       └── access.log           # Generated HTTP access events
│
└── scripts/
    ├── generate_sample_logs.py  # Creates logs that trigger all four rules
    └── reset_db.py              # Drop + recreate all tables
```

---

## Configuration

Copy `.env.example` to `.env` and adjust as needed:

| Variable              | Default          | Description                                  |
|-----------------------|------------------|----------------------------------------------|
| `SIEM_DB_PATH`        | `../data/siem.db`| Path to the SQLite database file             |
| `ENGINE_INTERVAL`     | `10`             | Seconds between rule evaluation runs         |
| `LOG_WATCH_INTERVAL`  | `1`              | Watchdog poll interval (seconds)             |
| `SSH_BF_THRESHOLD`    | `5`              | Failed SSH logins before brute-force fires   |
| `SSH_BF_WINDOW_SECS`  | `60`             | Sliding window for SSH brute force (seconds) |
| `WEB_SCAN_THRESHOLD`  | `10`             | 404s before web scanner alert fires          |
| `WEB_SCAN_WINDOW_SECS`| `60`             | Sliding window for web scanner (seconds)     |
| `HIGH_REQ_THRESHOLD`  | `100`            | Requests before high-rate alert fires        |
| `HIGH_REQ_WINDOW_SECS`| `60`             | Sliding window for high request rate         |
| `PORT`                | `3000`           | Node.js server port                          |
| `DEMO_MODE`           | `true`           | Enables demo-friendly defaults               |

---

## How It Works

**Log Ingestion (Python / watchdog)**
The `LogFileWatcher` reads each configured log file from byte offset 0 on startup (backfill) and then uses the `watchdog` library to receive `on_modified` filesystem events. Only new bytes are read on each event, ensuring every line is processed exactly once. Parsed events are bulk-inserted with `INSERT OR IGNORE` leveraging the `UNIQUE(source_file, raw_line)` constraint to prevent duplicates across restarts.

**Detection Engine (Python)**
`RuleEngine.run_forever()` loops every `ENGINE_INTERVAL` seconds, calling `evaluate()` on each `BaseRule` subclass. Each rule executes a SQL aggregation query over `log_events` within a configurable time window and returns alert dicts for any IP exceeding the threshold. `AlertWriter` checks for an existing open alert matching `(rule_id, source_ip)` with `last_seen` within 5 minutes — if found it increments the event count; otherwise it inserts a new row.

**REST API (Node.js / Express)**
`better-sqlite3` opens the same WAL-mode SQLite file in read-write mode. Because WAL mode allows concurrent readers and one writer, the Node process can safely query the database while the Python engine writes to it. All DB calls are synchronous (better-sqlite3 API), keeping the Express handlers simple and avoiding async pitfalls.

**Web Dashboard (Vanilla JS)**
`main.js` calls `boot()` on DOMContentLoaded, fetches initial stats and events, then sets a 10-second polling interval. Chart.js renders a timeline line chart, an event-types doughnut, and a horizontal bar for top IPs — all updated in-place without re-initialising. Tab switches trigger targeted data reloads. The Alerts tab supports one-click acknowledgement via `PATCH /api/alerts/:id`.
