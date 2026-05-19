# SIEM Tool

A lightweight Security Information and Event Management tool. A Python engine ingests and analyzes log files in real time, writes alerts to SQLite, and a Node.js/Express dashboard surfaces them in the browser.

## Detection Rules

| Rule | Trigger |
|------|---------|
| SSH brute force | Repeated failed SSH auth from same IP |
| Credential stuffing | High volume of auth attempts across many usernames |
| High request rate | Excessive HTTP requests from single IP |
| Web scanner | Known scanner patterns in User-Agent or request paths |

## Structure

```
siem-tool/
├── python/
│   ├── ingestion/       # web_log_parser, auth_log_parser, base_parser
│   ├── engine/          # rule_engine, base_rule, alert_writer
│   │   └── rules/       # ssh_brute_force, credential_stuffing, high_request_rate, web_scanner
│   ├── db/              # connection, schema
│   └── watcher/         # file_watcher (inotify/polling)
├── node/
│   ├── src/             # Express API, db connector, middleware, routes
│   └── public/          # Dashboard UI (HTML/CSS/JS)
└── data/
    └── sample_logs/     # access.log, auth.log
```

## Setup

**Python engine:**
```bash
cd python
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python watcher/file_watcher.py
```

**Node dashboard:**
```bash
cd node
npm install
node src/index.js
```

Dashboard at `http://localhost:3000`.

## Sample Logs

```bash
python scripts/generate_sample_logs.py   # generates logs triggering all 4 rules
```
