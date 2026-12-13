# Klyrith — Lightweight SIEM & XDR Engine

Klyrith is a zero-dependency, Python 3 standard-library Security Information and Event Management (SIEM) and Extended Detection and Response (XDR) platform built from scratch. It provides real-time endpoint telemetry ingestion, rule-based threat detection, persistent SQLite storage, File Integrity Monitoring (FIM), log tailing/classification, and an offline-capable SOC web dashboard.

## Architecture

| Component | File | Responsibility |
| :--- | :--- | :--- |
| **Orchestrator** | `run_klyrith.py` | Launches and coordinates the Manager, FIM Agent, and Log Collector Agent with health-check gating and clean shutdown. |
| **Manager API** | `manager/server.py` | HTTP server (`127.0.0.1:8000`) handling `/api/health`, `/api/events`, `/api/alerts`, and serving the web dashboard on `/` and `/dashboard`. |
| **Rule Engine** | `manager/rule_engine.py` | Evaluates incoming telemetry events against JSON detection rules in `manager/rules.json`. |
| **Rulebook** | `manager/rules.json` | Defines security detection rules (`1001`–`1005`) with event types, keyword filters, and severity scores. |
| **SQLite Storage** | `manager/database.py` | Persists `events` and `alerts` tables in `klyrith.db` at the project root. |
| **FIM Agent** | `agent/fim_agent.py` | Polls `monitored_zone/` using SHA-256 hashing to detect `file_created`, `file_modified`, and `file_deleted` events. |
| **Log Collector Agent** | `agent/log_agent.py` | Tails `monitored_zone/auth.log` from end-of-file offset, handles log rotation, and classifies `failed_login`, `process_started`, and `log_entry` events. |
| **SOC Web Dashboard** | `dashboard/index.html` | Self-contained dark-theme HTML5/CSS3/JS console with 3s auto-refresh, KPI cards, severity badges, and XSS-safe rendering. |

## Folder Structure

```text
KLYRITH/
├── agent/
│   ├── fim_agent.py          # File Integrity Monitoring agent
│   └── log_agent.py          # Log tailing and classification agent
├── dashboard/
│   └── index.html            # Offline SOC web dashboard
├── manager/
│   ├── database.py           # SQLite persistence layer (klyrith.db)
│   ├── rule_engine.py        # Detection rule evaluator
│   ├── rules.json            # Security detection rulebook (1001-1005)
│   └── server.py             # HTTP Manager API & dashboard server
├── tests/
│   ├── test_feature1.py      # Manager API & event ingestion tests
│   ├── test_feature2.py      # Rulebook & rule engine tests
│   ├── test_feature3.py      # SQLite persistence tests
│   ├── test_feature4.py      # FIM agent tests
│   ├── test_feature5.py      # Log collector agent tests
│   ├── test_feature6.py      # Live web dashboard tests
│   └── test_feature7.py      # Unified orchestrator & docs tests
├── .gitignore
├── README.md
└── run_klyrith.py            # Unified v1.0 orchestrator entrypoint
```

## Quickstart

Start the entire Klyrith stack (Manager, FIM Agent, and Log Collector Agent) with a single command:

```bash
python run_klyrith.py
```

Once `[KLYRITH ORCHESTRATOR] All services online!` appears, open the SOC dashboard in your browser:

```text
http://127.0.0.1:8000/
```

Press `Ctrl+C` in the terminal to stop all services cleanly.

## Detection Rules Reference

| Rule ID | Event Type | Keyword Filter | Severity | Description |
| :--- | :--- | :--- | :--- | :--- |
| `1001` | `file_modified` | `password` | `12` | Critical: Sensitive password file modified |
| `1002` | `file_deleted` | *(any)* | `10` | High: Monitored file deleted |
| `1003` | `failed_login` | `invalid password` | `8` | Medium: Failed authentication attempt detected |
| `1004` | `process_started` | `powershell -enc` | `14` | Critical: Encoded PowerShell execution detected |
| `1005` | `file_created` | *(any)* | `7` | Medium: New file created in monitored directory |

## Running the Automated Test Suite

Tests `1` through `6` expect the Manager (`python manager/server.py`) to be running on `http://127.0.0.1:8000`:

```bash
python manager/server.py
```

In a separate terminal, run any of the feature verification scripts:

```bash
python tests/test_feature1.py
python tests/test_feature2.py
python tests/test_feature3.py
python tests/test_feature4.py
python tests/test_feature5.py
python tests/test_feature6.py
```

Test `7` launches and terminates `run_klyrith.py` directly (ensure port `8000` is free before running it):

```bash
python tests/test_feature7.py
```
