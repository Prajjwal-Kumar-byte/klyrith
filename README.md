# Klyrith v2.0 — Lightweight Python SIEM & XDR Engine

Klyrith is a lightweight, zero-dependency Security Information and Event Management (SIEM) and Extended Detection and Response (XDR) platform built with Python's standard library. It collects endpoint telemetry, evaluates configurable detection rules, correlates multi-stage activity, dispatches high-severity alerts to webhooks, and presents incidents in a browser-based SOC console.

## Architecture

```text
  ENDPOINTS
  ┌─────────────────┐  ┌─────────────────┐  ┌─────────────────┐  ┌──────────────────┐
  │ fim_agent.py    │  │ log_agent.py    │  │ process_agent.py│  │ win_event_agent.py│
  │ file integrity  │  │ auth log tail   │  │ process/ports   │  │ Windows Security │
  └────────┬────────┘  └────────┬────────┘  └────────┬────────┘  └─────────┬────────┘
           └───────────────────┴────────────────────┴──────────────────────┘
                                       │ HTTP event and heartbeat APIs
                                       ▼
  MANAGER CORE
  ┌───────────────────────────────────────────────────────────────────────────────┐
  │ server.py ── rule_engine.py ── correlator.py ── notifier.py                  │
  │     │                │                │                │                      │
  │     └────────────────┴────────────────┴────────────────┘                      │
  │                               SQLite                                          │
  └───────────────────────────────┬───────────────────────────────────────────────┘
                                  │
                   ┌──────────────┴──────────────┐
                   ▼                             ▼
       Active Response: quarantine       Web SOC Console
       high-risk files automatically     dashboard/index.html
       in quarantine/                     alerts, triage, fleet, rules
```

The orchestrator (`run_klyrith.py`) starts the Manager and all four endpoint agents. The Manager persists events and alerts in SQLite, tags detections with MITRE ATT&CK metadata, identifies correlated incidents, and can asynchronously notify configured webhooks. When a qualifying response is requested, the FIM agent moves the affected file into `quarantine/`.

## Detection Rules & MITRE ATT&CK

| Rule ID | Event type | Match keyword | Severity | MITRE ATT&CK | Tactic | Summary |
| --- | --- | --- | ---: | --- | --- | --- |
| 1001 | `file_modified` | `password` | 12 | T1565.001 | Impact | Sensitive password file modified |
| 1002 | `file_deleted` | *(any)* | 10 | T1070.004 | Defense Evasion | Monitored file deleted |
| 1003 | `failed_login` | `invalid password` | 8 | T1110 | Credential Access | Failed authentication attempt |
| 1004 | `process_started` | `powershell -enc` | 14 | T1059.001 | Execution | Encoded PowerShell execution |
| 1005 | `file_created` | *(any)* | 7 | T1105 | Command and Control | New file in monitored directory |
| 1006 | `file_created` | `.exe` | 13 | T1204.002 | Execution | Executable payload dropped |
| 1007 | `active_response_executed` | *(any)* | 5 | M1040 | Active Response | File quarantined by active response |
| 1008 | `process_started` | `nc.exe` | 14 | T1059 | Command and Control | Netcat execution detected |
| 1009 | `port_opened` | `:4444` | 13 | T1571 | Command and Control | Suspicious listener on port 4444 |
| 1010 | `win_privilege_assigned` | `4672` | 10 | T1078.003 | Privilege Escalation | Special administrator privileges assigned |
| 1011 | `win_user_created` | `4720` | 12 | T1136.001 | Persistence | Local Windows user account created |
| 2001 | `correlated_incident` | `brute_force` | 13 | T1110 | Credential Access | 3+ failed logins within 60 seconds |
| 2002 | `correlated_incident` | `kill_chain` | 15 | T1059.001 | Execution | Credential Access followed by Execution |

Rules are stored in `manager/rules.json`. The Manager supports runtime reload and custom rule creation through its rules API.

## Quick Start

Klyrith uses only Python 3 standard-library modules; no package installation is required. From the project root, start the full stack:

```text
python run_klyrith.py
```

Open the Web SOC Console at **http://127.0.0.1:8000/**. Press `Ctrl+C` in the orchestrator window to stop the services.

The first Manager startup creates `klyrith_api.key` in the project root if the key file does not exist. The key is ignored by Git. Authentication is optional and disabled by default to preserve compatibility with existing agents and clients.

### Optional API-key authentication

Set `KLYRITH_REQUIRE_AUTH=1` before starting the Manager to require `X-Klyrith-Key` on protected mutation endpoints. The Manager can also toggle enforcement through `POST /api/auth/config`; that configuration endpoint accepts requests from a loopback client or a request carrying a valid key. `GET /api/auth/status` reports whether authentication is enabled and whether a key is configured, without returning the key itself.

The Manager reads the local key file at startup. Set `KLYRITH_API_KEY` to override the active key. The FIM and Windows Event agents automatically attach a key found in the environment or local key file to their event and heartbeat requests.

For PowerShell, environment variables can be set for the current session before launching:

```powershell
$env:KLYRITH_REQUIRE_AUTH = "1"
# Optional: set an externally managed key instead of using the local key file.
$env:KLYRITH_API_KEY = "your-locally-managed-key"
python run_klyrith.py
```

Unset `KLYRITH_REQUIRE_AUTH` or set it to `0` to retain the default unauthenticated behavior.

## Verification

Start the Manager/stack first, then run each feature verification script from the project root. Every script can be run independently:

```text
python tests/test_feature1.py
python tests/test_feature2.py
python tests/test_feature3.py
python tests/test_feature4.py
python tests/test_feature5.py
python tests/test_feature6.py
python tests/test_feature7.py
python tests/test_feature8.py
python tests/test_feature9.py
python tests/test_feature10.py
python tests/test_feature11.py
python tests/test_feature12.py
python tests/test_feature13.py
python tests/test_feature14.py
python tests/test_feature15.py
python tests/test_feature16.py
```

The Feature 13 verification restores `manager/rules.json` after its custom-rule checks. Feature 15 restores webhook settings. Feature 16 always turns API authentication off after its checks so earlier feature tests remain unaffected. The Windows Event Log collector falls back from the Security channel to Application when Security log access is unavailable.

## Project Layout

```text
agent/
  fim_agent.py             File integrity monitoring and active response
  log_agent.py             Authentication log collector
  process_agent.py         Process and listening-port monitor
  win_event_agent.py       Windows Security Event Log collector
manager/
  server.py                HTTP API, authentication, and SOC dashboard host
  rule_engine.py            JSON rule evaluation
  correlator.py             Sliding-window multi-stage event correlation
  notifier.py               Severity-filtered asynchronous webhook delivery
  database.py               SQLite event and alert persistence
  rules.json                Detection rules and MITRE ATT&CK metadata
dashboard/
  index.html                Web SOC Console
tests/
  test_feature1.py ... test_feature16.py
run_klyrith.py              Local service orchestrator
