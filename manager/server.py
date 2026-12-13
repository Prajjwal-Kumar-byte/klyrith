from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
import ipaddress
import json
import os
from pathlib import Path
import secrets
import sqlite3
import threading

try:
    from manager.correlator import AlertCorrelator
    from manager.database import KlyrithDatabase
    from manager.notifier import WebhookNotifier
    from manager.rule_engine import RuleEngine
except ImportError:
    from correlator import AlertCorrelator
    from database import KlyrithDatabase
    from notifier import WebhookNotifier
    from rule_engine import RuleEngine

PROJECT_ROOT = Path(__file__).resolve().parent.parent
API_KEY_PATH = PROJECT_ROOT / "klyrith_api.key"


def _load_or_create_local_api_key() -> str:
    if API_KEY_PATH.is_file():
        existing_key = API_KEY_PATH.read_text(encoding="utf-8").strip()
        if existing_key:
            return existing_key

    generated_key = secrets.token_hex(24)
    API_KEY_PATH.write_text(generated_key, encoding="utf-8")
    return generated_key


LOCAL_API_KEY = _load_or_create_local_api_key()
API_KEY = os.environ.get("KLYRITH_API_KEY") or LOCAL_API_KEY
AUTH_REQUIRED = os.environ.get("KLYRITH_REQUIRE_AUTH", "0") == "1"

DB = KlyrithDatabase()
RULE_ENGINE = RuleEngine()
CORRELATOR = AlertCorrelator()
NOTIFIER = WebhookNotifier()
SINK_RECEIVED: list[dict] = []
SINK_LOCK = threading.Lock()
RULES_LOCK = threading.Lock()
RULES_PATH = Path(__file__).resolve().parent / "rules.json"
RULE_METADATA = {
    rule["rule_id"]: (rule.get("mitre_id"), rule.get("tactic"))
    for rule in RULE_ENGINE.rules
}


def init_db() -> None:
    conn = sqlite3.connect(DB.db_path)
    try:
        with conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS agents (
                    agent_name TEXT PRIMARY KEY,
                    os_platform TEXT NOT NULL DEFAULT 'Unknown',
                    agent_type TEXT NOT NULL DEFAULT 'endpoint',
                    ip_address TEXT NOT NULL DEFAULT '127.0.0.1',
                    last_seen TEXT NOT NULL
                )
                """
            )
            columns = conn.execute("PRAGMA table_info(alerts)").fetchall()
            if not any(column[1] == "status" for column in columns):
                conn.execute(
                    "ALTER TABLE alerts ADD COLUMN status TEXT NOT NULL DEFAULT 'open'"
                )
    finally:
        conn.close()


init_db()


def reload_rules() -> list[dict]:
    global RULE_METADATA

    with RULES_LOCK:
        with RULES_PATH.open("r", encoding="utf-8") as rules_file:
            data = json.load(rules_file)
        rules = data.get("rules") if isinstance(data, dict) else None
        if not isinstance(rules, list) or any(
            not isinstance(rule, dict) for rule in rules
        ):
            raise ValueError("Rule configuration must contain a list of rule objects")

        RULE_ENGINE.rules = rules
        RULE_METADATA = {
            rule["rule_id"]: (rule.get("mitre_id"), rule.get("tactic"))
            for rule in rules
            if isinstance(rule.get("rule_id"), str)
        }
        return list(rules)


def upsert_agent(
    agent_name: str,
    os_platform: str = "Unknown",
    agent_type: str = "endpoint",
    ip_address: str = "127.0.0.1",
    last_seen: str | None = None,
) -> None:
    seen_at = last_seen or datetime.now(timezone.utc).isoformat()
    conn = sqlite3.connect(DB.db_path)
    try:
        with conn:
            conn.execute(
                """
                INSERT INTO agents (agent_name, os_platform, agent_type, ip_address, last_seen)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(agent_name) DO UPDATE SET
                    os_platform = excluded.os_platform,
                    agent_type = excluded.agent_type,
                    ip_address = excluded.ip_address,
                    last_seen = excluded.last_seen
                """,
                (agent_name, os_platform, agent_type, ip_address, seen_at),
            )
    finally:
        conn.close()


def _add_rule_metadata(alert: dict) -> dict:
    with RULES_LOCK:
        mitre_id, tactic = RULE_METADATA.get(alert.get("rule_id"), (None, None))
    alert["mitre_id"] = alert.get("mitre_id") or mitre_id or "N/A"
    alert["tactic"] = alert.get("tactic") or tactic or "N/A"
    return alert


class KlyrithRequestHandler(BaseHTTPRequestHandler):
    """HTTP request handler for the Klyrith Manager API."""

    def _send_json(self, status_code: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_not_found(self) -> None:
        self._send_json(404, {"error": "Not found"})

    def _send_html(self, status_code: int, html_bytes: bytes) -> None:
        self.send_response(status_code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(html_bytes)))
        self.end_headers()
        self.wfile.write(html_bytes)

    def _has_valid_api_key(self) -> bool:
        supplied_key = self.headers.get("X-Klyrith-Key", "")
        if not API_KEY or not supplied_key:
            return False
        try:
            return secrets.compare_digest(supplied_key, API_KEY)
        except TypeError:
            return False

    def _is_loopback_client(self) -> bool:
        try:
            return ipaddress.ip_address(self.client_address[0]).is_loopback
        except ValueError:
            return False

    def _requires_api_key(self) -> bool:
        path = self.path.partition("?")[0]
        if path in {
            "/api/events",
            "/api/rules",
            "/api/rules/reload",
            "/api/webhooks",
        }:
            return True
        parts = path.strip("/").split("/")
        return (
            len(parts) == 4
            and parts[:2] == ["api", "alerts"]
            and parts[3] == "status"
        )

    def _send_unauthorized(self) -> None:
        self._send_json(
            401,
            {"error": "Unauthorized: invalid or missing X-Klyrith-Key"},
        )

    def _handle_auth_config(self) -> None:
        global AUTH_REQUIRED

        data = self._read_json_payload()
        if data is None:
            return
        require_auth = data.get("require_auth")
        if not isinstance(require_auth, bool):
            self._send_json(400, {"error": "require_auth must be a boolean"})
            return
        if not self._is_loopback_client() and not self._has_valid_api_key():
            self._send_unauthorized()
            return

        AUTH_REQUIRED = require_auth
        self._send_json(
            200,
            {
                "require_auth": AUTH_REQUIRED,
                "key_configured": bool(API_KEY),
            },
        )

    def _update_alert_status(self, alert_id: int) -> None:
        content_length_header = self.headers.get("Content-Length")
        if not content_length_header:
            self._send_json(400, {"error": "Invalid JSON payload"})
            return

        try:
            content_length = int(content_length_header)
        except ValueError:
            self._send_json(400, {"error": "Invalid JSON payload"})
            return

        if content_length <= 0:
            self._send_json(400, {"error": "Invalid JSON payload"})
            return

        try:
            data = json.loads(self.rfile.read(content_length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, {"error": "Invalid JSON payload"})
            return

        new_status = data.get("status") if isinstance(data, dict) else None
        if not isinstance(new_status, str) or new_status not in {
            "open",
            "acknowledged",
            "resolved",
        }:
            self._send_json(400, {"error": "Invalid alert status"})
            return

        conn = sqlite3.connect(DB.db_path)
        try:
            with conn:
                columns = {
                    column[1]
                    for column in conn.execute("PRAGMA table_info(alerts)").fetchall()
                }
                id_column = "id" if "id" in columns else "alert_id"
                exists = conn.execute(
                    f"SELECT 1 FROM alerts WHERE {id_column} = ?", (alert_id,)
                ).fetchone()
                if exists is None:
                    self._send_json(404, {"error": "Alert not found"})
                    return

                conn.execute(
                    f"UPDATE alerts SET status = ? WHERE {id_column} = ?",
                    (new_status, alert_id),
                )
        finally:
            conn.close()

        self._send_json(
            200,
            {
                "status": "updated",
                "alert_id": alert_id,
                "alert_status": new_status,
            },
        )

    def _handle_alert_status_route(self) -> bool:
        path = self.path.partition("?")[0]
        parts = path.split("/")
        if (
            len(parts) != 5
            or parts[1:3] != ["api", "alerts"]
            or parts[4] != "status"
        ):
            return False

        try:
            alert_id = int(parts[3])
        except ValueError:
            self._send_not_found()
            return True

        self._update_alert_status(alert_id)
        return True

    def _handle_agent_heartbeat(self) -> None:
        content_length_header = self.headers.get("Content-Length")
        if not content_length_header:
            self._send_json(400, {"error": "Invalid JSON payload"})
            return

        try:
            content_length = int(content_length_header)
        except ValueError:
            self._send_json(400, {"error": "Invalid JSON payload"})
            return

        if content_length <= 0:
            self._send_json(400, {"error": "Invalid JSON payload"})
            return

        try:
            data = json.loads(self.rfile.read(content_length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, {"error": "Invalid JSON payload"})
            return

        agent_name = data.get("agent_name") if isinstance(data, dict) else None
        if not isinstance(agent_name, str) or not agent_name.strip():
            self._send_json(400, {"error": "Missing required field: agent_name"})
            return

        os_platform = data.get("os_platform", "Windows")
        agent_type = data.get("agent_type", "endpoint")
        last_seen = data.get("last_seen")
        if (
            not isinstance(os_platform, str)
            or not os_platform.strip()
            or not isinstance(agent_type, str)
            or not agent_type.strip()
            or (last_seen is not None and not isinstance(last_seen, str))
        ):
            self._send_json(400, {"error": "Invalid heartbeat fields"})
            return

        upsert_agent(
            agent_name.strip(),
            os_platform=os_platform,
            agent_type=agent_type,
            ip_address=self.client_address[0],
            last_seen=last_seen,
        )
        self._send_json(
            200,
            {
                "status": "ok",
                "agent_name": agent_name.strip(),
                "fleet_status": "online",
            },
        )

    def _read_json_payload(self) -> dict | None:
        content_length_header = self.headers.get("Content-Length")
        if not content_length_header:
            self._send_json(400, {"error": "Invalid JSON payload"})
            return None

        try:
            content_length = int(content_length_header)
        except ValueError:
            self._send_json(400, {"error": "Invalid JSON payload"})
            return None

        if content_length <= 0:
            self._send_json(400, {"error": "Invalid JSON payload"})
            return None

        try:
            data = json.loads(self.rfile.read(content_length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, {"error": "Invalid JSON payload"})
            return None

        if not isinstance(data, dict):
            self._send_json(400, {"error": "Invalid JSON payload"})
            return None
        return data

    def _create_custom_rule(self) -> None:
        data = self._read_json_payload()
        if data is None:
            return

        required_strings = ("rule_id", "event_type", "description")
        if any(
            not isinstance(data.get(field), str) or not data[field].strip()
            for field in required_strings
        ) or not isinstance(data.get("keyword"), str):
            self._send_json(400, {"error": "Invalid or missing required rule fields"})
            return

        severity = data.get("severity")
        if (
            isinstance(severity, bool)
            or not isinstance(severity, int)
            or not 1 <= severity <= 15
        ):
            self._send_json(400, {"error": "Severity must be an integer from 1 to 15"})
            return

        mitre_id = data.get("mitre_id", "T1059")
        tactic = data.get("tactic", "Custom")
        if not isinstance(mitre_id, str) or not isinstance(tactic, str):
            self._send_json(400, {"error": "mitre_id and tactic must be strings"})
            return

        new_rule = {
            "rule_id": data["rule_id"].strip(),
            "event_type": data["event_type"].strip(),
            "keyword": data["keyword"],
            "severity": severity,
            "mitre_id": mitre_id,
            "tactic": tactic,
            "description": data["description"].strip(),
        }

        with RULES_LOCK:
            with RULES_PATH.open("r", encoding="utf-8") as rules_file:
                rules_data = json.load(rules_file)
            rules = rules_data.get("rules") if isinstance(rules_data, dict) else None
            if not isinstance(rules, list):
                raise ValueError("Rule configuration must contain a rules list")
            if any(
                isinstance(rule, dict)
                and rule.get("rule_id") == new_rule["rule_id"]
                for rule in rules
            ):
                self._send_json(400, {"error": "rule_id already exists"})
                return

            rules.append(new_rule)
            RULES_PATH.write_text(
                json.dumps(rules_data, indent=2) + "\n",
                encoding="utf-8",
            )

        active_rules = reload_rules()
        self._send_json(
            201,
            {
                "status": "created",
                "rule": new_rule,
                "count": len(active_rules),
            },
        )

    def do_GET(self) -> None:
        if self.path in ("/", "/dashboard"):
            dashboard_path = Path(__file__).resolve().parent.parent / "dashboard" / "index.html"
            html_bytes = dashboard_path.read_text(encoding="utf-8").encode("utf-8")
            self._send_html(200, html_bytes)
            return

        if self.path == "/api/auth/status":
            self._send_json(
                200,
                {
                    "require_auth": AUTH_REQUIRED,
                    "key_configured": bool(API_KEY),
                },
            )
            return

        if self.path == "/api/rules":
            with RULES_LOCK:
                active_rules = [dict(rule) for rule in RULE_ENGINE.rules]
            self._send_json(
                200,
                {"rules": active_rules, "count": len(active_rules)},
            )
            return

        if self.path == "/api/webhooks":
            self._send_json(200, NOTIFIER.get_config())
            return

        if self.path == "/api/webhooks/deliveries":
            with NOTIFIER._lock:
                deliveries = list(NOTIFIER.delivery_log)
            with SINK_LOCK:
                sink_received = list(SINK_RECEIVED)
            self._send_json(
                200,
                {
                    "deliveries": deliveries,
                    "sink_received": sink_received,
                },
            )
            return

        if self.path == "/api/health":
            counts = DB.get_counts()
            self._send_json(
                200,
                {
                    "status": "ok",
                    "service": "klyrith-manager",
                    "events_count": counts["events_count"],
                    "alerts_count": counts["alerts_count"],
                },
            )
            return

        if self.path == "/api/events":
            self._send_json(200, {"events": DB.get_all_events()})
            return

        if self.path == "/api/alerts":
            alerts = DB.get_all_alerts()
            for alert in alerts:
                _add_rule_metadata(alert)
                alert["status"] = alert.get("status") or "open"
            self._send_json(200, {"alerts": alerts})
            return

        if self.path == "/api/agents":
            conn = sqlite3.connect(DB.db_path)
            conn.row_factory = sqlite3.Row
            try:
                rows = conn.execute(
                    "SELECT * FROM agents ORDER BY last_seen DESC"
                ).fetchall()
            finally:
                conn.close()

            now_utc = datetime.now(timezone.utc)
            agents = []
            for row in rows:
                agent = dict(row)
                try:
                    last_seen = datetime.fromisoformat(
                        agent["last_seen"].replace("Z", "+00:00")
                    )
                    if last_seen.tzinfo is None:
                        last_seen = last_seen.replace(tzinfo=timezone.utc)
                    is_online = (now_utc - last_seen).total_seconds() <= 15.0
                except (TypeError, ValueError):
                    is_online = False
                agent["fleet_status"] = "online" if is_online else "disconnected"
                agents.append(agent)

            online_count = sum(
                agent["fleet_status"] == "online" for agent in agents
            )
            self._send_json(
                200,
                {
                    "agents": agents,
                    "online_count": online_count,
                    "total_count": len(agents),
                },
            )
            return

        self._send_not_found()

    def do_POST(self) -> None:
        if self.path.partition("?")[0] == "/api/auth/config":
            self._handle_auth_config()
            return

        if AUTH_REQUIRED and self._requires_api_key() and not self._has_valid_api_key():
            self._send_unauthorized()
            return

        if self.path == "/api/webhooks":
            data = self._read_json_payload()
            if data is None:
                return
            webhook_urls = data.get("webhook_urls")
            min_severity = data.get("min_severity", 13)
            if not isinstance(webhook_urls, list):
                self._send_json(400, {"error": "webhook_urls must be a list"})
                return
            try:
                config = NOTIFIER.configure(webhook_urls, min_severity)
            except ValueError as error:
                self._send_json(400, {"error": str(error)})
                return
            self._send_json(200, config)
            return

        if self.path == "/api/webhooks/sink":
            payload = self._read_json_payload()
            if payload is None:
                return
            with SINK_LOCK:
                SINK_RECEIVED.append(payload)
                del SINK_RECEIVED[:-50]
            self._send_json(200, {"status": "received"})
            return

        if self.path == "/api/rules/reload":
            active_rules = reload_rules()
            self._send_json(
                200,
                {"status": "reloaded", "count": len(active_rules)},
            )
            return

        if self.path == "/api/rules":
            self._create_custom_rule()
            return

        if self.path == "/api/agents/heartbeat":
            self._handle_agent_heartbeat()
            return

        if self.path != "/api/events":
            if self._handle_alert_status_route():
                return
            self._send_not_found()
            return

        content_length_header = self.headers.get("Content-Length")
        if not content_length_header:
            self._send_json(400, {"error": "Invalid JSON payload"})
            return

        try:
            content_length = int(content_length_header)
        except ValueError:
            self._send_json(400, {"error": "Invalid JSON payload"})
            return

        if content_length <= 0:
            self._send_json(400, {"error": "Invalid JSON payload"})
            return

        raw_body = self.rfile.read(content_length)
        if not raw_body:
            self._send_json(400, {"error": "Invalid JSON payload"})
            return

        try:
            data = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, {"error": "Invalid JSON payload"})
            return

        required_fields = ("agent_name", "event_type", "message")
        if not isinstance(data, dict) or any(
            not isinstance(data.get(field), str) or not data.get(field).strip()
            for field in required_fields
        ):
            self._send_json(
                400,
                {"error": "Missing required fields: agent_name, event_type, message"},
            )
            return

        received_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        upsert_agent(
            data["agent_name"],
            ip_address=self.client_address[0],
        )
        event = DB.insert_event(
            data["agent_name"],
            data["event_type"],
            data["message"],
            received_at,
        )

        with RULES_LOCK:
            alert = RULE_ENGINE.evaluate(event)
            if alert is not None:
                mitre_id, tactic = RULE_METADATA.get(alert.get("rule_id"), (None, None))
                alert["mitre_id"] = mitre_id or "N/A"
                alert["tactic"] = tactic or "N/A"
        action = None
        correlated_alerts = []
        if alert is not None:
            _add_rule_metadata(alert)
            alert = DB.insert_alert(event["event_id"], alert)
            _add_rule_metadata(alert)
            alert["status"] = alert.get("status") or "open"
            action = "quarantine" if alert["severity"] >= 12 else None
            alert["action"] = action
            NOTIFIER.dispatch_alert(alert, async_send=True)
            print(
                f"[KLYRITH ALERT] [Severity {alert['severity']}] Rule {alert['rule_id']}: "
                f"{alert['description']} (Host: {alert['agent_name']})",
                flush=True,
            )
            correlations = CORRELATOR.record_and_evaluate(
                event["agent_name"], alert["rule_id"]
            )
            for correlation in correlations:
                correlation_data = {
                    **correlation,
                    "agent_name": event["agent_name"],
                    "event_type": "correlated_incident",
                    "message": event["message"],
                    "received_at": event["received_at"],
                }
                persisted_correlation = DB.insert_alert(
                    event["event_id"], correlation_data
                )
                _add_rule_metadata(persisted_correlation)
                persisted_correlation["status"] = (
                    persisted_correlation.get("status") or "open"
                )
                persisted_correlation["keyword"] = correlation["keyword"]
                NOTIFIER.dispatch_alert(persisted_correlation, async_send=True)
                correlated_alerts.append(persisted_correlation)
        else:
            print(
                f"[KLYRITH MANAGER] Event #{event['event_id']} from "
                f"{event['agent_name']} ({event['event_type']}): {event['message']}",
                flush=True,
            )

        self._send_json(
            201,
            {
                "status": "accepted",
                "event_id": event["event_id"],
                "alert": alert,
                "action": action,
                "correlated_alerts": correlated_alerts,
            },
        )

    def do_PUT(self) -> None:
        self._send_not_found()

    def do_DELETE(self) -> None:
        self._send_not_found()

    def do_PATCH(self) -> None:
        if (
            AUTH_REQUIRED
            and self._requires_api_key()
            and not self._has_valid_api_key()
        ):
            self._send_unauthorized()
            return
        if self._handle_alert_status_route():
            return
        self._send_not_found()

    def do_OPTIONS(self) -> None:
        self._send_not_found()

    def log_message(self, format, *args) -> None:
        pass


if __name__ == "__main__":
    server = HTTPServer(("127.0.0.1", 8000), KlyrithRequestHandler)
    print("Klyrith Manager running on http://127.0.0.1:8000", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
