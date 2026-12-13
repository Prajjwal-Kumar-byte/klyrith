from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path

try:
    from manager.correlator import AlertCorrelator
    from manager.database import KlyrithDatabase
    from manager.rule_engine import RuleEngine
except ImportError:
    from correlator import AlertCorrelator
    from database import KlyrithDatabase
    from rule_engine import RuleEngine

DB = KlyrithDatabase()
RULE_ENGINE = RuleEngine()
CORRELATOR = AlertCorrelator()
RULE_METADATA = {
    rule["rule_id"]: (rule.get("mitre_id"), rule.get("tactic"))
    for rule in RULE_ENGINE.rules
}


def _add_rule_metadata(alert: dict) -> dict:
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

    def do_GET(self) -> None:
        if self.path in ("/", "/dashboard"):
            dashboard_path = Path(__file__).resolve().parent.parent / "dashboard" / "index.html"
            html_bytes = dashboard_path.read_text(encoding="utf-8").encode("utf-8")
            self._send_html(200, html_bytes)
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
            self._send_json(200, {"alerts": alerts})
            return

        self._send_not_found()

    def do_POST(self) -> None:
        if self.path != "/api/events":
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
        event = DB.insert_event(
            data["agent_name"],
            data["event_type"],
            data["message"],
            received_at,
        )

        alert = RULE_ENGINE.evaluate(event)
        action = None
        correlated_alerts = []
        if alert is not None:
            _add_rule_metadata(alert)
            alert = DB.insert_alert(event["event_id"], alert)
            _add_rule_metadata(alert)
            action = "quarantine" if alert["severity"] >= 12 else None
            alert["action"] = action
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
                persisted_correlation["keyword"] = correlation["keyword"]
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
