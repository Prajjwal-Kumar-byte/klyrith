from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
import json

try:
    from manager.rule_engine import RuleEngine
except ImportError:
    from rule_engine import RuleEngine

RECEIVED_EVENTS = []
TRIGGERED_ALERTS = []
RULE_ENGINE = RuleEngine()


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

    def do_GET(self) -> None:
        if self.path == "/api/health":
            self._send_json(
                200,
                {
                    "status": "ok",
                    "service": "klyrith-manager",
                    "events_count": len(RECEIVED_EVENTS),
                    "alerts_count": len(TRIGGERED_ALERTS),
                },
            )
            return

        if self.path == "/api/events":
            self._send_json(200, {"events": RECEIVED_EVENTS})
            return

        if self.path == "/api/alerts":
            self._send_json(200, {"alerts": TRIGGERED_ALERTS})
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

        event = dict(data)
        event["received_at"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        event["event_id"] = len(RECEIVED_EVENTS) + 1

        RECEIVED_EVENTS.append(event)

        alert = RULE_ENGINE.evaluate(event)
        if alert is not None:
            alert["alert_id"] = len(TRIGGERED_ALERTS) + 1
            TRIGGERED_ALERTS.append(alert)
            print(
                f"[KLYRITH ALERT] [Severity {alert['severity']}] Rule {alert['rule_id']}: "
                f"{alert['description']} (Host: {alert['agent_name']})",
                flush=True,
            )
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
