import json
from pathlib import Path
import sqlite3
import urllib.error
import urllib.request

BASE_URL = "http://127.0.0.1:8000"
DB_PATH = Path(__file__).resolve().parent.parent / "klyrith.db"


def _request(method: str, path: str, payload=None):
    url = f"{BASE_URL}{path}"
    data = None
    headers = {}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            body = resp.read().decode("utf-8")
            return resp.status, json.loads(body)
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8")
        try:
            parsed = json.loads(body)
        except json.JSONDecodeError:
            parsed = body
        return exc.code, parsed


def main() -> int:
    all_passed = True

    # Test 1: Verify klyrith.db exists on disk at the project root
    if DB_PATH.is_file():
        print(f"[PASS] Test 1: Database file exists at {DB_PATH}")
    else:
        print(f"[FAIL] Test 1: Database file not found at {DB_PATH}")
        all_passed = False

    # Test 2: Record initial counts, POST file_deleted event, verify HTTP 201 with alert_id >= 1
    initial_events = None
    initial_alerts = None
    try:
        status, health = _request("GET", "/api/health")
        if status != 200 or not isinstance(health, dict):
            raise RuntimeError(f"Unexpected /api/health response: {status} {health}")
        initial_events = health["events_count"]
        initial_alerts = health["alerts_count"]

        event_payload = {
            "agent_name": "db-host",
            "event_type": "file_deleted",
            "message": "Deleted audit.log",
        }
        status, body = _request("POST", "/api/events", event_payload)
        alert = body.get("alert") if isinstance(body, dict) else None
        if (
            status == 201
            and isinstance(alert, dict)
            and isinstance(alert.get("alert_id"), int)
            and alert["alert_id"] >= 1
        ):
            print(
                f"[PASS] Test 2: POST /api/events returned 201 with alert_id={alert['alert_id']}"
            )
        else:
            print(f"[FAIL] Test 2: Expected 201 with alert_id >= 1, got {status} {body}")
            all_passed = False
    except Exception as exc:
        print(f"[FAIL] Test 2: Request error: {exc}")
        all_passed = False

    # Test 3: Verify GET /api/health incremented both counts by exactly 1
    try:
        status, health_after = _request("GET", "/api/health")
        if (
            status == 200
            and isinstance(health_after, dict)
            and initial_events is not None
            and initial_alerts is not None
            and health_after.get("events_count") == initial_events + 1
            and health_after.get("alerts_count") == initial_alerts + 1
        ):
            print(
                "[PASS] Test 3: GET /api/health incremented events_count and alerts_count by 1"
            )
        else:
            print(
                f"[FAIL] Test 3: Expected counts ({initial_events + 1 if initial_events is not None else '?'}, "
                f"{initial_alerts + 1 if initial_alerts is not None else '?'}), got {status} {health_after}"
            )
            all_passed = False
    except Exception as exc:
        print(f"[FAIL] Test 3: Request error: {exc}")
        all_passed = False

    # Test 4: Directly open klyrith.db read-only and confirm row in alerts table
    try:
        conn = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True)
        try:
            row = conn.execute(
                "SELECT * FROM alerts WHERE agent_name = ? AND rule_id = ?",
                ("db-host", "1002"),
            ).fetchone()
        finally:
            conn.close()

        if row is not None:
            print(
                "[PASS] Test 4: Verified persisted alert row for agent_name='db-host' and rule_id='1002' in klyrith.db"
            )
        else:
            print(
                "[FAIL] Test 4: Expected row with agent_name='db-host' and rule_id='1002' in alerts table"
            )
            all_passed = False
    except Exception as exc:
        print(f"[FAIL] Test 4: SQLite read error: {exc}")
        all_passed = False

    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
