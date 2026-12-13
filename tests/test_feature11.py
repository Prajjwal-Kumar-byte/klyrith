import json
import sys
import urllib.error
import urllib.request
import uuid

BASE_URL = "http://127.0.0.1:8000"


def _request(method: str, path: str, payload=None) -> tuple[int, object]:
    data = None
    headers = {}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"

    request = urllib.request.Request(
        f"{BASE_URL}{path}",
        data=data,
        headers=headers,
        method=method,
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            body = response.read().decode("utf-8")
            return response.status, json.loads(body)
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8")
        try:
            parsed = json.loads(body)
        except json.JSONDecodeError:
            parsed = body
        return exc.code, parsed


def main() -> int:
    all_passed = True
    alert_id = None

    try:
        event = {
            "agent_name": f"triage-host-{uuid.uuid4()}",
            "event_type": "failed_login",
            "message": "Invalid password",
        }
        status, body = _request("POST", "/api/events", event)
        alert = body.get("alert") if isinstance(body, dict) else None
        if (
            status == 201
            and isinstance(alert, dict)
            and alert.get("status") == "open"
            and isinstance(alert.get("alert_id"), int)
        ):
            alert_id = alert["alert_id"]
            print("[PASS] Test 1: New alert was created with status 'open'")
        else:
            print(f"[FAIL] Test 1: Expected new open alert, got {status} {body}")
            all_passed = False
    except Exception as exc:
        print(f"[FAIL] Test 1: {exc}")
        all_passed = False

    try:
        if alert_id is None:
            raise RuntimeError("No alert ID was captured by Test 1")
        status, body = _request(
            "POST",
            f"/api/alerts/{alert_id}/status",
            {"status": "acknowledged"},
        )
        get_status, alerts_body = _request("GET", "/api/alerts")
        alerts = alerts_body.get("alerts", []) if isinstance(alerts_body, dict) else []
        persisted = next(
            (
                alert
                for alert in alerts
                if isinstance(alert, dict) and alert.get("alert_id") == alert_id
            ),
            None,
        )
        if (
            status == 200
            and isinstance(body, dict)
            and body.get("status") == "updated"
            and body.get("alert_status") == "acknowledged"
            and get_status == 200
            and isinstance(persisted, dict)
            and persisted.get("status") == "acknowledged"
        ):
            print("[PASS] Test 2: Alert status updated and persisted as 'acknowledged'")
        else:
            print(f"[FAIL] Test 2: Status update was not persisted: {status} {body}")
            all_passed = False
    except Exception as exc:
        print(f"[FAIL] Test 2: {exc}")
        all_passed = False

    try:
        if alert_id is None:
            raise RuntimeError("No alert ID was captured by Test 1")
        status, body = _request(
            "POST",
            f"/api/alerts/{alert_id}/status",
            {"status": "invalid_state"},
        )
        if status == 400:
            print("[PASS] Test 3: Invalid status was rejected with HTTP 400")
        else:
            print(f"[FAIL] Test 3: Expected HTTP 400, got {status} {body}")
            all_passed = False
    except Exception as exc:
        print(f"[FAIL] Test 3: {exc}")
        all_passed = False

    try:
        request = urllib.request.Request(f"{BASE_URL}/", method="GET")
        with urllib.request.urlopen(request, timeout=5) as resp:
            status = resp.status
            dashboard = resp.read().decode("utf-8")
        required_ids = (
            "filter-search",
            "filter-severity",
            "filter-status",
            "export-json-btn",
        )
        if status == 200 and all(
            field_id in dashboard for field_id in required_ids
        ):
            print("[PASS] Test 4: Dashboard includes all triage and export controls")
        else:
            print(f"[FAIL] Test 4: Dashboard controls missing: {status}")
            all_passed = False
    except Exception as exc:
        print(f"[FAIL] Test 4: {exc}")
        all_passed = False

    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
