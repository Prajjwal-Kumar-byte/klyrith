import json
import urllib.error
import urllib.request

BASE_URL = "http://127.0.0.1:8000"


def _get_raw(path: str):
    url = f"{BASE_URL}{path}"
    req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, timeout=5) as resp:
        content_type = resp.headers.get("Content-Type", "")
        body = resp.read().decode("utf-8")
        return resp.status, content_type, body


def _post_json(path: str, payload: dict):
    url = f"{BASE_URL}{path}"
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def main() -> int:
    all_passed = True

    # Test 1: GET / returns HTTP 200, text/html, "KLYRITH", and "alerts-table"
    try:
        status, content_type, body = _get_raw("/")
        if (
            status == 200
            and "text/html" in content_type
            and "KLYRITH" in body
            and "alerts-table" in body
        ):
            print("[PASS] Test 1: GET / returned 200 text/html with KLYRITH dashboard markup")
        else:
            print(f"[FAIL] Test 1: Unexpected GET / response: status={status}, content_type={content_type}")
            all_passed = False
    except Exception as exc:
        print(f"[FAIL] Test 1: Request error: {exc}")
        all_passed = False

    # Test 2: GET /dashboard returns HTTP 200 and contains "kpi-events"
    try:
        status, content_type, body = _get_raw("/dashboard")
        if status == 200 and "kpi-events" in body:
            print("[PASS] Test 2: GET /dashboard returned 200 with kpi-events")
        else:
            print(f"[FAIL] Test 2: Unexpected GET /dashboard response: status={status}")
            all_passed = False
    except Exception as exc:
        print(f"[FAIL] Test 2: Request error: {exc}")
        all_passed = False

    # Test 3: End-to-end event -> Rule 1004 alert visible in GET /api/alerts
    try:
        event_payload = {
            "agent_name": "dash-host",
            "event_type": "process_started",
            "message": "powershell -enc TestDashboard",
        }
        post_status, post_body = _post_json("/api/events", event_payload)
        _, _, alerts_raw = _get_raw("/api/alerts")
        alerts_data = json.loads(alerts_raw)
        alerts = alerts_data.get("alerts", [])
        found = any(
            isinstance(a, dict)
            and a.get("agent_name") == "dash-host"
            and a.get("rule_id") == "1004"
            for a in alerts
        )
        if post_status == 201 and found:
            print("[PASS] Test 3: End-to-end dash-host Rule 1004 alert present in GET /api/alerts")
        else:
            print(f"[FAIL] Test 3: Expected 201 and dash-host in alerts, got {post_status} {post_body}")
            all_passed = False
    except Exception as exc:
        print(f"[FAIL] Test 3: Error: {exc}")
        all_passed = False

    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
