import json
import urllib.error
import urllib.request

BASE_URL = "http://127.0.0.1:8000"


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

    # Test 1: Benign event returns HTTP 201 and "alert": None
    benign_event = {
        "agent_name": "pc-1",
        "event_type": "system_boot",
        "message": "Normal startup",
    }
    try:
        status, body = _request("POST", "/api/events", benign_event)
        if status == 201 and isinstance(body, dict) and "alert" in body and body["alert"] is None:
            print("[PASS] Test 1: Benign event returned 201 with alert=None")
        else:
            print(f"[FAIL] Test 1: Expected 201 with alert=None, got {status} {body}")
            all_passed = False
    except Exception as exc:
        print(f"[FAIL] Test 1: Request error: {exc}")
        all_passed = False

    # Test 2: Malicious file_modified event triggers rule 1001 with severity 12
    malicious_event = {
        "agent_name": "pc-1",
        "event_type": "file_modified",
        "message": "User edited C:\\secrets\\passwords.txt",
    }
    try:
        status, body = _request("POST", "/api/events", malicious_event)
        alert = body.get("alert") if isinstance(body, dict) else None
        if (
            status == 201
            and isinstance(alert, dict)
            and alert.get("rule_id") == "1001"
            and alert.get("severity") == 12
        ):
            print("[PASS] Test 2: Malicious file_modified event triggered rule 1001 (severity 12)")
        else:
            print(f"[FAIL] Test 2: Expected 201 with rule_id '1001' and severity 12, got {status} {body}")
            all_passed = False
    except Exception as exc:
        print(f"[FAIL] Test 2: Request error: {exc}")
        all_passed = False

    # Test 3: failed_login event triggers rule 1003
    failed_login_event = {
        "agent_name": "pc-1",
        "event_type": "failed_login",
        "message": "Login failed: Invalid password for admin",
    }
    try:
        status, body = _request("POST", "/api/events", failed_login_event)
        alert = body.get("alert") if isinstance(body, dict) else None
        if status == 201 and isinstance(alert, dict) and alert.get("rule_id") == "1003":
            print("[PASS] Test 3: failed_login event triggered rule 1003")
        else:
            print(f"[FAIL] Test 3: Expected 201 with rule_id '1003', got {status} {body}")
            all_passed = False
    except Exception as exc:
        print(f"[FAIL] Test 3: Request error: {exc}")
        all_passed = False

    # Test 4: GET /api/alerts returns HTTP 200 and confirms at least 2 alerts stored
    try:
        status, body = _request("GET", "/api/alerts")
        alerts = body.get("alerts") if isinstance(body, dict) else None
        if status == 200 and isinstance(alerts, list) and len(alerts) >= 2:
            print(f"[PASS] Test 4: GET /api/alerts returned 200 with {len(alerts)} stored alerts")
        else:
            print(f"[FAIL] Test 4: Expected 200 with >= 2 alerts, got {status} {body}")
            all_passed = False
    except Exception as exc:
        print(f"[FAIL] Test 4: Request error: {exc}")
        all_passed = False

    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
