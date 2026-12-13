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

    # Test 1: GET /api/health returns status 200 and "status": "ok"
    try:
        status, body = _request("GET", "/api/health")
        if status == 200 and isinstance(body, dict) and body.get("status") == "ok":
            print("[PASS] Test 1: GET /api/health returned 200 with status 'ok'")
        else:
            print(f"[FAIL] Test 1: Expected 200 and status 'ok', got {status} {body}")
            all_passed = False
    except Exception as exc:
        print(f"[FAIL] Test 1: Request error: {exc}")
        all_passed = False

    # Test 2: POST /api/events with valid JSON returns status 201 and "status": "accepted"
    test_event = {
        "agent_name": "test-host",
        "event_type": "test_ping",
        "message": "Initial handshake",
    }
    try:
        status, body = _request("POST", "/api/events", test_event)
        if status == 201 and isinstance(body, dict) and body.get("status") == "accepted":
            print("[PASS] Test 2: POST /api/events returned 201 with status 'accepted'")
        else:
            print(f"[FAIL] Test 2: Expected 201 and status 'accepted', got {status} {body}")
            all_passed = False
    except Exception as exc:
        print(f"[FAIL] Test 2: Request error: {exc}")
        all_passed = False

    # Test 3: POST /api/events with missing "message" field returns HTTP 400
    invalid_event = {
        "agent_name": "test-host",
        "event_type": "test_ping",
    }
    try:
        status, body = _request("POST", "/api/events", invalid_event)
        if status == 400:
            print("[PASS] Test 3: POST /api/events with missing 'message' returned 400")
        else:
            print(f"[FAIL] Test 3: Expected 400, got {status} {body}")
            all_passed = False
    except Exception as exc:
        print(f"[FAIL] Test 3: Request error: {exc}")
        all_passed = False

    # Test 4: GET /api/events returns status 200 and confirms the test event is stored in "events"
    try:
        status, body = _request("GET", "/api/events")
        events = body.get("events") if isinstance(body, dict) else None
        found = isinstance(events, list) and any(
            isinstance(ev, dict)
            and ev.get("agent_name") == test_event["agent_name"]
            and ev.get("event_type") == test_event["event_type"]
            and ev.get("message") == test_event["message"]
            for ev in events
        )
        if status == 200 and found:
            print("[PASS] Test 4: GET /api/events returned 200 and confirmed stored test event")
        else:
            print(f"[FAIL] Test 4: Expected 200 with stored test event, got {status} {body}")
            all_passed = False
    except Exception as exc:
        print(f"[FAIL] Test 4: Request error: {exc}")
        all_passed = False

    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
