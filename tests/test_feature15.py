import json
import sys
import time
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
    except urllib.error.HTTPError as error:
        body = error.read().decode("utf-8")
        try:
            parsed = json.loads(body)
        except json.JSONDecodeError:
            parsed = body
        return error.code, parsed


def main() -> int:
    all_passed = True
    try:
        config_status, original_config = _request("GET", "/api/webhooks")
    except Exception as error:
        print(f"[FAIL] Test 1: Could not read existing webhook config: {error}")
        return 1

    if config_status != 200 or not isinstance(original_config, dict):
        print(f"[FAIL] Test 1: Could not save existing webhook config: {original_config}")
        return 1

    try:
        try:
            status, body = _request(
                "POST",
                "/api/webhooks",
                {
                    "webhook_urls": [f"{BASE_URL}/api/webhooks/sink"],
                    "min_severity": 13,
                },
            )
            if (
                status == 200
                and isinstance(body, dict)
                and body.get("min_severity") == 13
            ):
                print("[PASS] Test 1: Local webhook configured")
            else:
                print(f"[FAIL] Test 1: Webhook configuration failed: {status} {body}")
                all_passed = False
        except Exception as error:
            print(f"[FAIL] Test 1: {error}")
            all_passed = False

        low_host = f"webhook-low-{uuid.uuid4()}"
        try:
            event_status, event_body = _request(
                "POST",
                "/api/events",
                {
                    "agent_name": low_host,
                    "event_type": "failed_login",
                    "message": "Invalid password",
                },
            )
            time.sleep(0.3)
            delivery_status, delivery_body = _request(
                "GET", "/api/webhooks/deliveries"
            )
            low_host_deliveries = [
                delivery
                for delivery in delivery_body.get("deliveries", [])
                if delivery.get("agent_name") == low_host
            ] if isinstance(delivery_body, dict) else []
            if (
                event_status == 201
                and isinstance(event_body, dict)
                and isinstance(event_body.get("alert"), dict)
                and event_body["alert"].get("severity") == 8
                and delivery_status == 200
                and not low_host_deliveries
            ):
                print("[PASS] Test 2: Below-threshold alert was not dispatched")
            else:
                print(
                    f"[FAIL] Test 2: Unexpected low-severity delivery: "
                    f"{event_status} {event_body}; {delivery_body}"
                )
                all_passed = False
        except Exception as error:
            print(f"[FAIL] Test 2: {error}")
            all_passed = False

        critical_host = f"webhook-crit-{uuid.uuid4()}"
        try:
            event_status, event_body = _request(
                "POST",
                "/api/events",
                {
                    "agent_name": critical_host,
                    "event_type": "process_started",
                    "message": "nc.exe -e cmd.exe",
                },
            )
            found_payload = False
            delivery_body = {}
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                delivery_status, delivery_body = _request(
                    "GET", "/api/webhooks/deliveries"
                )
                if delivery_status != 200 or not isinstance(delivery_body, dict):
                    break
                found_payload = any(
                    payload.get("agent_name") == critical_host
                    and payload.get("rule_id") == "1008"
                    and payload.get("severity") == 14
                    for payload in delivery_body.get("sink_received", [])
                    if isinstance(payload, dict)
                )
                if found_payload:
                    break
                time.sleep(0.05)

            if (
                event_status == 201
                and isinstance(event_body, dict)
                and isinstance(event_body.get("alert"), dict)
                and event_body["alert"].get("rule_id") == "1008"
                and found_payload
            ):
                print("[PASS] Test 3: Critical alert reached the webhook sink")
            else:
                print(
                    f"[FAIL] Test 3: Critical webhook payload not received: "
                    f"{event_status} {event_body}; {delivery_body}"
                )
                all_passed = False
        except Exception as error:
            print(f"[FAIL] Test 3: {error}")
            all_passed = False

        try:
            status, body = _request(
                "POST",
                "/api/webhooks",
                {"webhook_urls": [], "min_severity": 99},
            )
            if status == 400:
                print("[PASS] Test 4: Invalid severity was rejected")
            else:
                print(f"[FAIL] Test 4: Expected HTTP 400, got {status} {body}")
                all_passed = False
        except Exception as error:
            print(f"[FAIL] Test 4: {error}")
            all_passed = False
    finally:
        try:
            restore_status, restore_body = _request(
                "POST",
                "/api/webhooks",
                {
                    "webhook_urls": original_config.get("webhook_urls", []),
                    "min_severity": original_config.get("min_severity", 13),
                },
            )
            if restore_status != 200:
                print(
                    f"[FAIL] Cleanup: Could not restore webhook config: "
                    f"{restore_status} {restore_body}"
                )
                all_passed = False
        except Exception as error:
            print(f"[FAIL] Cleanup: Could not restore webhook config: {error}")
            all_passed = False

    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
