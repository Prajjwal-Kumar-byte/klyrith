import json
import pathlib
import sys
import urllib.error
import urllib.request
import uuid

BASE_URL = "http://127.0.0.1:8000"
RULES_PATH = pathlib.Path(__file__).resolve().parent.parent / "manager" / "rules.json"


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
    original_rules = RULES_PATH.read_text(encoding="utf-8")
    all_passed = True

    try:
        try:
            status, body = _request("GET", "/api/rules")
            if (
                status == 200
                and isinstance(body, dict)
                and isinstance(body.get("rules"), list)
                and body.get("count", 0) >= 11
            ):
                print("[PASS] Test 1: Baseline rules are active")
            else:
                print(f"[FAIL] Test 1: Expected at least 11 active rules, got {status} {body}")
                all_passed = False
        except Exception as exc:
            print(f"[FAIL] Test 1: {exc}")
            all_passed = False

        try:
            custom_rule = {
                "rule_id": "9901",
                "event_type": "custom_probe",
                "keyword": "canary_token",
                "severity": 11,
                "mitre_id": "T1078",
                "tactic": "Defense Evasion",
                "description": "Custom canary token alert",
            }
            create_status, create_body = _request("POST", "/api/rules", custom_rule)
            event_status, event_body = _request(
                "POST",
                "/api/events",
                {
                    "agent_name": f"rule-probe-{uuid.uuid4()}",
                    "event_type": "custom_probe",
                    "message": "canary_token detected",
                },
            )
            alert = event_body.get("alert") if isinstance(event_body, dict) else None
            if (
                create_status == 201
                and event_status == 201
                and isinstance(alert, dict)
                and alert.get("rule_id") == "9901"
            ):
                print("[PASS] Test 2: Custom rule was created and matched immediately")
            else:
                print(
                    f"[FAIL] Test 2: Custom rule did not match immediately: "
                    f"{create_status} {create_body}; {event_status} {event_body}"
                )
                all_passed = False
        except Exception as exc:
            print(f"[FAIL] Test 2: {exc}")
            all_passed = False

        try:
            duplicate_status, duplicate_body = _request(
                "POST",
                "/api/rules",
                {
                    "rule_id": "9901",
                    "event_type": "custom_probe",
                    "keyword": "another",
                    "severity": 3,
                    "description": "Duplicate rule probe",
                },
            )
            reload_status, reload_body = _request("POST", "/api/rules/reload")
            if (
                duplicate_status == 400
                and reload_status == 200
                and isinstance(reload_body, dict)
                and reload_body.get("status") == "reloaded"
            ):
                print("[PASS] Test 3: Duplicate rule was rejected and reload succeeded")
            else:
                print(
                    f"[FAIL] Test 3: Unexpected duplicate/reload result: "
                    f"{duplicate_status} {duplicate_body}; {reload_status} {reload_body}"
                )
                all_passed = False
        except Exception as exc:
            print(f"[FAIL] Test 3: {exc}")
            all_passed = False

        try:
            request = urllib.request.Request(f"{BASE_URL}/", method="GET")
            with urllib.request.urlopen(request, timeout=5) as response:
                dashboard = response.read().decode("utf-8")
                status = response.status
            required_ids = ("open-rules-btn", "rules-modal", "create-rule-form")
            if status == 200 and all(item in dashboard for item in required_ids):
                print("[PASS] Test 4: Dashboard includes rule management controls")
            else:
                print(f"[FAIL] Test 4: Rule management controls missing: {status}")
                all_passed = False
        except Exception as exc:
            print(f"[FAIL] Test 4: {exc}")
            all_passed = False
    finally:
        try:
            RULES_PATH.write_text(original_rules, encoding="utf-8")
            reload_status, reload_body = _request("POST", "/api/rules/reload")
            if reload_status != 200:
                print(f"[FAIL] Cleanup: Rules reload failed: {reload_status} {reload_body}")
                all_passed = False
        except Exception as exc:
            print(f"[FAIL] Cleanup: Could not restore and reload rules: {exc}")
            all_passed = False

    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
