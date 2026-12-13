import json
import sys
import urllib.request
import uuid

BASE_URL = "http://127.0.0.1:8000"


def _post_event(agent_name: str, event_type: str, message: str) -> dict:
    payload = {
        "agent_name": agent_name,
        "event_type": event_type,
        "message": message,
    }
    request = urllib.request.Request(
        f"{BASE_URL}/api/events",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=5) as response:
        return json.loads(response.read().decode("utf-8"))


def main() -> int:
    all_passed = True

    try:
        host = f"brute-host-{uuid.uuid4()}"
        response_body = None
        for _ in range(3):
            response_body = _post_event(
                host, "failed_login", "Login failed: invalid password"
            )
        correlated_alerts = response_body.get("correlated_alerts", [])
        found_brute_force = any(
            alert.get("rule_id") == "2001"
            and alert.get("severity") == 13
            and alert.get("mitre_id") == "T1110"
            for alert in correlated_alerts
        )
        if found_brute_force:
            print("[PASS] Test 1: Three failed logins triggered correlated Rule 2001")
        else:
            print("[FAIL] Test 1: Third failed login did not include correlated Rule 2001")
            all_passed = False
    except Exception as exc:
        print(f"[FAIL] Test 1: {exc}")
        all_passed = False

    try:
        host = f"killchain-host-{uuid.uuid4()}"
        _post_event(host, "failed_login", "Login failed: invalid password")
        response_body = _post_event(
            host, "process_started", "powershell -enc EvilPayload"
        )
        correlated_alerts = response_body.get("correlated_alerts", [])
        found_kill_chain = any(
            alert.get("rule_id") == "2002"
            and alert.get("severity") == 15
            and alert.get("mitre_id") == "T1059.001"
            for alert in correlated_alerts
        )
        if found_kill_chain:
            print("[PASS] Test 2: Credential Access followed by Execution triggered Rule 2002")
        else:
            print("[FAIL] Test 2: Execution event did not include correlated Rule 2002")
            all_passed = False
    except Exception as exc:
        print(f"[FAIL] Test 2: {exc}")
        all_passed = False

    try:
        alerts_request = urllib.request.Request(f"{BASE_URL}/api/alerts", method="GET")
        with urllib.request.urlopen(alerts_request, timeout=5) as response:
            alerts_body = json.loads(response.read().decode("utf-8"))
            alerts = alerts_body.get("alerts", [])

        dashboard_request = urllib.request.Request(f"{BASE_URL}/", method="GET")
        with urllib.request.urlopen(dashboard_request, timeout=5) as response:
            dashboard = response.read().decode("utf-8")

        metadata_present = bool(alerts) and all(
            isinstance(alert, dict)
            and alert.get("mitre_id")
            and alert.get("tactic")
            for alert in alerts
        )
        if metadata_present and "MITRE ATT&CK" in dashboard:
            print("[PASS] Test 3: Persisted alerts and dashboard include MITRE ATT&CK metadata")
        else:
            print("[FAIL] Test 3: Alert metadata or MITRE ATT&CK dashboard column is missing")
            all_passed = False
    except Exception as exc:
        print(f"[FAIL] Test 3: {exc}")
        all_passed = False

    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
