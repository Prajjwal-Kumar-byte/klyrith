import json
from pathlib import Path
import sys
import urllib.request
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agent.win_event_agent import WindowsEventAgent

BASE_URL = "http://127.0.0.1:8000"


def _event_xml(event_id: str, record_id: str, computer: str) -> str:
    return f"""
    <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <Provider Name="Microsoft-Windows-Security-Auditing" />
        <EventID>{event_id}</EventID>
        <EventRecordID>{record_id}</EventRecordID>
        <Computer>{computer}</Computer>
      </System>
      <EventData />
    </Event>
    """


def _get_alerts() -> list[dict]:
    request = urllib.request.Request(f"{BASE_URL}/api/alerts", method="GET")
    with urllib.request.urlopen(request, timeout=5) as response:
        body = response.read().decode("utf-8")
    return json.loads(body).get("alerts", [])


def main() -> int:
    all_passed = True
    agent_name = f"win-host-{uuid.uuid4()}"
    agent = WindowsEventAgent(agent_name=agent_name)

    try:
        agent.query_windows_log(max_events=5)
        print("[PASS] Test 1: Windows log query completed without raising")
    except Exception as exc:
        print(f"[FAIL] Test 1: Windows log query raised: {exc}")
        all_passed = False

    xml_text = "".join(
        _event_xml(event_id, str(uuid.uuid4()), agent_name)
        for event_id in ("4625", "4672", "4720")
    )
    parsed_events = []
    try:
        parsed_events = agent.parse_events_xml(xml_text)
        parsed_ids = [event["event_id"] for event in parsed_events]
        if (
            parsed_ids == ["4625", "4672", "4720"]
            and all(event.get("record_id") for event in parsed_events)
            and all(
                event.get("provider") == "Microsoft-Windows-Security-Auditing"
                for event in parsed_events
            )
            and all(event.get("computer") == agent_name for event in parsed_events)
        ):
            print("[PASS] Test 2: Windows Event XML fields parsed correctly")
        else:
            print(f"[FAIL] Test 2: Unexpected parsed events: {parsed_events}")
            all_passed = False
    except Exception as exc:
        print(f"[FAIL] Test 2: XML parsing raised: {exc}")
        all_passed = False

    correlated_events = []
    try:
        correlated_events = [
            event
            for event in parsed_events
            if event.get("event_id") in {"4672", "4720"}
        ]
        responses = agent.check_once(events=correlated_events)
        alerts = [
            response.get("alert")
            for response in responses
            if isinstance(response, dict) and isinstance(response.get("alert"), dict)
        ]
        expected = {
            "1010": (10, "T1078.003"),
            "1011": (12, "T1136.001"),
        }
        fired = {
            alert.get("rule_id"): (alert.get("severity"), alert.get("mitre_id"))
            for alert in alerts
        }
        persisted_alerts = [
            alert
            for alert in _get_alerts()
            if alert.get("agent_name") == agent_name
        ]
        persisted = {
            alert.get("rule_id"): (alert.get("severity"), alert.get("mitre_id"))
            for alert in persisted_alerts
        }
        fired_ok = all(
            fired.get(rule_id) == metadata
            for rule_id, metadata in expected.items()
        )
        persisted_ok = all(
            persisted.get(rule_id) == metadata
            for rule_id, metadata in expected.items()
        )
        if fired_ok and persisted_ok:
            print("[PASS] Test 3: Privilege assignment and user creation rules fired")
        else:
            print(
                f"[FAIL] Test 3: Expected both Windows alerts; "
                f"responses={fired}, persisted={persisted}"
            )
            all_passed = False
    except Exception as exc:
        print(f"[FAIL] Test 3: Event submission raised: {exc}")
        all_passed = False

    try:
        duplicate_responses = agent.check_once(events=correlated_events)
        if duplicate_responses == []:
            print("[PASS] Test 4: Previously seen record IDs were ignored")
        else:
            print(f"[FAIL] Test 4: Duplicate events produced responses: {duplicate_responses}")
            all_passed = False
    except Exception as exc:
        print(f"[FAIL] Test 4: Duplicate event check raised: {exc}")
        all_passed = False

    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
