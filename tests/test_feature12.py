from datetime import datetime, timedelta, timezone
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


def _find_agent(body: object, agent_name: str) -> dict | None:
    if not isinstance(body, dict):
        return None
    agents = body.get("agents")
    if not isinstance(agents, list):
        return None
    return next(
        (
            agent
            for agent in agents
            if isinstance(agent, dict) and agent.get("agent_name") == agent_name
        ),
        None,
    )


def main() -> int:
    all_passed = True

    try:
        agent_name = f"fleet-online-{uuid.uuid4()}"
        status, body = _request(
            "POST",
            "/api/agents/heartbeat",
            {
                "agent_name": agent_name,
                "os_platform": "Windows",
                "agent_type": "fim",
            },
        )
        get_status, agents_body = _request("GET", "/api/agents")
        agent = _find_agent(agents_body, agent_name)
        if (
            status == 200
            and isinstance(body, dict)
            and body.get("status") == "ok"
            and get_status == 200
            and isinstance(agent, dict)
            and agent.get("fleet_status") == "online"
        ):
            print("[PASS] Test 1: Heartbeat registered an online FIM endpoint")
        else:
            print(f"[FAIL] Test 1: Expected an online endpoint, got {status} {body}")
            all_passed = False
    except Exception as exc:
        print(f"[FAIL] Test 1: {exc}")
        all_passed = False

    try:
        agent_name = f"fleet-stale-{uuid.uuid4()}"
        stale_time = (datetime.now(timezone.utc) - timedelta(seconds=60)).isoformat()
        status, body = _request(
            "POST",
            "/api/agents/heartbeat",
            {
                "agent_name": agent_name,
                "last_seen": stale_time,
            },
        )
        get_status, agents_body = _request("GET", "/api/agents")
        agent = _find_agent(agents_body, agent_name)
        if (
            status == 200
            and get_status == 200
            and isinstance(agent, dict)
            and agent.get("fleet_status") == "disconnected"
        ):
            print("[PASS] Test 2: Stale heartbeat was marked disconnected")
        else:
            print(f"[FAIL] Test 2: Expected disconnected endpoint, got {status} {body}")
            all_passed = False
    except Exception as exc:
        print(f"[FAIL] Test 2: {exc}")
        all_passed = False

    try:
        agent_name = f"auto-reg-{uuid.uuid4()}"
        status, body = _request(
            "POST",
            "/api/events",
            {
                "agent_name": agent_name,
                "event_type": "system_boot",
                "message": "Fleet auto-registration check",
            },
        )
        get_status, agents_body = _request("GET", "/api/agents")
        agent = _find_agent(agents_body, agent_name)
        if (
            status == 201
            and get_status == 200
            and isinstance(agent, dict)
            and agent.get("fleet_status") == "online"
        ):
            print("[PASS] Test 3: Accepted event automatically registered its host")
        else:
            print(f"[FAIL] Test 3: Host was not registered online: {status} {body}")
            all_passed = False
    except Exception as exc:
        print(f"[FAIL] Test 3: {exc}")
        all_passed = False

    try:
        request = urllib.request.Request(f"{BASE_URL}/", method="GET")
        with urllib.request.urlopen(request, timeout=5) as response:
            dashboard = response.read().decode("utf-8")
        if "fleet-panel" in dashboard and "kpi-agents" in dashboard:
            print("[PASS] Test 4: Dashboard includes fleet health panel and KPI")
        else:
            print("[FAIL] Test 4: Fleet health dashboard elements are missing")
            all_passed = False
    except Exception as exc:
        print(f"[FAIL] Test 4: {exc}")
        all_passed = False

    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
