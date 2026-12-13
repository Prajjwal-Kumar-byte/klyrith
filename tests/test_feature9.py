import json
from pathlib import Path
import sys
import urllib.request

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from agent.process_agent import ProcessPortAgent


def main() -> int:
    all_passed = True
    agent = ProcessPortAgent()

    # Test 1: Live scan_processes() and scan_ports() return non-empty telemetry on Windows
    try:
        procs = agent.scan_processes()
        ports = agent.scan_ports()
        if isinstance(procs, list) and len(procs) > 0 and isinstance(ports, set) and len(ports) > 0:
            print(f"[PASS] Test 1: Live scan returned {len(procs)} processes and {len(ports)} listening TCP ports")
        else:
            print(f"[FAIL] Test 1: Expected non-empty procs and ports, got {len(procs)} procs, {len(ports)} ports")
            all_passed = False
    except Exception as exc:
        print(f"[FAIL] Test 1: Live scan error: {exc}")
        all_passed = False

    # Test 2: Simulated nc.exe launch triggers Rule 1008 (severity 14)
    try:
        responses = agent.check_once(
            processes=[("explorer.exe", "100"), ("nc.exe", "9999")],
            ports=set(),
        )
        alert = responses[0].get("alert") if len(responses) == 1 else None
        if (
            len(responses) == 1
            and isinstance(alert, dict)
            and alert.get("rule_id") == "1008"
            and alert.get("severity") == 14
        ):
            print("[PASS] Test 2: Simulated nc.exe launch triggered Rule 1008 (severity 14)")
        else:
            print(f"[FAIL] Test 2: Expected 1 response with Rule 1008 (severity 14), got {responses}")
            all_passed = False
    except Exception as exc:
        print(f"[FAIL] Test 2: Error: {exc}")
        all_passed = False

    # Test 3: Simulated port 4444 opened triggers Rule 1009 (severity 13), nc.exe does not re-fire
    try:
        responses = agent.check_once(
            processes=[("explorer.exe", "100"), ("nc.exe", "9999")],
            ports={"4444"},
        )
        alert = responses[0].get("alert") if len(responses) == 1 else None
        if (
            len(responses) == 1
            and isinstance(alert, dict)
            and alert.get("rule_id") == "1009"
            and alert.get("severity") == 13
        ):
            print("[PASS] Test 3: Simulated port 4444 opened triggered Rule 1009 (severity 13) with no duplicate nc.exe alert")
        else:
            print(f"[FAIL] Test 3: Expected 1 response with Rule 1009 (severity 13), got {responses}")
            all_passed = False
    except Exception as exc:
        print(f"[FAIL] Test 3: Error: {exc}")
        all_passed = False

    # Test 4: No new processes or ports -> [] (zero duplicate alerts)
    try:
        responses = agent.check_once(
            processes=[("explorer.exe", "100"), ("nc.exe", "9999")],
            ports={"4444"},
        )
        if responses == []:
            print("[PASS] Test 4: Repeated check_once() returned [] (zero duplicate alerts)")
        else:
            print(f"[FAIL] Test 4: Expected [], got {responses}")
            all_passed = False
    except Exception as exc:
        print(f"[FAIL] Test 4: Error: {exc}")
        all_passed = False

    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
