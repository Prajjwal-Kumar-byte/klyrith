import json
from pathlib import Path
import sys
import tempfile
import urllib.request

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from agent.log_agent import LogCollectorAgent


def main() -> int:
    all_passed = True

    with tempfile.TemporaryDirectory() as tmp_dir:
        temp_log = Path(tmp_dir) / "test_auth.log"
        temp_log.write_text("2026-12-13 Old boot log line\n", encoding="utf-8")

        agent = LogCollectorAgent(log_path=temp_log)

        # Test 1: Old lines before startup are ignored
        try:
            responses = agent.check_once()
            if responses == []:
                print("[PASS] Test 1: Old log lines before startup were ignored ([])")
            else:
                print(f"[FAIL] Test 1: Expected [], got {responses}")
                all_passed = False
        except Exception as exc:
            print(f"[FAIL] Test 1: Error: {exc}")
            all_passed = False

        # Test 2: Invalid password line -> failed_login triggers Rule 1003 (severity 8)
        try:
            with temp_log.open("a", encoding="utf-8") as f:
                f.write("2026-12-13 User admin login failed: Invalid password from 192.168.1.50\n")
            responses = agent.check_once()
            alert = responses[0].get("alert") if len(responses) == 1 else None
            if (
                len(responses) == 1
                and isinstance(alert, dict)
                and alert.get("event_type") == "failed_login"
                and alert.get("rule_id") == "1003"
                and alert.get("severity") == 8
            ):
                print("[PASS] Test 2: Invalid password line sent failed_login and triggered Rule 1003 (severity 8)")
            else:
                print(f"[FAIL] Test 2: Expected 1 response with Rule 1003 (severity 8), got {responses}")
                all_passed = False
        except Exception as exc:
            print(f"[FAIL] Test 2: Error: {exc}")
            all_passed = False

        # Test 3: powershell -enc line -> process_started triggers Rule 1004 (severity 14)
        try:
            with temp_log.open("a", encoding="utf-8") as f:
                f.write("2026-12-13 Suspicious command: powershell -enc SQBFAFgA\n")
            responses = agent.check_once()
            alert = responses[0].get("alert") if len(responses) == 1 else None
            if (
                len(responses) == 1
                and isinstance(alert, dict)
                and alert.get("event_type") == "process_started"
                and alert.get("rule_id") == "1004"
                and alert.get("severity") == 14
            ):
                print("[PASS] Test 3: Encoded PowerShell line sent process_started and triggered Rule 1004 (severity 14)")
            else:
                print(f"[FAIL] Test 3: Expected 1 response with Rule 1004 (severity 14), got {responses}")
                all_passed = False
        except Exception as exc:
            print(f"[FAIL] Test 3: Error: {exc}")
            all_passed = False

        # Test 4: Normal login line -> log_entry accepted with alert=None
        try:
            with temp_log.open("a", encoding="utf-8") as f:
                f.write("2026-12-13 User prajjwal logged in successfully\n")
            responses = agent.check_once()
            if (
                len(responses) == 1
                and isinstance(responses[0], dict)
                and responses[0].get("status") == "accepted"
                and "alert" in responses[0]
                and responses[0]["alert"] is None
            ):
                print("[PASS] Test 4: Normal log line accepted as log_entry with alert=None")
            else:
                print(f"[FAIL] Test 4: Expected accepted response with alert=None, got {responses}")
                all_passed = False
        except Exception as exc:
            print(f"[FAIL] Test 4: Error: {exc}")
            all_passed = False

    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
