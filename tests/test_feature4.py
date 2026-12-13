import json
from pathlib import Path
import sys
import tempfile
import urllib.request

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from agent.fim_agent import FIMAgent


def main() -> int:
    all_passed = True

    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        passwords_file = tmp_path / "passwords.txt"
        passwords_file.write_text("initial\n", encoding="utf-8")

        agent = FIMAgent(watch_dir=tmp_path)

        # Test 1: Create notes.txt -> file_created triggers Rule 1005 (severity 7)
        try:
            notes_file = tmp_path / "notes.txt"
            notes_file.write_text("hello klyrith\n", encoding="utf-8")
            responses = agent.check_once()
            alert = responses[0].get("alert") if len(responses) == 1 else None
            if (
                len(responses) == 1
                and isinstance(alert, dict)
                and alert.get("event_type") == "file_created"
                and alert.get("rule_id") == "1005"
                and alert.get("severity") == 7
            ):
                print("[PASS] Test 1: Created notes.txt reported file_created and triggered Rule 1005 (severity 7)")
            else:
                print(f"[FAIL] Test 1: Expected 1 response with Rule 1005 (severity 7), got {responses}")
                all_passed = False
        except Exception as exc:
            print(f"[FAIL] Test 1: Error: {exc}")
            all_passed = False

        # Test 2: Append "secret123" to passwords.txt -> file_modified triggers Rule 1001 (severity 12)
        try:
            with passwords_file.open("a", encoding="utf-8") as f:
                f.write("secret123\n")
            responses = agent.check_once()
            alert = responses[0].get("alert") if len(responses) == 1 else None
            if (
                len(responses) == 1
                and isinstance(alert, dict)
                and alert.get("event_type") == "file_modified"
                and alert.get("rule_id") == "1001"
                and alert.get("severity") == 12
            ):
                print("[PASS] Test 2: Modified passwords.txt reported file_modified and triggered Rule 1001 (severity 12)")
            else:
                print(f"[FAIL] Test 2: Expected 1 response with Rule 1001 (severity 12), got {responses}")
                all_passed = False
        except Exception as exc:
            print(f"[FAIL] Test 2: Error: {exc}")
            all_passed = False

        # Test 3: Delete notes.txt -> file_deleted triggers Rule 1002 (severity 10)
        try:
            notes_file.unlink()
            responses = agent.check_once()
            alert = responses[0].get("alert") if len(responses) == 1 else None
            if (
                len(responses) == 1
                and isinstance(alert, dict)
                and alert.get("event_type") == "file_deleted"
                and alert.get("rule_id") == "1002"
                and alert.get("severity") == 10
            ):
                print("[PASS] Test 3: Deleted notes.txt reported file_deleted and triggered Rule 1002 (severity 10)")
            else:
                print(f"[FAIL] Test 3: Expected 1 response with Rule 1002 (severity 10), got {responses}")
                all_passed = False
        except Exception as exc:
            print(f"[FAIL] Test 3: Error: {exc}")
            all_passed = False

        # Test 4: No file changes -> check_once() returns []
        try:
            responses = agent.check_once()
            if responses == []:
                print("[PASS] Test 4: No file changes returned [] (zero duplicate alerts)")
            else:
                print(f"[FAIL] Test 4: Expected [], got {responses}")
                all_passed = False
        except Exception as exc:
            print(f"[FAIL] Test 4: Error: {exc}")
            all_passed = False

    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
