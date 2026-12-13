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

    with tempfile.TemporaryDirectory() as watch_tmp, tempfile.TemporaryDirectory() as quar_tmp:
        watch_dir = Path(watch_tmp)
        quarantine_dir = Path(quar_tmp)

        agent = FIMAgent(watch_dir=watch_dir, quarantine_dir=quarantine_dir)

        # Test 1: harmless.txt triggers Rule 1005 (severity 7 < 12) and stays in watch_dir
        try:
            harmless = watch_dir / "harmless.txt"
            harmless.write_text("safe notes\n", encoding="utf-8")
            responses = agent.check_once()
            alert = responses[0].get("alert") if len(responses) == 1 else None
            if (
                len(responses) == 1
                and isinstance(alert, dict)
                and alert.get("rule_id") == "1005"
                and harmless.exists()
                and not any(quarantine_dir.iterdir())
            ):
                print("[PASS] Test 1: harmless.txt triggered Rule 1005 (sev 7) and remained in watch_dir")
            else:
                print(f"[FAIL] Test 1: Unexpected result for harmless.txt: {responses}")
                all_passed = False
        except Exception as exc:
            print(f"[FAIL] Test 1: Error: {exc}")
            all_passed = False

        # Test 2: malware.exe triggers Rule 1006 (severity 13) and is quarantined
        try:
            malware = watch_dir / "malware.exe"
            malware.write_bytes(b"MZ_FAKE_PAYLOAD")
            responses = agent.check_once()
            alert = responses[0].get("alert") if len(responses) == 1 else None
            quarantined_files = list(quarantine_dir.iterdir())
            if (
                len(responses) == 1
                and isinstance(alert, dict)
                and alert.get("rule_id") == "1006"
                and alert.get("severity") == 13
                and not malware.exists()
                and len(quarantined_files) == 1
                and quarantined_files[0].name.endswith("_malware.exe")
            ):
                print(f"[PASS] Test 2: malware.exe triggered Rule 1006 (sev 13) and moved to {quarantined_files[0].name}")
            else:
                print(f"[FAIL] Test 2: Expected Rule 1006 & quarantine, got {responses}, quarantined={quarantined_files}")
                all_passed = False
        except Exception as exc:
            print(f"[FAIL] Test 2: Error: {exc}")
            all_passed = False

        # Test 3: GET /api/alerts contains Rule 1007 (active_response_executed)
        try:
            with urllib.request.urlopen("http://127.0.0.1:8000/api/alerts", timeout=5) as resp:
                alerts_data = json.loads(resp.read().decode("utf-8"))
            alerts = alerts_data.get("alerts", [])
            found_1007 = any(
                isinstance(a, dict)
                and a.get("rule_id") == "1007"
                and a.get("event_type") == "active_response_executed"
                for a in alerts
            )
            if resp.status == 200 and found_1007:
                print("[PASS] Test 3: GET /api/alerts recorded Rule 1007 (active_response_executed)")
            else:
                print("[FAIL] Test 3: Rule 1007 not found in GET /api/alerts")
                all_passed = False
        except Exception as exc:
            print(f"[FAIL] Test 3: Error: {exc}")
            all_passed = False

    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
