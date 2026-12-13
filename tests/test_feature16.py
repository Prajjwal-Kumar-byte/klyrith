import json
from pathlib import Path
import sys
import urllib.error
import urllib.request
import uuid


ROOT = Path(__file__).resolve().parent.parent
BASE_URL = "http://127.0.0.1:8000"
API_KEY_PATH = ROOT / "klyrith_api.key"
README_PATH = ROOT / "README.md"


def request_json(method, path, payload=None, headers=None):
    request_headers = {}
    if payload is not None:
        request_headers["Content-Type"] = "application/json"
    if headers:
        request_headers.update(headers)
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    request = urllib.request.Request(
        BASE_URL + path,
        data=data,
        headers=request_headers,
        method=method,
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        body = error.read().decode("utf-8")
        try:
            parsed_body = json.loads(body)
        except json.JSONDecodeError:
            parsed_body = {}
        return error.code, parsed_body


def report(name, passed, detail=""):
    result = "[PASS]" if passed else "[FAIL]"
    print("{} {}{}".format(result, name, ": " + detail if detail else ""))
    return passed


def main():
    all_passed = True

    try:
        try:
            key = API_KEY_PATH.read_text(encoding="utf-8").strip() if API_KEY_PATH.is_file() else ""
            status, body = request_json("GET", "/api/auth/status")
            passed = bool(key) and status == 200 and body.get("key_configured") is True
            all_passed &= report("Test 1: local API key and auth status", passed)
        except Exception as error:
            all_passed &= report("Test 1: local API key and auth status", False, str(error))

        try:
            config_status, config_body = request_json(
                "POST", "/api/auth/config", {"require_auth": True}
            )
            event_status, event_body = request_json(
                "POST",
                "/api/events",
                {
                    "agent_name": "feature16-unauthorized-{}".format(uuid.uuid4()),
                    "event_type": "auth_probe",
                    "message": "Missing API key should be rejected",
                },
            )
            passed = (
                config_status == 200
                and config_body.get("require_auth") is True
                and event_status == 401
                and event_body.get("error")
                == "Unauthorized: invalid or missing X-Klyrith-Key"
            )
            all_passed &= report("Test 2: reject event without API key", passed)
        except Exception as error:
            all_passed &= report("Test 2: reject event without API key", False, str(error))

        try:
            key = API_KEY_PATH.read_text(encoding="utf-8").strip() if API_KEY_PATH.is_file() else ""
            status, body = request_json(
                "POST",
                "/api/events",
                {
                    "agent_name": "feature16-authorized-{}".format(uuid.uuid4()),
                    "event_type": "auth_probe",
                    "message": "Valid API key should be accepted",
                },
                headers={"X-Klyrith-Key": key} if key else None,
            )
            passed = bool(key) and status in (200, 201) and not body.get("error")
            all_passed &= report("Test 3: accept event with API key", passed)
        except Exception as error:
            all_passed &= report("Test 3: accept event with API key", False, str(error))

        try:
            readme = README_PATH.read_text(encoding="utf-8")
            required_terms = ("MITRE", "correlator.py", "win_event_agent.py", "notifier.py")
            missing_terms = [term for term in required_terms if term not in readme]
            passed = README_PATH.is_file() and not missing_terms
            detail = "missing: {}".format(", ".join(missing_terms)) if missing_terms else ""
            all_passed &= report("Test 4: v2.0 README coverage", passed, detail)
        except Exception as error:
            all_passed &= report("Test 4: v2.0 README coverage", False, str(error))
    finally:
        try:
            status, body = request_json(
                "POST", "/api/auth/config", {"require_auth": False}
            )
            cleanup_passed = status == 200 and body.get("require_auth") is False
            all_passed &= report("Cleanup: disable API-key enforcement", cleanup_passed)
        except Exception as error:
            all_passed &= report("Cleanup: disable API-key enforcement", False, str(error))

    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
