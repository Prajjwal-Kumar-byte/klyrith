import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT_DIR = Path(__file__).resolve().parent.parent


def _is_port_open(host: str = "127.0.0.1", port: int = 8000) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.5)
        return sock.connect_ex((host, port)) == 0


def _terminate_tree(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    else:
        proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def main() -> int:
    all_passed = True

    # Test 1: Verify README.md exists and contains "Klyrith", "run_klyrith.py", and "1005"
    readme_path = ROOT_DIR / "README.md"
    try:
        readme_text = readme_path.read_text(encoding="utf-8")
        if (
            readme_path.is_file()
            and "Klyrith" in readme_text
            and "run_klyrith.py" in readme_text
            and "1005" in readme_text
        ):
            print("[PASS] Test 1: README.md exists and contains Klyrith, run_klyrith.py, and 1005")
        else:
            print("[FAIL] Test 1: README.md missing expected content")
            all_passed = False
    except Exception as exc:
        print(f"[FAIL] Test 1: Error reading README.md: {exc}")
        all_passed = False

    # Ensure port 8000 is free before launching run_klyrith.py
    if _is_port_open():
        print("[FAIL] Test 2: Port 8000 is already in use before launching run_klyrith.py")
        return 1

    proc = subprocess.Popen(
        [sys.executable, str(ROOT_DIR / "run_klyrith.py")],
        cwd=str(ROOT_DIR),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    try:
        # Test 2: Wait up to 8s for GET /api/health to return 200 with "status": "ok"
        healthy = False
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            try:
                with urllib.request.urlopen("http://127.0.0.1:8000/api/health", timeout=1) as resp:
                    if resp.status == 200:
                        data = json.loads(resp.read().decode("utf-8"))
                        if data.get("status") == "ok":
                            healthy = True
                            break
            except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError):
                pass
            time.sleep(0.25)

        if healthy:
            print("[PASS] Test 2: run_klyrith.py brought Manager online (GET /api/health -> 200 ok)")
        else:
            print("[FAIL] Test 2: Manager did not become healthy within 8 seconds")
            all_passed = False

        # Test 3: Verify GET / returns HTTP 200 while orchestrated
        try:
            with urllib.request.urlopen("http://127.0.0.1:8000/", timeout=3) as resp:
                if resp.status == 200:
                    print("[PASS] Test 3: GET / returned HTTP 200 while orchestrated by run_klyrith.py")
                else:
                    print(f"[FAIL] Test 3: Expected HTTP 200 on GET /, got {resp.status}")
                    all_passed = False
        except Exception as exc:
            print(f"[FAIL] Test 3: Request error on GET /: {exc}")
            all_passed = False

    finally:
        # Test 4: Terminate run_klyrith.py cleanly and confirm no orphan processes on port 8000
        _terminate_tree(proc)

    time.sleep(0.5)
    if proc.poll() is not None and not _is_port_open():
        print("[PASS] Test 4: run_klyrith.py terminated cleanly with no orphan processes")
    else:
        print("[FAIL] Test 4: run_klyrith.py or child process still active after termination")
        all_passed = False

    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
