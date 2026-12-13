import os
from pathlib import Path
import subprocess
import sys
import time
import urllib.error
import urllib.request

BASE_DIR = Path(__file__).resolve().parent


def wait_for_manager(
    url: str = "http://127.0.0.1:8000/api/health", timeout: float = 10.0
) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1) as resp:
                if resp.status == 200:
                    return True
        except (urllib.error.URLError, TimeoutError, OSError):
            pass
        time.sleep(0.25)
    return False


def main() -> None:
    processes: list[subprocess.Popen] = []

    manager_proc = subprocess.Popen(
        [sys.executable, str(BASE_DIR / "manager" / "server.py")],
        cwd=str(BASE_DIR),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    processes.append(manager_proc)

    if not wait_for_manager():
        manager_proc.terminate()
        try:
            manager_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            manager_proc.kill()
        sys.exit(1)

    fim_proc = subprocess.Popen(
        [sys.executable, str(BASE_DIR / "agent" / "fim_agent.py")],
        cwd=str(BASE_DIR),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    processes.append(fim_proc)

    log_proc = subprocess.Popen(
        [sys.executable, str(BASE_DIR / "agent" / "log_agent.py")],
        cwd=str(BASE_DIR),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    processes.append(log_proc)

    process_proc = subprocess.Popen(
        [sys.executable, str(BASE_DIR / "agent" / "process_agent.py")],
        cwd=str(BASE_DIR),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    processes.append(process_proc)

    win_event_proc = subprocess.Popen(
        [sys.executable, str(BASE_DIR / "agent" / "win_event_agent.py")],
        cwd=str(BASE_DIR),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    processes.append(win_event_proc)

    print(
        "[KLYRITH ORCHESTRATOR] All services online! "
        "Dashboard: http://127.0.0.1:8000/ (Press Ctrl+C to stop all services)",
        flush=True,
    )

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        for proc in reversed(processes):
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    if os.name == "nt":
                        subprocess.run(
                            ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            check=False,
                        )
                    else:
                        proc.kill()
        print("[KLYRITH ORCHESTRATOR] All services stopped cleanly.", flush=True)


if __name__ == "__main__":
    main()
