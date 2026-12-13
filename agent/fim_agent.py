import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import time
import urllib.error
import urllib.request


def _auth_headers() -> dict[str, str]:
    headers = {"Content-Type": "application/json"}
    api_key = os.environ.get("KLYRITH_API_KEY", "").strip()
    if not api_key:
        key_path = Path(__file__).resolve().parent.parent / "klyrith_api.key"
        if key_path.is_file():
            api_key = key_path.read_text(encoding="utf-8").strip()
    if api_key:
        headers["X-Klyrith-Key"] = api_key
    return headers


class FIMAgent:
    """File Integrity Monitoring (FIM) agent that reports filesystem changes to Klyrith Manager."""

    def __init__(
        self,
        watch_dir=None,
        manager_url: str = "http://127.0.0.1:8000/api/events",
        agent_name=None,
        poll_interval: float = 2.0,
        quarantine_dir=None,
    ):
        if watch_dir is None:
            self.watch_dir = Path(__file__).resolve().parent.parent / "monitored_zone"
        else:
            self.watch_dir = Path(watch_dir)

        if quarantine_dir is None:
            self.quarantine_dir = Path(__file__).resolve().parent.parent / "quarantine"
        else:
            self.quarantine_dir = Path(quarantine_dir)

        self.watch_dir.mkdir(parents=True, exist_ok=True)
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        self.manager_url = manager_url
        self.agent_name = socket.gethostname() if agent_name is None else agent_name
        self.poll_interval = poll_interval
        self.baseline = self.scan_directory()

    def compute_sha256(self, file_path: Path) -> str:
        digest = hashlib.sha256()
        with file_path.open("rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                digest.update(chunk)
        return digest.hexdigest()

    def scan_directory(self) -> dict[str, str]:
        state: dict[str, str] = {}
        for item in sorted(self.watch_dir.rglob("*")):
            if not item.is_file():
                continue
            rel_parts = item.relative_to(self.watch_dir).parts
            if any(part.startswith(".") for part in rel_parts):
                continue
            rel_path = item.relative_to(self.watch_dir).as_posix()
            state[rel_path] = self.compute_sha256(item)
        return state

    def send_event(self, event_type: str, message: str) -> dict:
        payload = {
            "agent_name": self.agent_name,
            "event_type": event_type,
            "message": message,
        }
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            self.manager_url,
            data=data,
            headers=_auth_headers(),
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def send_heartbeat(self) -> None:
        payload = {
            "agent_name": self.agent_name,
            "os_platform": os.name,
            "agent_type": "fim",
        }
        data = json.dumps(payload).encode("utf-8")
        heartbeat_url = self.manager_url.rsplit("/", 1)[0] + "/agents/heartbeat"
        req = urllib.request.Request(
            heartbeat_url,
            data=data,
            headers=_auth_headers(),
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=5):
                pass
        except (urllib.error.URLError, TimeoutError, OSError):
            pass

    def quarantine_file(self, rel_path: str) -> bool:
        src = self.watch_dir / rel_path
        if src.exists() and src.is_file():
            dest = self.quarantine_dir / f"{int(time.time())}_{src.name}"
            shutil.move(str(src), str(dest))
            self.baseline.pop(rel_path, None)
            self.send_event("active_response_executed", f"Quarantined file: {rel_path}")
            return True
        return False

    def check_once(self) -> list[dict]:
        current_state = self.scan_directory()
        responses: list[dict] = []
        to_quarantine: list[str] = []

        for path in sorted(current_state):
            if path not in self.baseline:
                resp = self.send_event(
                    "file_created",
                    f"Created file: {path} (sha256={current_state[path][:12]})",
                )
                responses.append(resp)
                if resp.get("action") == "quarantine":
                    to_quarantine.append(path)
            elif current_state[path] != self.baseline[path]:
                resp = self.send_event(
                    "file_modified",
                    f"Modified file: {path} (new_sha256={current_state[path][:12]})",
                )
                responses.append(resp)
                if resp.get("action") == "quarantine":
                    to_quarantine.append(path)

        for path in sorted(self.baseline):
            if path not in current_state:
                resp = self.send_event(
                    "file_deleted",
                    f"Deleted file: {path}",
                )
                responses.append(resp)

        self.baseline = current_state
        for path in to_quarantine:
            self.quarantine_file(path)

        if not responses:
            self.send_heartbeat()

        return responses

    def run_forever(self) -> None:
        self.send_heartbeat()
        print(
            f"[KLYRITH FIM AGENT] Watching {self.watch_dir} as {self.agent_name}...",
            flush=True,
        )
        try:
            while True:
                self.check_once()
                time.sleep(self.poll_interval)
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    FIMAgent().run_forever()
