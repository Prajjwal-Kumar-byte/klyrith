import json
from pathlib import Path
import socket
import time
import urllib.error
import urllib.request


class LogCollectorAgent:
    """Log tailing agent that classifies appended log lines and forwards them to Klyrith Manager."""

    def __init__(
        self,
        log_path=None,
        manager_url: str = "http://127.0.0.1:8000/api/events",
        agent_name=None,
        poll_interval: float = 1.0,
    ):
        if log_path is None:
            self.log_path = (
                Path(__file__).resolve().parent.parent / "monitored_zone" / "auth.log"
            )
        else:
            self.log_path = Path(log_path)

        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.log_path.touch(exist_ok=True)
        self.manager_url = manager_url
        self.agent_name = socket.gethostname() if agent_name is None else agent_name
        self.poll_interval = poll_interval
        self.offset = self.log_path.stat().st_size

    def classify_line(self, line: str) -> str:
        lower = line.lower()
        if "invalid password" in lower or "failed password" in lower:
            return "failed_login"
        if "powershell -enc" in lower:
            return "process_started"
        return "log_entry"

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
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def check_once(self) -> list[dict]:
        current_size = self.log_path.stat().st_size
        if current_size < self.offset:
            self.offset = 0
        if current_size == self.offset:
            return []

        responses: list[dict] = []
        with self.log_path.open("r", encoding="utf-8") as f:
            f.seek(self.offset)
            new_lines = f.readlines()
            self.offset = f.tell()

        for line in new_lines:
            clean_line = line.strip()
            if not clean_line:
                continue
            event_type = self.classify_line(clean_line)
            resp = self.send_event(event_type, clean_line)
            responses.append(resp)

        return responses

    def run_forever(self) -> None:
        print(
            f"[KLYRITH LOG AGENT] Tailing {self.log_path} as {self.agent_name}...",
            flush=True,
        )
        try:
            while True:
                self.check_once()
                time.sleep(self.poll_interval)
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    LogCollectorAgent().run_forever()
