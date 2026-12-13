import json
import os
import socket
import subprocess
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET


EVENT_TYPE_BY_ID = {
    "4625": "failed_login",
    "4672": "win_privilege_assigned",
    "4720": "win_user_created",
    "4624": "win_logon_success",
}


def _auth_headers() -> dict[str, str]:
    headers = {"Content-Type": "application/json"}
    api_key = os.environ.get("KLYRITH_API_KEY", "").strip()
    if not api_key:
        project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        key_path = os.path.join(project_root, "klyrith_api.key")
        if os.path.isfile(key_path):
            with open(key_path, "r", encoding="utf-8") as key_file:
                api_key = key_file.read().strip()
    if api_key:
        headers["X-Klyrith-Key"] = api_key
    return headers


class WindowsEventAgent:
    """Collects selected Windows Security events and forwards them to Klyrith."""

    def __init__(
        self,
        manager_url: str = "http://127.0.0.1:8000/api/events",
        heartbeat_url: str = "http://127.0.0.1:8000/api/agents/heartbeat",
        agent_name=None,
        channel: str = "Security",
        poll_interval: float = 4.0,
    ):
        self.manager_url = manager_url
        self.heartbeat_url = heartbeat_url
        self.agent_name = socket.gethostname() if agent_name is None else agent_name
        self.channel = channel
        self.poll_interval = poll_interval
        self.seen_record_ids: set[str] = set()
        self.seed_baseline()

    def parse_events_xml(self, xml_text: str) -> list[dict]:
        xml_content = xml_text.strip()
        if xml_content.startswith("<?xml"):
            declaration_end = xml_content.find("?>")
            if declaration_end != -1:
                xml_content = xml_content[declaration_end + 2 :]
        try:
            root = ET.fromstring(f"<Events>{xml_content}</Events>")
        except ET.ParseError:
            return []

        parsed_events = []
        for event in root.iter():
            if event.tag.rsplit("}", 1)[-1] != "Event":
                continue

            values = {}
            for element in event.iter():
                tag = element.tag.rsplit("}", 1)[-1]
                if tag in {"EventRecordID", "EventID", "Computer"}:
                    values.setdefault(tag, (element.text or "").strip())
                elif tag == "Provider":
                    values["Provider"] = element.attrib.get("Name", "")

            parsed_events.append(
                {
                    "record_id": values.get("EventRecordID", ""),
                    "event_id": values.get("EventID", ""),
                    "provider": values.get("Provider", ""),
                    "computer": values.get("Computer", ""),
                }
            )
        return parsed_events

    def query_windows_log(self, max_events: int = 15) -> list[dict]:
        if os.name != "nt":
            return []

        channels = [self.channel]
        if self.channel != "Application":
            channels.append("Application")

        for channel in channels:
            try:
                result = subprocess.run(
                    [
                        "wevtutil",
                        "qe",
                        channel,
                        f"/c:{max_events}",
                        "/rd:true",
                        "/f:xml",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
            except (OSError, subprocess.SubprocessError):
                continue
            if result.returncode == 0:
                return self.parse_events_xml(result.stdout)
        return []

    def seed_baseline(self) -> None:
        for event in self.query_windows_log():
            record_id = event.get("record_id")
            if record_id is not None:
                self.seen_record_ids.add(str(record_id))

    def send_heartbeat(self) -> None:
        payload = {
            "agent_name": self.agent_name,
            "os_platform": "Windows",
            "agent_type": "win_event",
        }
        request = urllib.request.Request(
            self.heartbeat_url,
            data=json.dumps(payload).encode("utf-8"),
            headers=_auth_headers(),
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=5):
                pass
        except (urllib.error.URLError, TimeoutError, OSError):
            pass

    def send_event(self, event_type: str, message: str) -> dict:
        payload = {
            "agent_name": self.agent_name,
            "event_type": event_type,
            "message": message,
        }
        request = urllib.request.Request(
            self.manager_url,
            data=json.dumps(payload).encode("utf-8"),
            headers=_auth_headers(),
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=5) as response:
            return json.loads(response.read().decode("utf-8"))

    def check_once(self, events: list[dict] | None = None) -> list[dict]:
        current_events = self.query_windows_log() if events is None else events
        responses = []

        for event in current_events:
            record_id = str(event.get("record_id", ""))
            if record_id in self.seen_record_ids:
                continue
            self.seen_record_ids.add(record_id)

            event_id = str(event.get("event_id", ""))
            event_type = EVENT_TYPE_BY_ID.get(event_id)
            if event_type is None:
                continue

            if event_id == "4625":
                message = "Invalid password"
            else:
                message = f"Windows Security Event {event_id}"
            provider = event.get("provider")
            computer = event.get("computer")
            if provider:
                message += f" from {provider}"
            if computer:
                message += f" on {computer}"

            responses.append(self.send_event(event_type, message))

        if not responses:
            self.send_heartbeat()
        return responses

    def run_forever(self) -> None:
        print(
            f"[KLYRITH WIN-EVENT AGENT] Monitoring Windows Event Logs on {self.agent_name}...",
            flush=True,
        )
        try:
            while True:
                self.check_once()
                time.sleep(self.poll_interval)
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    WindowsEventAgent().run_forever()
