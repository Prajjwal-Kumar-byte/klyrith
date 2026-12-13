import csv
import io
import json
import os
import socket
import subprocess
import time
import urllib.error
import urllib.request

SUSPICIOUS_PROCS = {"nc.exe", "ncat.exe", "mimikatz.exe", "psexec.exe"}
SUSPICIOUS_PORTS = {"4444", "1337", "31337", "5555"}


class ProcessPortAgent:
    """Monitors running processes and listening TCP ports for suspicious activity."""

    def __init__(
        self,
        manager_url: str = "http://127.0.0.1:8000/api/events",
        agent_name=None,
        poll_interval: float = 3.0,
    ):
        self.manager_url = manager_url
        self.agent_name = socket.gethostname() if agent_name is None else agent_name
        self.poll_interval = poll_interval
        self.known_pids = {pid for _, pid in self.scan_processes()}
        self.known_ports = set(self.scan_ports())

    def parse_tasklist_csv(self, csv_text: str) -> list[tuple[str, str]]:
        processes: list[tuple[str, str]] = []
        for row in csv.reader(io.StringIO(csv_text)):
            if len(row) >= 2:
                image_name = row[0].strip()
                pid = row[1].strip()
                if image_name and pid:
                    processes.append((image_name, pid))
        return processes

    def scan_processes(self) -> list[tuple[str, str]]:
        if os.name != "nt":
            return []
        output = subprocess.check_output(
            ["tasklist", "/FO", "CSV", "/NH"],
            text=True,
            stderr=subprocess.DEVNULL,
        )
        return self.parse_tasklist_csv(output)

    def parse_netstat_output(self, netstat_text: str) -> set[str]:
        ports: set[str] = set()
        for line in netstat_text.splitlines():
            if "LISTENING" not in line:
                continue
            parts = line.split()
            if len(parts) < 2:
                continue
            local_addr = parts[1]
            if ":" in local_addr:
                port = local_addr.rsplit(":", 1)[-1].strip()
                if port:
                    ports.add(port)
        return ports

    def scan_ports(self) -> set[str]:
        if os.name != "nt":
            return set()
        output = subprocess.check_output(
            ["netstat", "-ano", "-p", "TCP"],
            text=True,
            stderr=subprocess.DEVNULL,
        )
        return self.parse_netstat_output(output)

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

    def check_once(self, processes=None, ports=None) -> list[dict]:
        current_processes = self.scan_processes() if processes is None else processes
        current_ports = self.scan_ports() if ports is None else ports
        responses: list[dict] = []

        for name, pid in current_processes:
            if pid not in self.known_pids and name.lower() in SUSPICIOUS_PROCS:
                resp = self.send_event(
                    "process_started",
                    f"Suspicious process launched: {name} (PID {pid})",
                )
                responses.append(resp)

        self.known_pids = {pid for _, pid in current_processes}

        for port in sorted(current_ports):
            if port not in self.known_ports and port in SUSPICIOUS_PORTS:
                resp = self.send_event(
                    "port_opened",
                    f"Suspicious TCP listener detected on 0.0.0.0:{port}",
                )
                responses.append(resp)

        self.known_ports = set(current_ports)
        return responses

    def run_forever(self) -> None:
        print(
            f"[KLYRITH PROCESS AGENT] Monitoring processes and TCP ports on {self.agent_name}...",
            flush=True,
        )
        try:
            while True:
                self.check_once()
                time.sleep(self.poll_interval)
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    ProcessPortAgent().run_forever()
