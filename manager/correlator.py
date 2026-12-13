from collections import Counter
import time


class AlertCorrelator:
    """Detects brute-force and multi-stage incidents per host."""

    def __init__(self):
        self.history: dict[str, list[tuple[float, str]]] = {}
        self.fired_windows: dict[tuple[str, str], float] = {}

    def _ready_to_fire(
        self, agent_name: str, rule_id: str, now: float, window: float
    ) -> bool:
        key = (agent_name, rule_id)
        fired_at = self.fired_windows.get(key)
        if fired_at is not None and now - fired_at < window:
            return False
        self.fired_windows[key] = now
        return True

    def record_and_evaluate(
        self, agent_name: str, rule_id: str, now: float | None = None
    ) -> list[dict]:
        current_time = time.time() if now is None else now
        entries = [
            entry
            for entry in self.history.get(agent_name, [])
            if current_time - 120.0 <= entry[0] <= current_time
        ]
        entries.append((current_time, rule_id))
        self.history[agent_name] = entries

        self.fired_windows = {
            key: fired_at
            for key, fired_at in self.fired_windows.items()
            if current_time - fired_at < 120.0
        }

        triggered: list[dict] = []
        if rule_id == "1003":
            recent = Counter(
                stored_rule_id
                for recorded_at, stored_rule_id in entries
                if current_time - 60.0 <= recorded_at <= current_time
            )
            if recent["1003"] >= 3 and self._ready_to_fire(
                agent_name, "2001", current_time, 60.0
            ):
                triggered.append(
                    {
                        "alert_triggered": True,
                        "rule_id": "2001",
                        "event_type": "correlated_incident",
                        "keyword": "brute_force",
                        "severity": 13,
                        "mitre_id": "T1110",
                        "tactic": "Credential Access",
                        "description": "Correlated Incident: Brute-force threshold exceeded (3+ failed logins within 60s)",
                    }
                )

        if rule_id in {"1004", "1008"} and any(
            stored_rule_id == "1003"
            and current_time - 120.0 <= recorded_at <= current_time
            for recorded_at, stored_rule_id in entries
        ):
            if self._ready_to_fire(agent_name, "2002", current_time, 120.0):
                triggered.append(
                    {
                        "alert_triggered": True,
                        "rule_id": "2002",
                        "event_type": "correlated_incident",
                        "keyword": "kill_chain",
                        "severity": 15,
                        "mitre_id": "T1059.001",
                        "tactic": "Execution",
                        "description": "Correlated Incident: Multi-stage kill chain detected (Credential Access -> Execution)",
                    }
                )

        return triggered
