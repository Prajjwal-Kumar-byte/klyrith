import json
from pathlib import Path


class RuleEngine:
    """Evaluates incoming events against JSON-defined security detection rules."""

    def __init__(self, rules_path=None):
        if rules_path is None:
            rules_path = Path(__file__).parent / "rules.json"
        else:
            rules_path = Path(rules_path)

        with rules_path.open("r", encoding="utf-8") as f:
            data = json.load(f)

        self.rules = data.get("rules", [])

    def evaluate(self, event: dict) -> dict | None:
        event_type = event.get("event_type")
        message = event.get("message", "")
        message_lower = message.lower() if isinstance(message, str) else ""

        for rule in self.rules:
            if rule["event_type"] == event_type and (
                rule["keyword"] == "" or rule["keyword"].lower() in message_lower
            ):
                return {
                    "alert_triggered": True,
                    "rule_id": rule["rule_id"],
                    "severity": rule["severity"],
                    "description": rule["description"],
                    "agent_name": event["agent_name"],
                    "event_type": event["event_type"],
                    "message": event["message"],
                    "received_at": event["received_at"],
                }

        return None
