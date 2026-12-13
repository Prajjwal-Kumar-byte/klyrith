from datetime import datetime, timezone
import json
import os
import threading
import urllib.error
import urllib.request


class WebhookNotifier:
    """Dispatches qualifying alerts to configured JSON webhooks."""

    def __init__(self, config_path: str = "webhook_config.json"):
        self.config_path = config_path
        self.webhook_urls: list[str] = []
        self.min_severity: int = 13
        self.delivery_log: list[dict] = []
        self._lock = threading.Lock()

        if os.path.exists(self.config_path):
            with open(self.config_path, "r", encoding="utf-8") as config_file:
                config = json.load(config_file)
            if not isinstance(config, dict):
                raise ValueError("Webhook configuration must be a JSON object")

            webhook_urls = config.get("webhook_urls", [])
            min_severity = config.get("min_severity", 13)
            if not isinstance(webhook_urls, list) or any(
                not isinstance(url, str) for url in webhook_urls
            ):
                raise ValueError("webhook_urls must be a list of strings")
            if (
                isinstance(min_severity, bool)
                or not isinstance(min_severity, int)
                or not 1 <= min_severity <= 15
            ):
                raise ValueError("min_severity must be an integer from 1 to 15")
            self.webhook_urls = [url.strip() for url in webhook_urls if url.strip()]
            self.min_severity = min_severity

    def configure(self, webhook_urls: list[str], min_severity: int = 13) -> dict:
        if not isinstance(webhook_urls, list) or any(
            not isinstance(url, str) for url in webhook_urls
        ):
            raise ValueError("webhook_urls must be a list of strings")
        if (
            isinstance(min_severity, bool)
            or not isinstance(min_severity, int)
            or not 1 <= min_severity <= 15
        ):
            raise ValueError("min_severity must be an integer from 1 to 15")

        filtered_urls = [url.strip() for url in webhook_urls if url.strip()]
        config = {
            "webhook_urls": filtered_urls,
            "min_severity": min_severity,
        }
        config_directory = os.path.dirname(self.config_path)
        if config_directory:
            os.makedirs(config_directory, exist_ok=True)
        with self._lock:
            with open(self.config_path, "w", encoding="utf-8") as config_file:
                json.dump(config, config_file, indent=2)
                config_file.write("\n")
            self.webhook_urls = filtered_urls
            self.min_severity = min_severity
        return self.get_config()

    def get_config(self) -> dict:
        with self._lock:
            return {
                "webhook_urls": list(self.webhook_urls),
                "min_severity": self.min_severity,
                "deliveries_count": len(self.delivery_log),
            }

    def build_payload(self, alert: dict) -> dict:
        timestamp = (
            alert.get("timestamp")
            or alert.get("received_at")
            or datetime.now(timezone.utc).isoformat()
        )
        severity = alert.get("severity", 0)
        summary = (
            f"[Klyrith Alert] {alert.get('description', 'Security alert')} "
            f"(Rule {alert.get('rule_id', 'N/A')}, Severity {severity})"
        )
        return {
            "source": "Klyrith SIEM/XDR",
            "text": summary,
            "content": summary,
            "rule_id": alert.get("rule_id", "N/A"),
            "severity": severity,
            "mitre_id": alert.get("mitre_id", "N/A"),
            "tactic": alert.get("tactic", "N/A"),
            "agent_name": alert.get("agent_name", "N/A"),
            "description": alert.get("description", ""),
            "message": alert.get("message", ""),
            "timestamp": timestamp,
        }

    def _record_delivery(
        self,
        url: str,
        alert: dict,
        status_code: int | None,
        success: bool,
    ) -> None:
        delivery = {
            "url": url,
            "rule_id": alert.get("rule_id", "N/A"),
            "severity": alert.get("severity", 0),
            "agent_name": alert.get("agent_name", "N/A"),
            "status_code": status_code,
            "success": success,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        with self._lock:
            self.delivery_log.append(delivery)
            del self.delivery_log[:-50]

    def _send_to_url(self, url: str, alert: dict, payload: dict) -> None:
        request = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        status_code = None
        success = False
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                status_code = response.status
                success = 200 <= status_code < 300
        except urllib.error.HTTPError as error:
            status_code = error.code
        except (urllib.error.URLError, TimeoutError, OSError):
            pass
        self._record_delivery(url, alert, status_code, success)

    def _dispatch_to_urls(
        self,
        urls: list[str],
        alert: dict,
        payload: dict,
    ) -> None:
        for url in urls:
            self._send_to_url(url, alert, payload)

    def dispatch_alert(self, alert: dict, async_send: bool = True) -> int:
        with self._lock:
            webhook_urls = list(self.webhook_urls)
            min_severity = self.min_severity

        if not webhook_urls or int(alert.get("severity", 0)) < min_severity:
            return 0

        payload = self.build_payload(alert)
        if async_send:
            worker = threading.Thread(
                target=self._dispatch_to_urls,
                args=(webhook_urls, alert, payload),
                daemon=True,
            )
            worker.start()
        else:
            self._dispatch_to_urls(webhook_urls, alert, payload)
        return len(webhook_urls)
