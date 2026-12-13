from pathlib import Path
import sqlite3


class KlyrithDatabase:
    """SQLite persistence layer for Klyrith events and alerts."""

    def __init__(self, db_path=None):
        if db_path is None:
            self.db_path = Path(__file__).resolve().parent.parent / "klyrith.db"
        else:
            self.db_path = Path(db_path)

        self._init_tables()

    def _get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_tables(self) -> None:
        conn = self._get_connection()
        try:
            with conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS events (
                        event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        agent_name TEXT NOT NULL,
                        event_type TEXT NOT NULL,
                        message TEXT NOT NULL,
                        received_at TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS alerts (
                        alert_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        event_id INTEGER NOT NULL,
                        rule_id TEXT NOT NULL,
                        severity INTEGER NOT NULL,
                        description TEXT NOT NULL,
                        agent_name TEXT NOT NULL,
                        event_type TEXT NOT NULL,
                        message TEXT NOT NULL,
                        received_at TEXT NOT NULL
                    )
                    """
                )
        finally:
            conn.close()

    def insert_event(
        self, agent_name: str, event_type: str, message: str, received_at: str
    ) -> dict:
        conn = self._get_connection()
        try:
            with conn:
                cursor = conn.execute(
                    """
                    INSERT INTO events (agent_name, event_type, message, received_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (agent_name, event_type, message, received_at),
                )
                event_id = cursor.lastrowid
            return {
                "event_id": event_id,
                "agent_name": agent_name,
                "event_type": event_type,
                "message": message,
                "received_at": received_at,
            }
        finally:
            conn.close()

    def insert_alert(self, event_id: int, alert_data: dict) -> dict:
        conn = self._get_connection()
        try:
            with conn:
                cursor = conn.execute(
                    """
                    INSERT INTO alerts (
                        event_id,
                        rule_id,
                        severity,
                        description,
                        agent_name,
                        event_type,
                        message,
                        received_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        event_id,
                        alert_data["rule_id"],
                        alert_data["severity"],
                        alert_data["description"],
                        alert_data["agent_name"],
                        alert_data["event_type"],
                        alert_data["message"],
                        alert_data["received_at"],
                    ),
                )
                alert_id = cursor.lastrowid
            return {
                "alert_id": alert_id,
                "event_id": event_id,
                "alert_triggered": True,
                "rule_id": alert_data["rule_id"],
                "severity": alert_data["severity"],
                "description": alert_data["description"],
                "agent_name": alert_data["agent_name"],
                "event_type": alert_data["event_type"],
                "message": alert_data["message"],
                "received_at": alert_data["received_at"],
            }
        finally:
            conn.close()

    def get_all_events(self) -> list[dict]:
        conn = self._get_connection()
        try:
            rows = conn.execute(
                "SELECT * FROM events ORDER BY event_id ASC"
            ).fetchall()
            return [dict(row) for row in rows]
        finally:
            conn.close()

    def get_all_alerts(self) -> list[dict]:
        conn = self._get_connection()
        try:
            rows = conn.execute(
                "SELECT * FROM alerts ORDER BY alert_id ASC"
            ).fetchall()
            return [dict(row) for row in rows]
        finally:
            conn.close()

    def get_counts(self) -> dict:
        conn = self._get_connection()
        try:
            events_count = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            alerts_count = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
            return {
                "events_count": events_count,
                "alerts_count": alerts_count,
            }
        finally:
            conn.close()
