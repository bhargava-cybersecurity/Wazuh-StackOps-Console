import tempfile
import unittest
from pathlib import Path

from app.config import Settings
from app.database import connect, initialize
from app.wazuh import ingest_alerts, normalize_alert


def test_settings(database_path: str) -> Settings:
    return Settings(
        api_key="x" * 32,
        database_path=database_path,
        indexer_url="",
        indexer_username="",
        indexer_password="",
        indexer_verify_tls=True,
        alert_index="wazuh-alerts-*",
        alert_lookback_minutes=60,
        poll_interval_seconds=30,
        wazuh_api_url="",
        wazuh_api_username="",
        wazuh_api_password="",
        wazuh_api_verify_tls=True,
        allowed_commands=frozenset({"firewall-drop"}),
    )


class WazuhAlertTests(unittest.TestCase):
    def test_normalizes_wazuh_alert_fields(self):
        alert = normalize_alert(
            "indexer-doc-1",
            {
                "@timestamp": "2026-12-17T08:00:00Z",
                "rule": {"id": "5710", "level": 12, "description": "SSH authentication failure"},
                "agent": {"id": "004", "name": "edge-01"},
                "location": "journald",
            },
        )

        self.assertEqual(alert["id"], "indexer-doc-1")
        self.assertEqual(alert["rule_id"], "5710")
        self.assertEqual(alert["level"], 12)
        self.assertEqual(alert["agent_name"], "edge-01")
        self.assertEqual(alert["location"], "journald")

    def test_ingestion_deduplicates_and_queues_matching_playbook_for_approval(self):
        with tempfile.TemporaryDirectory() as directory:
            settings = test_settings(str(Path(directory) / "stackops.sqlite"))
            initialize(settings)
            with connect(settings) as db:
                db.execute(
                    """
                    INSERT INTO playbooks
                        (name, description, command, trigger_rule_id, enabled, created_at, updated_at)
                    VALUES ('Block SSH source', '', 'firewall-drop', '5710', 1, 'now', 'now')
                    """
                )
            document = {
                "_id": "indexer-doc-1",
                "_index": "wazuh-alerts-4.x-2026.12.17",
                "_source": {
                    "@timestamp": "2026-12-17T08:00:00Z",
                    "rule": {"id": "5710", "level": 12, "description": "SSH authentication failure"},
                    "agent": {"id": "004", "name": "edge-01"},
                },
            }

            self.assertEqual(ingest_alerts(settings, [document]), 1)
            self.assertEqual(ingest_alerts(settings, [document]), 0)
            with connect(settings) as db:
                executions = db.execute(
                    "SELECT status, playbook_name, command FROM executions"
                ).fetchall()
                alert_count = db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
                db.execute("UPDATE playbooks SET name = 'Edited', command = 'changed-command'")
                saved_command = db.execute(
                    "SELECT playbook_name, command FROM executions"
                ).fetchone()

            self.assertEqual(alert_count, 1)
            self.assertEqual([row["status"] for row in executions], ["pending_approval"])
            self.assertEqual(executions[0]["playbook_name"], "Block SSH source")
            self.assertEqual(executions[0]["command"], "firewall-drop")
            self.assertEqual(saved_command["playbook_name"], "Block SSH source")
            self.assertEqual(saved_command["command"], "firewall-drop")


if __name__ == "__main__":
    unittest.main()
