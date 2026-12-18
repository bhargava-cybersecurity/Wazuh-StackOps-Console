import tempfile
import unittest
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from app import main
from app.config import Settings
from app.database import connect, initialize
from app.wazuh import fetch_vulnerabilities, ingest_alerts, normalize_alert


def test_settings(database_path: str, *, demo_data: bool = False) -> Settings:
    return Settings(
        database_path=database_path,
        indexer_url="",
        indexer_username="",
        indexer_password="",
        indexer_verify_tls=True,
        indexer_ca_bundle="",
        alert_index="wazuh-alerts-*",
        vulnerability_index="wazuh-states-vulnerabilities-*",
        alert_lookback_minutes=60,
        poll_interval_seconds=30,
        wazuh_api_url="",
        wazuh_api_username="",
        wazuh_api_password="",
        wazuh_api_verify_tls=True,
        allowed_commands=frozenset({"firewall-drop"}),
        demo_data=demo_data,
    )


@contextmanager
def api_client(settings: Settings):
    original_settings = main.settings
    main.settings = settings
    main.app.dependency_overrides[main.get_settings] = lambda: settings
    try:
        with TestClient(main.app) as client:
            yield client
    finally:
        main.app.dependency_overrides.pop(main.get_settings, None)
        main.settings = original_settings


def create_admin(client: TestClient, username: str = "operator") -> dict[str, str]:
    response = client.post(
        "/api/auth/setup",
        json={"username": username, "password": "test-password-long-enough"},
    )
    if response.status_code != 201:
        raise AssertionError(f"Could not create test administrator: {response.text}")
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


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


class AuthenticationApiTests(unittest.TestCase):
    def test_initial_setup_is_one_time_and_logout_revokes_the_session(self):
        with tempfile.TemporaryDirectory() as directory:
            settings = test_settings(str(Path(directory) / "stackops.sqlite"))
            with api_client(settings) as client:
                self.assertEqual(client.get("/api/auth/status").json(), {"setup_required": True})
                self.assertEqual(client.get("/api/alerts").status_code, 401)

                headers = create_admin(client, "RootOperator")
                self.assertEqual(client.get("/api/auth/status").json(), {"setup_required": False})
                self.assertEqual(client.get("/api/auth/me", headers=headers).json()["role"], "admin")
                self.assertEqual(
                    client.post(
                        "/api/auth/setup",
                        json={"username": "second-admin", "password": "another-long-password"},
                    ).status_code,
                    409,
                )
                self.assertEqual(
                    client.post(
                        "/api/auth/login",
                        json={"username": "rootoperator", "password": "test-password-long-enough"},
                    ).status_code,
                    200,
                )
                self.assertEqual(client.post("/api/auth/logout", headers=headers).status_code, 204)
                self.assertEqual(client.get("/api/alerts", headers=headers).status_code, 401)

    def test_viewers_are_read_only_and_admin_can_disable_accounts(self):
        with tempfile.TemporaryDirectory() as directory:
            settings = test_settings(str(Path(directory) / "stackops.sqlite"))
            with api_client(settings) as client:
                admin_headers = create_admin(client)
                created = client.post(
                    "/api/users",
                    headers=admin_headers,
                    json={
                        "username": "readonly",
                        "password": "viewer-password-long",
                        "role": "viewer",
                    },
                )
                self.assertEqual(created.status_code, 201)
                user_id = created.json()["id"]
                login = client.post(
                    "/api/auth/login",
                    json={"username": "READONLY", "password": "viewer-password-long"},
                )
                viewer_headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

                self.assertEqual(client.get("/api/alerts", headers=viewer_headers).status_code, 200)
                self.assertEqual(
                    client.post(
                        "/api/cases",
                        headers=viewer_headers,
                        json={"title": "Should not be created"},
                    ).status_code,
                    403,
                )
                self.assertEqual(client.get("/api/users", headers=viewer_headers).status_code, 403)
                promoted = client.patch(
                    f"/api/users/{user_id}",
                    headers=admin_headers,
                    json={"role": "analyst"},
                )
                self.assertEqual(promoted.status_code, 200)
                self.assertEqual(promoted.json()["role"], "analyst")
                self.assertEqual(
                    client.post(
                        "/api/cases",
                        headers=viewer_headers,
                        json={"title": "Allowed after role update"},
                    ).status_code,
                    201,
                )
                self.assertEqual(
                    client.patch(
                        f"/api/users/{user_id}",
                        headers=admin_headers,
                        json={"is_active": False},
                    ).status_code,
                    200,
                )
                self.assertEqual(client.get("/api/alerts", headers=viewer_headers).status_code, 401)


class CaseNoteApiTests(unittest.TestCase):
    def test_case_detail_returns_timestamped_analyst_notes_in_order(self):
        with tempfile.TemporaryDirectory() as directory:
            settings = test_settings(str(Path(directory) / "stackops.sqlite"))
            with api_client(settings) as client:
                headers = create_admin(client)
                created_case = client.post(
                    "/api/cases",
                    headers=headers,
                    json={"title": "Credential investigation", "description": "Initial summary"},
                )
                self.assertEqual(created_case.status_code, 201)
                case_id = created_case.json()["id"]

                first_note = client.post(
                    f"/api/cases/{case_id}/notes",
                    headers=headers,
                    json={"author": "Untrusted Name", "body": " Reviewed authentication events. "},
                )
                second_note = client.post(
                    f"/api/cases/{case_id}/notes",
                    headers=headers,
                    json={"body": "Confirmed repeated failures."},
                )
                self.assertEqual(first_note.status_code, 201)
                self.assertEqual(second_note.status_code, 201)
                self.assertEqual(first_note.json()["author"], "operator")
                self.assertEqual(first_note.json()["body"], "Reviewed authentication events.")
                self.assertTrue(first_note.json()["created_at"])

                detail = client.get(f"/api/cases/{case_id}", headers=headers)
                self.assertEqual(detail.status_code, 200)
                self.assertEqual(
                    [note["author"] for note in detail.json()["notes"]],
                    ["operator", "operator"],
                )
                listed_case = client.get("/api/cases", headers=headers).json()[0]
                self.assertEqual(listed_case["notes_count"], 2)

                empty_note = client.post(
                    f"/api/cases/{case_id}/notes",
                    headers=headers,
                    json={"body": "   "},
                )
                missing_case = client.post(
                    "/api/cases/999/notes",
                    headers=headers,
                    json={"body": "A note"},
                )
                self.assertEqual(empty_note.status_code, 422)
                self.assertEqual(missing_case.status_code, 404)


class VulnerabilityApiTests(unittest.TestCase):
    def test_demo_records_are_labeled_and_available_when_indexer_is_down(self):
        with tempfile.TemporaryDirectory() as directory:
            settings = test_settings(str(Path(directory) / "stackops.sqlite"), demo_data=True)
            with api_client(settings) as client:
                headers = create_admin(client)
                with patch.object(
                    main,
                    "fetch_vulnerabilities",
                    new=AsyncMock(side_effect=RuntimeError("Indexer is offline")),
                ):
                    inventory = client.get("/api/vulnerabilities", headers=headers)
                alerts = client.get("/api/alerts", headers=headers)

            self.assertEqual(inventory.status_code, 200)
            payload = inventory.json()
            self.assertEqual(payload["source_status"], "unavailable")
            self.assertIn("Indexer is offline", payload["source_error"])
            self.assertEqual(len(payload["items"]), 2)
            self.assertTrue(all(item["demo"] for item in payload["items"]))
            self.assertTrue(all(not item["active"] for item in payload["items"]))
            self.assertEqual(len(alerts.json()), 2)
            self.assertTrue(all(alert["raw"]["demo"] for alert in alerts.json()))

    def test_successful_inventory_sync_marks_missing_real_findings_inactive(self):
        with tempfile.TemporaryDirectory() as directory:
            settings = test_settings(str(Path(directory) / "stackops.sqlite"), demo_data=True)
            with api_client(settings) as client:
                headers = create_admin(client)
                with connect(settings) as db:
                    db.execute(
                        """
                        INSERT INTO vulnerability_findings
                            (finding_id, finding_json, is_active, is_demo, last_seen_at)
                        VALUES (?, ?, 1, 0, 'yesterday')
                        """,
                        ("a" * 64, '{"finding_id":"' + ("a" * 64) + '","demo":false}',),
                    )
                with patch.object(main, "fetch_vulnerabilities", new=AsyncMock(return_value=[])):
                    inventory = client.get(
                        "/api/vulnerabilities",
                        headers=headers,
                    )
                closed = client.post(
                    f"/api/vulnerabilities/{'a' * 64}/status",
                    headers=headers,
                    json={"status": "resolved", "author": "Untrusted Name", "note": "Patch verified."},
                )

            self.assertEqual(inventory.status_code, 200)
            self.assertEqual(inventory.json()["source_status"], "connected")
            real_finding = next(
                item for item in inventory.json()["items"] if item["finding_id"] == "a" * 64
            )
            self.assertFalse(real_finding["active"])
            self.assertEqual(closed.status_code, 200)
            self.assertEqual(closed.json()["status"], "resolved")
            self.assertEqual(closed.json()["last_author"], "operator")


class WazuhVulnerabilityFetchTests(unittest.IsolatedAsyncioTestCase):
    async def test_scroll_context_is_cleared_without_failing_the_inventory_fetch(self):
        class FakeResponse:
            def raise_for_status(self):
                pass

            def json(self):
                return {"_scroll_id": "scroll-1", "hits": {"hits": []}}

        class FakeClient:
            deleted_scroll = False

            async def __aenter__(self):
                return self

            async def __aexit__(self, *_):
                return None

            async def post(self, *_args, **_kwargs):
                return FakeResponse()

            async def request(self, method, url, **_kwargs):
                self.deleted_scroll = method == "DELETE" and url.endswith("/_search/scroll")
                return FakeResponse()

        with tempfile.TemporaryDirectory() as directory:
            settings = replace(
                test_settings(str(Path(directory) / "stackops.sqlite")),
                indexer_url="https://indexer.example",
                indexer_username="reader",
                indexer_password="test-password",
            )
            client = FakeClient()
            with patch("app.wazuh.httpx.AsyncClient", return_value=client):
                findings = await fetch_vulnerabilities(settings)

        self.assertEqual(findings, [])
        self.assertTrue(client.deleted_scroll)


if __name__ == "__main__":
    unittest.main()