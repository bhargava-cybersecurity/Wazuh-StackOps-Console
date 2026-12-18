import hashlib
import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from .config import Settings


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


@contextmanager
def connect(settings: Settings) -> Iterator[sqlite3.Connection]:
    path = Path(settings.database_path)
    if str(path) != ":memory:":
        path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(settings.database_path, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def initialize(settings: Settings) -> None:
    with connect(settings) as db:
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS alerts (
                id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                rule_id TEXT NOT NULL DEFAULT '',
                level INTEGER NOT NULL DEFAULT 0,
                description TEXT NOT NULL DEFAULT '',
                agent_id TEXT NOT NULL DEFAULT '',
                agent_name TEXT NOT NULL DEFAULT '',
                location TEXT NOT NULL DEFAULT '',
                raw_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp DESC);
            CREATE TABLE IF NOT EXISTS vulnerability_work_items (
                finding_id TEXT PRIMARY KEY,
                status TEXT NOT NULL DEFAULT 'open',
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS vulnerability_findings (
                finding_id TEXT PRIMARY KEY,
                finding_json TEXT NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1,
                is_demo INTEGER NOT NULL DEFAULT 0,
                last_seen_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS vulnerability_work_notes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                finding_id TEXT NOT NULL REFERENCES vulnerability_work_items(finding_id) ON DELETE CASCADE,
                author TEXT NOT NULL,
                status TEXT NOT NULL,
                body TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_vulnerability_work_notes_finding
                ON vulnerability_work_notes(finding_id, created_at DESC, id DESC);
            CREATE TABLE IF NOT EXISTS cases (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'open',
                severity TEXT NOT NULL DEFAULT 'medium',
                assigned_to TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS case_alerts (
                case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
                alert_id TEXT NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
                PRIMARY KEY (case_id, alert_id)
            );
            CREATE TABLE IF NOT EXISTS case_notes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
                author TEXT NOT NULL,
                body TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_case_notes_case_id_created_at
                ON case_notes(case_id, created_at, id);
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL COLLATE NOCASE UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role IN ('admin', 'analyst', 'viewer')),
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                last_login_at TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS auth_sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                expires_at TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_auth_sessions_user_id ON auth_sessions(user_id);
            CREATE TABLE IF NOT EXISTS playbooks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                command TEXT NOT NULL,
                trigger_rule_id TEXT NOT NULL DEFAULT '',
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS executions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                playbook_id INTEGER NOT NULL REFERENCES playbooks(id),
                playbook_name TEXT NOT NULL DEFAULT '',
                command TEXT NOT NULL DEFAULT '',
                alert_id TEXT NOT NULL REFERENCES alerts(id),
                status TEXT NOT NULL DEFAULT 'pending_approval',
                outcome TEXT NOT NULL DEFAULT '',
                requested_at TEXT NOT NULL,
                approved_at TEXT NOT NULL DEFAULT '',
                approver TEXT NOT NULL DEFAULT '',
                response_json TEXT NOT NULL DEFAULT '{}',
                UNIQUE (playbook_id, alert_id)
            );
            """
        )
        vulnerability_columns = {
            row["name"] for row in db.execute("PRAGMA table_info(vulnerability_findings)").fetchall()
        }
        if "is_demo" not in vulnerability_columns:
            db.execute(
                "ALTER TABLE vulnerability_findings ADD COLUMN is_demo INTEGER NOT NULL DEFAULT 0"
            )
        execution_columns = {
            row["name"] for row in db.execute("PRAGMA table_info(executions)").fetchall()
        }
        if "playbook_name" not in execution_columns:
            db.execute("ALTER TABLE executions ADD COLUMN playbook_name TEXT NOT NULL DEFAULT ''")
        if "command" not in execution_columns:
            db.execute("ALTER TABLE executions ADD COLUMN command TEXT NOT NULL DEFAULT ''")
        db.execute(
            """
            UPDATE executions
            SET playbook_name = (SELECT name FROM playbooks WHERE playbooks.id = executions.playbook_id),
                command = (SELECT command FROM playbooks WHERE playbooks.id = executions.playbook_id)
            WHERE playbook_name = '' OR command = ''
            """
        )
        default_command = (
            "firewall-drop"
            if "firewall-drop" in settings.allowed_commands
            else next(iter(sorted(settings.allowed_commands)), "")
        )
        db.execute(
            """
            INSERT INTO playbooks
                (name, description, command, trigger_rule_id, enabled, created_at, updated_at)
            SELECT ?, ?, ?, ?, 1, ?, ?
            WHERE NOT EXISTS (SELECT 1 FROM playbooks) AND ? != ''
            """,
            (
                "Block source IP",
                f"Request Wazuh {default_command} for the alert's agent after operator approval.",
                default_command,
                "",
                utc_now(),
                utc_now(),
                default_command,
            ),
        )
        if settings.demo_data:
            demo_created_at = utc_now()
            demo_alerts = [
                (
                    "stackops-demo-alert-001",
                    demo_created_at,
                    "5710",
                    10,
                    "[DEMO] Repeated SSH authentication failures",
                    "demo-001",
                    "demo-linux-01",
                    "StackOps demo",
                    {
                        "demo": True,
                        "source_ip": "198.51.100.42",
                        "rule": {"id": "5710", "level": 10, "description": "[DEMO] Repeated SSH authentication failures"},
                        "agent": {"id": "demo-001", "name": "demo-linux-01"},
                    },
                ),
                (
                    "stackops-demo-alert-002",
                    demo_created_at,
                    "5503",
                    8,
                    "[DEMO] Suspicious process execution detected",
                    "demo-002",
                    "demo-web-01",
                    "StackOps demo",
                    {
                        "demo": True,
                        "rule": {"id": "5503", "level": 8, "description": "[DEMO] Suspicious process execution detected"},
                        "agent": {"id": "demo-002", "name": "demo-web-01"},
                    },
                ),
            ]
            for alert in demo_alerts:
                db.execute(
                    """
                    INSERT OR IGNORE INTO alerts
                        (id, timestamp, rule_id, level, description, agent_id, agent_name, location, raw_json, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        *alert[:8],
                        json.dumps(alert[8]),
                        demo_created_at,
                    ),
                )

            demo_vulnerabilities = [
                {
                    "vulnerability_id": "DEMO-CVE-001",
                    "title": "[DEMO] Outdated OpenSSL library",
                    "severity": "Critical",
                    "score": 9.1,
                    "agent_id": "demo-001",
                    "agent_name": "demo-linux-01",
                    "package_name": "openssl",
                    "package_version": "1.1.1",
                    "package_architecture": "amd64",
                    "os_name": "Ubuntu",
                    "os_version": "22.04",
                },
                {
                    "vulnerability_id": "DEMO-CVE-002",
                    "title": "[DEMO] OpenSSH package needs a security update",
                    "severity": "High",
                    "score": 8.2,
                    "agent_id": "demo-002",
                    "agent_name": "demo-web-01",
                    "package_name": "openssh-server",
                    "package_version": "8.9p1",
                    "package_architecture": "amd64",
                    "os_name": "Ubuntu",
                    "os_version": "22.04",
                },
            ]
            for demo_vulnerability in demo_vulnerabilities:
                finding_id = hashlib.sha256(
                    f"stackops-demo:{demo_vulnerability['vulnerability_id']}:{demo_vulnerability['agent_id']}".encode()
                ).hexdigest()
                finding = {
                    "finding_id": finding_id,
                    **demo_vulnerability,
                    "reference": "",
                    "condition": "Synthetic example only; not a Wazuh detection.",
                    "demo": True,
                }
                db.execute(
                    """
                    INSERT OR IGNORE INTO vulnerability_findings
                        (finding_id, finding_json, is_active, is_demo, last_seen_at)
                    VALUES (?, ?, 0, 1, ?)
                    """,
                    (finding_id, json.dumps(finding), demo_created_at),
                )


def row_dict(row: sqlite3.Row) -> dict:
    result = dict(row)
    if "raw_json" in result:
        result["raw"] = json.loads(result.pop("raw_json"))
    if "response_json" in result:
        result["response"] = json.loads(result.pop("response_json"))
    if "enabled" in result:
        result["enabled"] = bool(result["enabled"])
    return result
