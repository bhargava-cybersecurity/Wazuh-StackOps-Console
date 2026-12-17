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


def row_dict(row: sqlite3.Row) -> dict:
    result = dict(row)
    if "raw_json" in result:
        result["raw"] = json.loads(result.pop("raw_json"))
    if "response_json" in result:
        result["response"] = json.loads(result.pop("response_json"))
    if "enabled" in result:
        result["enabled"] = bool(result["enabled"])
    return result
