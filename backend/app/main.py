import asyncio
import json
import logging
import sqlite3
from contextlib import asynccontextmanager, suppress
from typing import Any, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from .auth import (
    AuthenticatedUser,
    create_session,
    hash_password,
    token_digest,
    verify_password,
)
from .config import Settings, get_settings
from .database import connect, initialize, row_dict, utc_now
from .wazuh import fetch_alerts, fetch_vulnerabilities, trigger_active_response

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)
settings = get_settings()


async def poll_indexer() -> None:
    while True:
        try:
            count = await fetch_alerts(settings)
            if count:
                logger.info("Ingested %s new Wazuh alert(s).", count)
        except Exception:
            logger.exception("Wazuh alert polling failed.")
        await asyncio.sleep(settings.poll_interval_seconds)


@asynccontextmanager
async def lifespan(_: FastAPI):
    initialize(settings)
    task = None
    if settings.indexer_url and settings.indexer_username and settings.indexer_password:
        task = asyncio.create_task(poll_indexer())
    else:
        logger.info("Automatic Wazuh alert polling is disabled until Indexer settings are configured.")
    yield
    if task:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task


app = FastAPI(title="Wazuh StackOps Console API", version="0.1.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)


def authenticated_user(
    authorization: str | None = Header(default=None),
    settings: Settings = Depends(get_settings),
) -> AuthenticatedUser:
    if not authorization:
        raise HTTPException(status_code=401, detail="Sign in to continue.")
    scheme, separator, token = authorization.partition(" ")
    if not separator or scheme.lower() != "bearer" or not token or len(token) > 512:
        raise HTTPException(status_code=401, detail="A valid bearer session is required.")
    digest = token_digest(token)
    with connect(settings) as db:
        row = db.execute(
            """
            SELECT u.id, u.username, u.role
            FROM auth_sessions s JOIN users u ON u.id = s.user_id
            WHERE s.token_hash = ? AND s.expires_at > ? AND u.is_active = 1
            """,
            (digest, utc_now()),
        ).fetchone()
    if not row:
        raise HTTPException(status_code=401, detail="Session expired or account disabled. Sign in again.")
    return AuthenticatedUser(row["id"], row["username"], row["role"], digest)


def require_roles(*roles: str):
    def dependency(user: AuthenticatedUser = Depends(authenticated_user)) -> AuthenticatedUser:
        if user.role not in roles:
            raise HTTPException(status_code=403, detail="Your account role cannot perform this action.")
        return user

    return dependency


def public_user(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "username": row["username"],
        "role": row["role"],
        "is_active": bool(row["is_active"]),
        "created_at": row["created_at"],
        "last_login_at": row["last_login_at"],
    }


def issue_auth_response(db: sqlite3.Connection, user_id: int) -> dict[str, Any]:
    token, expires_at = create_session(db, user_id)
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_at": expires_at,
        "user": public_user(user),
    }


UserRole = Literal["admin", "analyst", "viewer"]


class CredentialsInput(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern="^[A-Za-z0-9._-]+$")
    password: str = Field(min_length=12, max_length=128)


class UserCreate(CredentialsInput):
    role: UserRole = "analyst"


class UserUpdate(BaseModel):
    role: UserRole | None = None
    is_active: bool | None = None
    password: str | None = Field(default=None, min_length=12, max_length=128)


class CaseCreate(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=5000)
    severity: str = Field(default="medium", pattern="^(low|medium|high|critical)$")
    assigned_to: str = Field(default="", max_length=100)
    alert_id: str | None = None


class CaseUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=5000)
    severity: str | None = Field(default=None, pattern="^(low|medium|high|critical)$")
    status: str | None = Field(default=None, pattern="^(open|investigating|resolved|closed)$")
    assigned_to: str | None = Field(default=None, max_length=100)


class CaseNoteCreate(BaseModel):
    body: str = Field(min_length=1, max_length=5000)


class PlaybookInput(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=2000)
    command: str = Field(min_length=1, max_length=100)
    trigger_rule_id: str = Field(default="", max_length=40)
    enabled: bool = True


class RunInput(BaseModel):
    alert_id: str


class VulnerabilityStatusUpdate(BaseModel):
    status: str = Field(
        pattern="^(open|acknowledged|in_progress|awaiting_maintenance|pending_verification|risk_accepted|false_positive|resolved|closed)$"
    )
    note: str = Field(min_length=1, max_length=5000)


def require_allowed_command(command: str) -> None:
    if command not in settings.allowed_commands:
        raise HTTPException(
            status_code=422,
            detail=f"Command '{command}' is not permitted. Configure WAZUH_ALLOWED_COMMANDS to allow it.",
        )


def execution_record(db, execution_id: int) -> dict[str, Any] | None:
    row = db.execute(
        """
        SELECT e.*, a.agent_id, a.agent_name,
               a.description AS alert_description, a.rule_id, a.raw_json
        FROM executions e
        JOIN playbooks p ON p.id = e.playbook_id
        JOIN alerts a ON a.id = e.alert_id
        WHERE e.id = ?
        """,
        (execution_id,),
    ).fetchone()
    return row_dict(row) if row else None


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/auth/status")
def auth_status(settings: Settings = Depends(get_settings)) -> dict[str, bool]:
    with connect(settings) as db:
        user_count = db.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    return {"setup_required": user_count == 0}


@app.post("/api/auth/setup", status_code=201)
def setup_admin(
    body: CredentialsInput,
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    username = body.username.strip().lower()
    with connect(settings) as db:
        if db.execute("SELECT 1 FROM users LIMIT 1").fetchone():
            raise HTTPException(status_code=409, detail="Initial administrator setup is already complete.")
    password_hash_value = hash_password(body.password)
    with connect(settings) as db:
        db.execute("BEGIN IMMEDIATE")
        if db.execute("SELECT 1 FROM users LIMIT 1").fetchone():
            raise HTTPException(status_code=409, detail="Initial administrator setup is already complete.")
        cursor = db.execute(
            """
            INSERT INTO users (username, password_hash, role, created_at)
            VALUES (?, ?, 'admin', ?)
            """,
            (username, password_hash_value, utc_now()),
        )
        return issue_auth_response(db, cursor.lastrowid)


@app.post("/api/auth/login")
def login(
    body: CredentialsInput,
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    username = body.username.strip().lower()
    with connect(settings) as db:
        user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if not user:
            hash_password(body.password)
            raise HTTPException(status_code=401, detail="Invalid username or password.")
        if not verify_password(body.password, user["password_hash"]) or not user["is_active"]:
            raise HTTPException(status_code=401, detail="Invalid username or password.")
        db.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (utc_now(), user["id"]))
        return issue_auth_response(db, user["id"])


@app.get("/api/auth/me")
def current_user(
    user: AuthenticatedUser = Depends(authenticated_user),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    with connect(settings) as db:
        row = db.execute("SELECT * FROM users WHERE id = ?", (user.id,)).fetchone()
    return public_user(row)


@app.post("/api/auth/logout", status_code=204)
def logout(
    user: AuthenticatedUser = Depends(authenticated_user),
    settings: Settings = Depends(get_settings),
) -> None:
    with connect(settings) as db:
        db.execute("DELETE FROM auth_sessions WHERE token_hash = ?", (user.token_hash,))


@app.get("/api/users", dependencies=[Depends(require_roles("admin"))])
def list_users(settings: Settings = Depends(get_settings)) -> list[dict[str, Any]]:
    with connect(settings) as db:
        rows = db.execute("SELECT * FROM users ORDER BY username COLLATE NOCASE").fetchall()
    return [public_user(row) for row in rows]


@app.post("/api/users", status_code=201)
def create_user(
    body: UserCreate,
    _: AuthenticatedUser = Depends(require_roles("admin")),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    try:
        with connect(settings) as db:
            cursor = db.execute(
                """
                INSERT INTO users (username, password_hash, role, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (body.username.strip().lower(), hash_password(body.password), body.role, utc_now()),
            )
            row = db.execute("SELECT * FROM users WHERE id = ?", (cursor.lastrowid,)).fetchone()
            return public_user(row)
    except sqlite3.IntegrityError as error:
        raise HTTPException(status_code=409, detail="That username is already in use.") from error


@app.patch("/api/users/{user_id}")
def update_user(
    user_id: int,
    body: UserUpdate,
    current: AuthenticatedUser = Depends(require_roles("admin")),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    updates = body.model_dump(exclude_unset=True, exclude_none=True)
    if not updates:
        raise HTTPException(status_code=422, detail="Provide at least one user field to update.")
    with connect(settings) as db:
        db.execute("BEGIN IMMEDIATE")
        target = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not target:
            raise HTTPException(status_code=404, detail="User not found.")
        next_role = updates.get("role", target["role"])
        next_active = updates.get("is_active", bool(target["is_active"]))
        if current.id == user_id and (next_role != target["role"] or not next_active):
            raise HTTPException(status_code=409, detail="You cannot change or disable your own account.")
        if target["role"] == "admin" and target["is_active"] and (next_role != "admin" or not next_active):
            active_admins = db.execute(
                "SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active = 1"
            ).fetchone()[0]
            if active_admins <= 1:
                raise HTTPException(status_code=409, detail="The last active administrator cannot be demoted or disabled.")

        updates.pop("password", None)
        if body.password is not None:
            updates["password_hash"] = hash_password(body.password)
            db.execute("DELETE FROM auth_sessions WHERE user_id = ?", (user_id,))
        if "is_active" in updates:
            updates["is_active"] = int(updates["is_active"])
            if not updates["is_active"]:
                db.execute("DELETE FROM auth_sessions WHERE user_id = ?", (user_id,))
        assignments = ", ".join(f"{key} = ?" for key in updates)
        db.execute(f"UPDATE users SET {assignments} WHERE id = ?", (*updates.values(), user_id))
        row = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return public_user(row)


@app.get("/api/config", dependencies=[Depends(authenticated_user)])
def console_config() -> dict[str, list[str]]:
    return {"allowed_commands": sorted(settings.allowed_commands)}


@app.get("/api/alerts", dependencies=[Depends(authenticated_user)])
def list_alerts(
    limit: int = Query(default=100, ge=1, le=500),
    settings: Settings = Depends(get_settings),
) -> list[dict[str, Any]]:
    with connect(settings) as db:
        rows = db.execute(
            "SELECT * FROM alerts ORDER BY timestamp DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [row_dict(row) for row in rows]


@app.post("/api/alerts/sync", dependencies=[Depends(require_roles("admin", "analyst"))])
async def sync_alerts() -> dict[str, int]:
    try:
        inserted = await fetch_alerts(settings)
    except Exception as error:
        logger.exception("Manual Wazuh alert synchronization failed.")
        raise HTTPException(status_code=502, detail=str(error)) from error
    return {"inserted": inserted}


@app.get("/api/vulnerabilities", dependencies=[Depends(authenticated_user)])
async def list_vulnerabilities(settings: Settings = Depends(get_settings)) -> dict[str, Any]:
    source_error = ""
    try:
        findings = await fetch_vulnerabilities(settings)
    except Exception as error:
        logger.exception("Wazuh vulnerability inventory fetch failed.")
        findings = None
        source_error = str(error)
    with connect(settings) as db:
        if findings is not None:
            synced_at = utc_now()
            db.execute("UPDATE vulnerability_findings SET is_active = 0 WHERE is_demo = 0")
            for finding in findings:
                db.execute(
                    """
                    INSERT INTO vulnerability_findings
                        (finding_id, finding_json, is_active, is_demo, last_seen_at)
                    VALUES (?, ?, 1, ?, ?)
                    ON CONFLICT(finding_id) DO UPDATE SET
                        finding_json = excluded.finding_json,
                        is_active = 1,
                        is_demo = excluded.is_demo,
                        last_seen_at = excluded.last_seen_at
                    """,
                    (
                        finding["finding_id"],
                        json.dumps(finding),
                        int(finding.get("demo", False)),
                        synced_at,
                    ),
                )
        rows = db.execute(
            """
            SELECT f.finding_json, f.is_active, f.is_demo, f.last_seen_at,
                   w.status, w.updated_at,
                   (SELECT n.body FROM vulnerability_work_notes n
                    WHERE n.finding_id = f.finding_id ORDER BY n.created_at DESC, n.id DESC LIMIT 1) AS last_note,
                   (SELECT n.author FROM vulnerability_work_notes n
                    WHERE n.finding_id = f.finding_id ORDER BY n.created_at DESC, n.id DESC LIMIT 1) AS last_author,
                   (SELECT COUNT(*) FROM vulnerability_work_notes n
                    WHERE n.finding_id = f.finding_id) AS notes_count
            FROM vulnerability_findings f
            LEFT JOIN vulnerability_work_items w ON w.finding_id = f.finding_id
            ORDER BY f.is_active DESC, f.last_seen_at DESC
            """
        ).fetchall()
        results = []
        for row in rows:
            finding = json.loads(row["finding_json"])
            finding.update(
                {
                    "active": bool(row["is_active"]),
                    "demo": bool(row["is_demo"]),
                    "last_seen_at": row["last_seen_at"],
                    "status": row["status"] or "open",
                    "updated_at": row["updated_at"] or "",
                    "last_note": row["last_note"] or "",
                    "last_author": row["last_author"] or "",
                    "notes_count": row["notes_count"],
                }
            )
            results.append(finding)
    return {
        "items": results,
        "source_status": "unavailable" if source_error else "connected",
        "source_error": source_error,
    }


@app.post(
    "/api/vulnerabilities/{finding_id}/status",
)
def update_vulnerability_status(
    finding_id: str,
    body: VulnerabilityStatusUpdate,
    user: AuthenticatedUser = Depends(require_roles("admin", "analyst")),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    if len(finding_id) != 64 or any(character not in "0123456789abcdef" for character in finding_id):
        raise HTTPException(status_code=422, detail="Invalid vulnerability finding ID.")
    author = user.username
    note = body.note.strip()
    if not note:
        raise HTTPException(status_code=422, detail="A remediation note is required.")
    updated_at = utc_now()
    with connect(settings) as db:
        if not db.execute(
            "SELECT 1 FROM vulnerability_findings WHERE finding_id = ?",
            (finding_id,),
        ).fetchone():
            raise HTTPException(status_code=404, detail="Vulnerability finding not found.")
        db.execute(
            """
            INSERT INTO vulnerability_work_items (finding_id, status, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(finding_id) DO UPDATE SET status = excluded.status, updated_at = excluded.updated_at
            """,
            (finding_id, body.status, updated_at),
        )
        db.execute(
            """
            INSERT INTO vulnerability_work_notes (finding_id, author, status, body, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (finding_id, author, body.status, note, updated_at),
        )
        return {
            "finding_id": finding_id,
            "status": body.status,
            "updated_at": updated_at,
            "last_note": note,
            "last_author": author,
        }


@app.get("/api/cases", dependencies=[Depends(authenticated_user)])
def list_cases(settings: Settings = Depends(get_settings)) -> list[dict[str, Any]]:
    with connect(settings) as db:
        rows = db.execute(
            """
            SELECT c.*, COUNT(ca.alert_id) AS alert_count,
                   (SELECT COUNT(*) FROM case_notes cn WHERE cn.case_id = c.id) AS notes_count
            FROM cases c LEFT JOIN case_alerts ca ON ca.case_id = c.id
            GROUP BY c.id ORDER BY c.updated_at DESC
            """
        ).fetchall()
        return [row_dict(row) for row in rows]


@app.post("/api/cases", status_code=201, dependencies=[Depends(require_roles("admin", "analyst"))])
def create_case(body: CaseCreate, settings: Settings = Depends(get_settings)) -> dict[str, Any]:
    now = utc_now()
    with connect(settings) as db:
        if body.alert_id and not db.execute("SELECT 1 FROM alerts WHERE id = ?", (body.alert_id,)).fetchone():
            raise HTTPException(status_code=404, detail="Alert not found.")
        cursor = db.execute(
            """
            INSERT INTO cases (title, description, severity, assigned_to, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (body.title, body.description, body.severity, body.assigned_to, now, now),
        )
        case_id = cursor.lastrowid
        if body.alert_id:
            db.execute("INSERT INTO case_alerts (case_id, alert_id) VALUES (?, ?)", (case_id, body.alert_id))
        row = db.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
        result = row_dict(row)
        result["alert_count"] = 1 if body.alert_id else 0
        result["notes_count"] = 0
        return result


@app.get("/api/cases/{case_id}", dependencies=[Depends(authenticated_user)])
def get_case(case_id: int, settings: Settings = Depends(get_settings)) -> dict[str, Any]:
    with connect(settings) as db:
        case = db.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
        if not case:
            raise HTTPException(status_code=404, detail="Case not found.")
        result = row_dict(case)
        result["notes_count"] = db.execute(
            "SELECT COUNT(*) FROM case_notes WHERE case_id = ?",
            (case_id,),
        ).fetchone()[0]
        result["alerts"] = [
            row_dict(row)
            for row in db.execute(
                "SELECT a.* FROM alerts a JOIN case_alerts ca ON ca.alert_id = a.id WHERE ca.case_id = ? ORDER BY a.timestamp DESC",
                (case_id,),
            ).fetchall()
        ]
        result["notes"] = [
            row_dict(row)
            for row in db.execute(
                "SELECT * FROM case_notes WHERE case_id = ? ORDER BY created_at, id",
                (case_id,),
            ).fetchall()
        ]
        return result


@app.post("/api/cases/{case_id}/notes", status_code=201)
def add_case_note(
    case_id: int,
    body: CaseNoteCreate,
    user: AuthenticatedUser = Depends(require_roles("admin", "analyst")),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    author = user.username
    note = body.body.strip()
    if not note:
        raise HTTPException(status_code=422, detail="Note text is required.")
    created_at = utc_now()
    with connect(settings) as db:
        if not db.execute("SELECT 1 FROM cases WHERE id = ?", (case_id,)).fetchone():
            raise HTTPException(status_code=404, detail="Case not found.")
        cursor = db.execute(
            "INSERT INTO case_notes (case_id, author, body, created_at) VALUES (?, ?, ?, ?)",
            (case_id, author, note, created_at),
        )
        db.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (created_at, case_id))
        return row_dict(
            db.execute("SELECT * FROM case_notes WHERE id = ?", (cursor.lastrowid,)).fetchone()
        )


@app.patch("/api/cases/{case_id}", dependencies=[Depends(require_roles("admin", "analyst"))])
def update_case(
    case_id: int,
    body: CaseUpdate,
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    updates = body.model_dump(exclude_unset=True)
    if not updates:
        raise HTTPException(status_code=422, detail="Provide at least one case field to update.")
    updates["updated_at"] = utc_now()
    with connect(settings) as db:
        if not db.execute("SELECT 1 FROM cases WHERE id = ?", (case_id,)).fetchone():
            raise HTTPException(status_code=404, detail="Case not found.")
        assignments = ", ".join(f"{key} = ?" for key in updates)
        db.execute(
            f"UPDATE cases SET {assignments} WHERE id = ?",
            (*updates.values(), case_id),
        )
        row = db.execute(
            """
            SELECT c.*, COUNT(ca.alert_id) AS alert_count,
                   (SELECT COUNT(*) FROM case_notes cn WHERE cn.case_id = c.id) AS notes_count
            FROM cases c LEFT JOIN case_alerts ca ON ca.case_id = c.id
            WHERE c.id = ? GROUP BY c.id
            """,
            (case_id,),
        ).fetchone()
        return row_dict(row)


@app.get("/api/playbooks", dependencies=[Depends(authenticated_user)])
def list_playbooks(settings: Settings = Depends(get_settings)) -> list[dict[str, Any]]:
    with connect(settings) as db:
        return [
            row_dict(row)
            for row in db.execute("SELECT * FROM playbooks ORDER BY id").fetchall()
        ]


@app.post("/api/playbooks", status_code=201, dependencies=[Depends(require_roles("admin"))])
def create_playbook(
    body: PlaybookInput,
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    require_allowed_command(body.command)
    now = utc_now()
    with connect(settings) as db:
        cursor = db.execute(
            """
            INSERT INTO playbooks (name, description, command, trigger_rule_id, enabled, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (body.name, body.description, body.command, body.trigger_rule_id, body.enabled, now, now),
        )
        return row_dict(db.execute("SELECT * FROM playbooks WHERE id = ?", (cursor.lastrowid,)).fetchone())


@app.put("/api/playbooks/{playbook_id}", dependencies=[Depends(require_roles("admin"))])
def update_playbook(
    playbook_id: int,
    body: PlaybookInput,
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    require_allowed_command(body.command)
    with connect(settings) as db:
        if not db.execute("SELECT 1 FROM playbooks WHERE id = ?", (playbook_id,)).fetchone():
            raise HTTPException(status_code=404, detail="Playbook not found.")
        db.execute(
            """
            UPDATE playbooks
            SET name = ?, description = ?, command = ?, trigger_rule_id = ?, enabled = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                body.name,
                body.description,
                body.command,
                body.trigger_rule_id,
                body.enabled,
                utc_now(),
                playbook_id,
            ),
        )
        return row_dict(db.execute("SELECT * FROM playbooks WHERE id = ?", (playbook_id,)).fetchone())


@app.post("/api/playbooks/{playbook_id}/runs", status_code=202, dependencies=[Depends(require_roles("admin", "analyst"))])
def run_playbook(
    playbook_id: int,
    body: RunInput,
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    with connect(settings) as db:
        playbook = db.execute("SELECT * FROM playbooks WHERE id = ?", (playbook_id,)).fetchone()
        if not playbook or not playbook["enabled"]:
            raise HTTPException(status_code=404, detail="Enabled playbook not found.")
        require_allowed_command(playbook["command"])
        if not db.execute("SELECT 1 FROM alerts WHERE id = ?", (body.alert_id,)).fetchone():
            raise HTTPException(status_code=404, detail="Alert not found.")
        db.execute(
            """
            INSERT OR IGNORE INTO executions
                (playbook_id, playbook_name, command, alert_id, requested_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (playbook_id, playbook["name"], playbook["command"], body.alert_id, utc_now()),
        )
        execution = db.execute(
            "SELECT id FROM executions WHERE playbook_id = ? AND alert_id = ?",
            (playbook_id, body.alert_id),
        ).fetchone()
        return execution_record(db, execution["id"])


@app.get("/api/executions", dependencies=[Depends(authenticated_user)])
def list_executions(settings: Settings = Depends(get_settings)) -> list[dict[str, Any]]:
    with connect(settings) as db:
        rows = db.execute("SELECT id FROM executions ORDER BY requested_at DESC LIMIT 200").fetchall()
        return [execution_record(db, row["id"]) for row in rows]


@app.post("/api/executions/{execution_id}/approve")
async def approve_execution(
    execution_id: int,
    user: AuthenticatedUser = Depends(require_roles("admin", "analyst")),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    with connect(settings) as db:
        record = execution_record(db, execution_id)
        if not record:
            raise HTTPException(status_code=404, detail="Playbook run not found.")
        if record["status"] != "pending_approval":
            raise HTTPException(status_code=409, detail=f"Playbook run is already {record['status']}.")
        require_allowed_command(record["command"])
        if not settings.wazuh_api_url or not settings.wazuh_api_username or not settings.wazuh_api_password:
            raise HTTPException(status_code=503, detail="Wazuh API credentials are not configured.")
        claimed = db.execute(
            """
            UPDATE executions SET status = 'running', approved_at = ?, approver = ?
            WHERE id = ? AND status = 'pending_approval'
            """,
            (utc_now(), user.username, execution_id),
        )
        if not claimed.rowcount:
            raise HTTPException(status_code=409, detail="Playbook run is no longer awaiting approval.")

    try:
        alert_data = record["raw"].get("data", {})
        if not isinstance(alert_data, dict):
            raise RuntimeError("The Wazuh alert data is not an object and cannot be passed to active response.")
        response = await trigger_active_response(
            settings,
            record["agent_id"],
            record["command"],
            alert_data,
        )
    except Exception as error:
        logger.exception("Approved Wazuh active response failed for execution %s.", execution_id)
        with connect(settings) as db:
            db.execute(
                "UPDATE executions SET status = 'failed', outcome = ? WHERE id = ?",
                (str(error), execution_id),
            )
        raise HTTPException(status_code=502, detail=f"Approved action failed: {error}") from error

    data = response.get("data", {})
    failed_items = data.get("failed_items", []) if isinstance(data, dict) else []
    total_failed = data.get("total_failed_items", 0) if isinstance(data, dict) else 0
    status = "failed" if failed_items or total_failed or response.get("error", 0) else "submitted"
    outcome = (
        f"Wazuh reported {total_failed or len(failed_items)} failed active response request(s)."
        if status == "failed"
        else "Wazuh accepted the active response request."
    )
    with connect(settings) as db:
        db.execute(
            "UPDATE executions SET status = ?, outcome = ?, response_json = ? WHERE id = ?",
            (status, outcome, json.dumps(response), execution_id),
        )
        return execution_record(db, execution_id)


@app.post("/api/executions/{execution_id}/reject")
def reject_execution(
    execution_id: int,
    user: AuthenticatedUser = Depends(require_roles("admin", "analyst")),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    with connect(settings) as db:
        record = execution_record(db, execution_id)
        if not record:
            raise HTTPException(status_code=404, detail="Playbook run not found.")
        if record["status"] != "pending_approval":
            raise HTTPException(status_code=409, detail=f"Playbook run is already {record['status']}.")
        updated = db.execute(
            """
            UPDATE executions SET status = 'rejected', outcome = ?, approved_at = ?, approver = ?
            WHERE id = ? AND status = 'pending_approval'
            """,
            ("Rejected by operator.", utc_now(), user.username, execution_id),
        )
        if not updated.rowcount:
            raise HTTPException(status_code=409, detail="Playbook run is no longer awaiting approval.")
        return execution_record(db, execution_id)
