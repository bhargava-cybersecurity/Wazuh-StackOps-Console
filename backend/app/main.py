import asyncio
import hmac
import json
import logging
from contextlib import asynccontextmanager, suppress
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from .config import Settings, get_settings
from .database import connect, initialize, row_dict, utc_now
from .wazuh import fetch_alerts, trigger_active_response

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


def authorized(x_api_key: str | None = Header(default=None)) -> None:
    if not x_api_key or not hmac.compare_digest(x_api_key, settings.api_key):
        raise HTTPException(status_code=401, detail="A valid X-API-Key is required.")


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
    author: str = Field(min_length=1, max_length=100)
    body: str = Field(min_length=1, max_length=5000)


class PlaybookInput(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=2000)
    command: str = Field(min_length=1, max_length=100)
    trigger_rule_id: str = Field(default="", max_length=40)
    enabled: bool = True


class RunInput(BaseModel):
    alert_id: str


class ApprovalInput(BaseModel):
    approver: str = Field(min_length=1, max_length=100)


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


@app.get("/api/config", dependencies=[Depends(authorized)])
def console_config() -> dict[str, list[str]]:
    return {"allowed_commands": sorted(settings.allowed_commands)}


@app.get("/api/alerts", dependencies=[Depends(authorized)])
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


@app.post("/api/alerts/sync", dependencies=[Depends(authorized)])
async def sync_alerts() -> dict[str, int]:
    try:
        inserted = await fetch_alerts(settings)
    except Exception as error:
        logger.exception("Manual Wazuh alert synchronization failed.")
        raise HTTPException(status_code=502, detail=str(error)) from error
    return {"inserted": inserted}


@app.get("/api/cases", dependencies=[Depends(authorized)])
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


@app.post("/api/cases", status_code=201, dependencies=[Depends(authorized)])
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


@app.get("/api/cases/{case_id}", dependencies=[Depends(authorized)])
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


@app.post("/api/cases/{case_id}/notes", status_code=201, dependencies=[Depends(authorized)])
def add_case_note(
    case_id: int,
    body: CaseNoteCreate,
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    author = body.author.strip()
    note = body.body.strip()
    if not author or not note:
        raise HTTPException(status_code=422, detail="Analyst name and note text are required.")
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


@app.patch("/api/cases/{case_id}", dependencies=[Depends(authorized)])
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


@app.get("/api/playbooks", dependencies=[Depends(authorized)])
def list_playbooks(settings: Settings = Depends(get_settings)) -> list[dict[str, Any]]:
    with connect(settings) as db:
        return [
            row_dict(row)
            for row in db.execute("SELECT * FROM playbooks ORDER BY id").fetchall()
        ]


@app.post("/api/playbooks", status_code=201, dependencies=[Depends(authorized)])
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


@app.put("/api/playbooks/{playbook_id}", dependencies=[Depends(authorized)])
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


@app.post("/api/playbooks/{playbook_id}/runs", status_code=202, dependencies=[Depends(authorized)])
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


@app.get("/api/executions", dependencies=[Depends(authorized)])
def list_executions(settings: Settings = Depends(get_settings)) -> list[dict[str, Any]]:
    with connect(settings) as db:
        rows = db.execute("SELECT id FROM executions ORDER BY requested_at DESC LIMIT 200").fetchall()
        return [execution_record(db, row["id"]) for row in rows]


@app.post("/api/executions/{execution_id}/approve", dependencies=[Depends(authorized)])
async def approve_execution(
    execution_id: int,
    body: ApprovalInput,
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
            (utc_now(), body.approver, execution_id),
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


@app.post("/api/executions/{execution_id}/reject", dependencies=[Depends(authorized)])
def reject_execution(
    execution_id: int,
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
            UPDATE executions SET status = 'rejected', outcome = 'Rejected by operator.'
            WHERE id = ? AND status = 'pending_approval'
            """,
            (execution_id,),
        )
        if not updated.rowcount:
            raise HTTPException(status_code=409, detail="Playbook run is no longer awaiting approval.")
        return execution_record(db, execution_id)
