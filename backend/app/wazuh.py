import hashlib
import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

from .config import Settings
from .database import connect, row_dict, utc_now

logger = logging.getLogger(__name__)


def normalize_alert(document_id: str, source: dict[str, Any]) -> dict[str, Any]:
    rule = source.get("rule") or {}
    agent = source.get("agent") or {}
    alert_id = document_id or hashlib.sha256(
        json.dumps(source, sort_keys=True).encode("utf-8")
    ).hexdigest()
    return {
        "id": alert_id,
        "timestamp": str(source.get("@timestamp") or source.get("timestamp") or utc_now()),
        "rule_id": str(rule.get("id", "")),
        "level": int(rule.get("level", 0) or 0),
        "description": str(rule.get("description", "")),
        "agent_id": str(agent.get("id", "")),
        "agent_name": str(agent.get("name", "")),
        "location": str(source.get("location", "")),
        "raw": source,
    }


def normalize_vulnerability(document_id: str, source: dict[str, Any]) -> dict[str, Any]:
    agent = source.get("agent")
    vulnerability = source.get("vulnerability")
    package = source.get("package")
    host = source.get("host")
    agent = agent if isinstance(agent, dict) else {}
    vulnerability = vulnerability if isinstance(vulnerability, dict) else {}
    package = package if isinstance(package, dict) else {}
    os_info = host.get("os") if isinstance(host, dict) else {}
    os_info = os_info if isinstance(os_info, dict) else {}
    vulnerability_id = str(vulnerability.get("id", ""))
    package_name = str(package.get("name", ""))
    identity = {
        "agent_id": str(agent.get("id", "")),
        "vulnerability_id": vulnerability_id,
        "package_name": package_name,
        "package_version": str(package.get("version", "")),
        "package_architecture": str(package.get("architecture", "")),
    }
    identity_value = identity if any(identity.values()) else {"document_id": document_id}
    finding_id = hashlib.sha256(
        json.dumps(identity_value, sort_keys=True).encode("utf-8")
    ).hexdigest()
    score = vulnerability.get("score") or {}
    if not isinstance(score, dict):
        score = {}
    scanner = vulnerability.get("scanner") or {}
    if not isinstance(scanner, dict):
        scanner = {}
    return {
        "finding_id": finding_id,
        **identity,
        "agent_name": str(agent.get("name", "")),
        "severity": str(vulnerability.get("severity", "Unknown")),
        "score": score.get("base"),
        "title": str(vulnerability.get("title", "")),
        "published": str(vulnerability.get("published", "")),
        "reference": str(scanner.get("reference", "")),
        "condition": str(scanner.get("condition", "")),
        "os_name": str(os_info.get("name", "")),
        "os_version": str(os_info.get("version", "")),
    }


def ingest_alerts(settings: Settings, documents: list[dict[str, Any]]) -> int:
    inserted = 0
    with connect(settings) as db:
        for document in documents:
            source = document.get("_source")
            if not isinstance(source, dict):
                logger.warning("Skipping Wazuh Indexer document without an object _source.")
                continue
            document_id = str(document.get("_id", ""))
            index_name = str(document.get("_index", ""))
            if document_id and index_name:
                document_id = f"{index_name}:{document_id}"
            alert = normalize_alert(document_id, source)
            cursor = db.execute(
                """
                INSERT OR IGNORE INTO alerts
                    (id, timestamp, rule_id, level, description, agent_id, agent_name, location, raw_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert["id"],
                    alert["timestamp"],
                    alert["rule_id"],
                    alert["level"],
                    alert["description"],
                    alert["agent_id"],
                    alert["agent_name"],
                    alert["location"],
                    json.dumps(alert["raw"]),
                    utc_now(),
                ),
            )
            if cursor.rowcount:
                inserted += 1
                playbooks = db.execute(
                    "SELECT id, name, command FROM playbooks WHERE enabled = 1 AND trigger_rule_id = ?",
                    (alert["rule_id"],),
                ).fetchall()
                for playbook in playbooks:
                    db.execute(
                        """
                        INSERT OR IGNORE INTO executions
                            (playbook_id, playbook_name, command, alert_id, requested_at)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (playbook["id"], playbook["name"], playbook["command"], alert["id"], utc_now()),
                    )
    return inserted


async def fetch_alerts(settings: Settings) -> int:
    if not settings.indexer_url or not settings.indexer_username or not settings.indexer_password:
        raise RuntimeError(
            "Wazuh Indexer is not configured. Set WAZUH_INDEXER_URL, "
            "WAZUH_INDEXER_USERNAME, and WAZUH_INDEXER_PASSWORD."
        )
    since = (datetime.now(timezone.utc) - timedelta(minutes=settings.alert_lookback_minutes)).isoformat()
    body = {
        "size": 1000,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "query": {"range": {"@timestamp": {"gte": since}}},
    }
    async with httpx.AsyncClient(
        verify=settings.indexer_ca_bundle or settings.indexer_verify_tls,
        timeout=20,
        auth=(settings.indexer_username, settings.indexer_password),
    ) as client:
        response = await client.post(
            f"{settings.indexer_url}/{settings.alert_index}/_search",
            json=body,
        )
        response.raise_for_status()
        payload = response.json()
    hits = payload.get("hits", {}).get("hits")
    if not isinstance(hits, list):
        raise RuntimeError("Wazuh Indexer returned an unexpected alert search response.")
    return ingest_alerts(settings, hits)


async def fetch_vulnerabilities(settings: Settings) -> list[dict[str, Any]]:
    if not settings.indexer_url or not settings.indexer_username or not settings.indexer_password:
        raise RuntimeError(
            "Wazuh Indexer is not configured. Set WAZUH_INDEXER_URL, "
            "WAZUH_INDEXER_USERNAME, and WAZUH_INDEXER_PASSWORD."
        )
    index_url = f"{settings.indexer_url}/{settings.vulnerability_index}"
    findings = []
    scroll_id = ""
    async with httpx.AsyncClient(
        verify=settings.indexer_ca_bundle or settings.indexer_verify_tls,
        timeout=30,
        auth=(settings.indexer_username, settings.indexer_password),
    ) as client:
        try:
            response = await client.post(
                f"{index_url}/_search?scroll=1m",
                json={"size": 1000, "sort": ["_doc"], "query": {"match_all": {}}},
            )
            response.raise_for_status()
            payload = response.json()
            scroll_id = str(payload.get("_scroll_id", ""))
            while True:
                hits = payload.get("hits", {}).get("hits")
                if not isinstance(hits, list):
                    raise RuntimeError("Wazuh Indexer returned an unexpected vulnerability search response.")
                for document in hits:
                    source = document.get("_source")
                    if not isinstance(source, dict):
                        logger.warning("Skipping Wazuh vulnerability document without an object _source.")
                        continue
                    findings.append(normalize_vulnerability(str(document.get("_id", "")), source))
                if not hits or not scroll_id:
                    break
                response = await client.post(
                    f"{settings.indexer_url}/_search/scroll",
                    json={"scroll": "1m", "scroll_id": scroll_id},
                )
                response.raise_for_status()
                payload = response.json()
                scroll_id = str(payload.get("_scroll_id", scroll_id))
        finally:
            if scroll_id:
                try:
                    await client.request(
                        "DELETE",
                        f"{settings.indexer_url}/_search/scroll",
                        json={"scroll_id": [scroll_id]},
                    )
                except httpx.HTTPError:
                    logger.warning("Could not clear the Wazuh vulnerability inventory scroll context.")
    return findings


async def trigger_active_response(
    settings: Settings,
    agent_id: str,
    command: str,
    alert_data: dict[str, Any],
) -> dict[str, Any]:
    if not settings.wazuh_api_url or not settings.wazuh_api_username or not settings.wazuh_api_password:
        raise RuntimeError(
            "Wazuh API is not configured. Set WAZUH_API_URL, "
            "WAZUH_API_USERNAME, and WAZUH_API_PASSWORD."
        )
    if command not in settings.allowed_commands:
        raise RuntimeError(f"Command '{command}' is not in WAZUH_ALLOWED_COMMANDS.")
    if not agent_id:
        raise RuntimeError("The alert has no Wazuh agent ID; active response cannot be targeted.")

    async with httpx.AsyncClient(verify=settings.wazuh_api_verify_tls, timeout=20) as client:
        auth_response = await client.post(
            f"{settings.wazuh_api_url}/security/user/authenticate",
            params={"raw": "true"},
            auth=(settings.wazuh_api_username, settings.wazuh_api_password),
        )
        if auth_response.status_code == 405:
            logger.info("Wazuh API rejected POST authentication; retrying with the legacy GET method.")
            auth_response = await client.get(
                f"{settings.wazuh_api_url}/security/user/authenticate",
                params={"raw": "true"},
                auth=(settings.wazuh_api_username, settings.wazuh_api_password),
            )
        auth_response.raise_for_status()
        token = auth_response.text.strip().strip('"')
        if not token:
            raise RuntimeError("Wazuh API authentication returned an empty token.")
        response = await client.put(
            f"{settings.wazuh_api_url}/active-response",
            params={"agents_list": agent_id},
            json={"command": command, "alert": {"data": alert_data}},
            headers={"Authorization": f"Bearer {token}"},
        )
        response.raise_for_status()
        return response.json()
