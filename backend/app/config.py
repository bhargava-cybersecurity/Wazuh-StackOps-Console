import os
from dataclasses import dataclass


def _boolean(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    normalized = value.lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise RuntimeError(f"{name} must be a boolean value.")


@dataclass(frozen=True)
class Settings:
    database_path: str
    indexer_url: str
    indexer_username: str
    indexer_password: str
    indexer_verify_tls: bool
    indexer_ca_bundle: str
    alert_index: str
    vulnerability_index: str
    alert_lookback_minutes: int
    poll_interval_seconds: int
    wazuh_api_url: str
    wazuh_api_username: str
    wazuh_api_password: str
    wazuh_api_verify_tls: bool
    allowed_commands: frozenset[str]
    demo_data: bool


def get_settings() -> Settings:
    return Settings(
        database_path=os.getenv("DATABASE_PATH", "./data/stackops.sqlite"),
        indexer_url=os.getenv("WAZUH_INDEXER_URL", "").rstrip("/"),
        indexer_username=os.getenv("WAZUH_INDEXER_USERNAME", ""),
        indexer_password=os.getenv("WAZUH_INDEXER_PASSWORD", ""),
        indexer_verify_tls=_boolean("WAZUH_INDEXER_VERIFY_TLS", True),
        indexer_ca_bundle=os.getenv("WAZUH_INDEXER_CA_BUNDLE", "").strip(),
        alert_index=os.getenv("WAZUH_ALERT_INDEX", "wazuh-alerts-*"),
        vulnerability_index=os.getenv(
            "WAZUH_VULNERABILITY_INDEX",
            "wazuh-states-vulnerabilities-*",
        ),
        alert_lookback_minutes=max(1, int(os.getenv("WAZUH_ALERT_LOOKBACK_MINUTES", "60"))),
        poll_interval_seconds=max(10, int(os.getenv("WAZUH_POLL_INTERVAL_SECONDS", "30"))),
        wazuh_api_url=os.getenv("WAZUH_API_URL", "").rstrip("/"),
        wazuh_api_username=os.getenv("WAZUH_API_USERNAME", ""),
        wazuh_api_password=os.getenv("WAZUH_API_PASSWORD", ""),
        wazuh_api_verify_tls=_boolean("WAZUH_API_VERIFY_TLS", True),
        allowed_commands=frozenset(
            command.strip()
            for command in os.getenv("WAZUH_ALLOWED_COMMANDS", "firewall-drop").split(",")
            if command.strip()
        ),
        demo_data=_boolean("STACKOPS_DEMO_DATA", False),
    )
