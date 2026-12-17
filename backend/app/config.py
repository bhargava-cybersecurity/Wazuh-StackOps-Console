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
    api_key: str
    database_path: str
    indexer_url: str
    indexer_username: str
    indexer_password: str
    indexer_verify_tls: bool
    alert_index: str
    alert_lookback_minutes: int
    poll_interval_seconds: int
    wazuh_api_url: str
    wazuh_api_username: str
    wazuh_api_password: str
    wazuh_api_verify_tls: bool
    allowed_commands: frozenset[str]


def get_settings() -> Settings:
    api_key = os.getenv("APP_API_KEY", "").strip()
    if len(api_key) < 24:
        raise RuntimeError("APP_API_KEY must be configured with at least 24 characters.")

    return Settings(
        api_key=api_key,
        database_path=os.getenv("DATABASE_PATH", "./data/stackops.sqlite"),
        indexer_url=os.getenv("WAZUH_INDEXER_URL", "").rstrip("/"),
        indexer_username=os.getenv("WAZUH_INDEXER_USERNAME", ""),
        indexer_password=os.getenv("WAZUH_INDEXER_PASSWORD", ""),
        indexer_verify_tls=_boolean("WAZUH_INDEXER_VERIFY_TLS", True),
        alert_index=os.getenv("WAZUH_ALERT_INDEX", "wazuh-alerts-*"),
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
    )
