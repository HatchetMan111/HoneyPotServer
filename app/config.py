#!/usr/bin/env python3
"""HoneyPotServer – zentrale Konfiguration (Umgebungsvariablen)."""

from __future__ import annotations

import os
import re
from pathlib import Path

APP_NAME = "HoneyPotServer"
APP_VERSION = "1.0.0"
BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"

DEFAULT_DATA_DIR = "/var/lib/honeypot-server"
DEFAULT_PORT = 8785
DEFAULT_COWRIE_LOG = "/var/lib/honeypot-server/cowrie/var/log/cowrie/cowrie.json"
DEFAULT_OPENCANARY_LOG = "/var/lib/honeypot-server/opencanary.log"
DEFAULT_COWRIE_DOWNLOADS = "/var/lib/honeypot-server/cowrie/var/lib/cowrie/downloads"
DEFAULT_HTTP_DECOY_LOG = "/var/lib/honeypot-server/http-decoy.jsonl"
DEFAULT_HTTP_DECOY_PORTS = "80,443"
DEFAULT_HTTP_DECOY_CERT = "/etc/ssl/opencanary/opencanary.pem"
DEFAULT_HTTP_DECOY_KEY = "/etc/ssl/opencanary/opencanary.key"


def _path(name: str, default: str) -> Path:
    return Path(os.environ.get(name, default)).expanduser()


def data_dir() -> Path:
    return _path("HONEYPOT_DATA", DEFAULT_DATA_DIR)


def db_path() -> Path:
    return data_dir() / "honeypot.sqlite3"


def port() -> int:
    try:
        value = int(os.environ.get("HONEYPOT_PORT", str(DEFAULT_PORT)))
    except ValueError:
        return DEFAULT_PORT
    if 1 <= value <= 65535:
        return value
    return DEFAULT_PORT


def ui_password() -> str:
    return os.environ.get("HONEYPOT_UI_PASSWORD", "")


def cowrie_log_path() -> Path:
    return _path("HONEYPOT_COWRIE_LOG", DEFAULT_COWRIE_LOG)


def opencanary_log_path() -> Path:
    return _path("HONEYPOT_OPENCANARY_LOG", DEFAULT_OPENCANARY_LOG)


def cowrie_downloads_dir() -> Path:
    return _path("HONEYPOT_COWRIE_DOWNLOADS", DEFAULT_COWRIE_DOWNLOADS)


def http_decoy_log_path() -> Path:
    return _path("HONEYPOT_HTTP_DECOY_LOG", DEFAULT_HTTP_DECOY_LOG)


def http_decoy_enabled() -> bool:
    return os.environ.get("HONEYPOT_HTTP_DECOY_ENABLED", "1") != "0"


def http_decoy_ports() -> list[int]:
    raw = os.environ.get("HONEYPOT_HTTP_DECOY_PORTS", DEFAULT_HTTP_DECOY_PORTS)
    ports: list[int] = []
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            number = int(part)
        except ValueError:
            continue
        if 1 <= number <= 65535 and number not in ports:
            ports.append(number)
    return ports


def http_decoy_cert() -> Path:
    return _path("HONEYPOT_HTTP_DECOY_CERT", DEFAULT_HTTP_DECOY_CERT)


def http_decoy_key() -> Path:
    return _path("HONEYPOT_HTTP_DECOY_KEY", DEFAULT_HTTP_DECOY_KEY)


def seed_alert_urls() -> list[str]:
    raw = os.environ.get("HONEYPOT_ALERT_URLS", "")
    urls: list[str] = []
    for part in re.split(r"\s+", raw.strip()):
        if part and part not in urls:
            urls.append(part)
    return urls


def retention_days() -> int:
    try:
        value = int(os.environ.get("HONEYPOT_RETENTION_DAYS", "30"))
    except ValueError:
        return 30
    return max(1, min(value, 3650))


def payload_retention_days() -> int:
    try:
        value = int(os.environ.get("HONEYPOT_PAYLOAD_RETENTION_DAYS", "7"))
    except ValueError:
        return 7
    return max(1, min(value, 3650))


def digest_interval_minutes() -> int:
    try:
        value = int(os.environ.get("HONEYPOT_DIGEST_INTERVAL_MINUTES", "10"))
    except ValueError:
        return 10
    return max(1, min(value, 1440))


def collector_enabled() -> bool:
    return os.environ.get("HONEYPOT_COLLECTOR_ENABLED", "1") != "0"


def poll_interval() -> float:
    try:
        value = float(os.environ.get("HONEYPOT_POLL_INTERVAL", "1.0"))
    except ValueError:
        return 1.0
    return max(0.1, min(value, 60.0))
