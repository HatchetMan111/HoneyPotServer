#!/usr/bin/env python3
"""SQLite-Schicht für HoneyPotServer (Events, Einstellungen, Sessions, Alerts)."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from typing import Any

import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    dedupe_key  TEXT NOT NULL UNIQUE,
    ts          TEXT NOT NULL,
    received_at TEXT NOT NULL,
    source_ip   TEXT NOT NULL,
    source_port INTEGER,
    dest_port   INTEGER,
    service     TEXT NOT NULL,
    action      TEXT NOT NULL,
    severity    TEXT NOT NULL,
    username    TEXT,
    password    TEXT,
    command     TEXT,
    url         TEXT,
    user_agent  TEXT,
    session_id  TEXT,
    client      TEXT,
    message     TEXT,
    payload_hash TEXT,
    payload_path TEXT,
    artex_lead  INTEGER NOT NULL DEFAULT 0,
    artex_reason TEXT,
    raw         TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts DESC);
CREATE INDEX IF NOT EXISTS idx_events_ip ON events(source_ip);
CREATE INDEX IF NOT EXISTS idx_events_service ON events(service);
CREATE INDEX IF NOT EXISTS idx_events_artex ON events(artex_lead);

CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token      TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alert_log (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    ts       TEXT NOT NULL,
    kind     TEXT NOT NULL,
    title    TEXT NOT NULL,
    body     TEXT NOT NULL,
    targets  TEXT NOT NULL DEFAULT '[]',
    ok       INTEGER NOT NULL DEFAULT 0,
    details  TEXT NOT NULL DEFAULT '[]',
    event_id INTEGER
);

CREATE TABLE IF NOT EXISTS offsets (
    path   TEXT PRIMARY KEY,
    inode  TEXT NOT NULL,
    offset INTEGER NOT NULL
);
"""


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def connect() -> sqlite3.Connection:
    path = config.db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path, timeout=15)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA busy_timeout=8000")
    try:
        con.execute("PRAGMA journal_mode=WAL")
    except sqlite3.OperationalError:
        pass
    return con


def default_settings() -> dict[str, Any]:
    return {
        "alert_enabled": True,
        "alert_urls": config.seed_alert_urls(),
        "instant_severity": "high",
        "digest_enabled": True,
        "digest_interval_minutes": config.digest_interval_minutes(),
        "retention_days": config.retention_days(),
        "payload_retention_days": config.payload_retention_days(),
        "last_digest_ts": "",
        "last_digest_id": 0,
    }


def init_db(con: sqlite3.Connection | None = None) -> None:
    own = con is None
    if own:
        con = connect()
    assert con is not None
    try:
        con.executescript(SCHEMA)
        existing = {row["key"] for row in con.execute("SELECT key FROM settings")}
        for key, value in default_settings().items():
            if key not in existing:
                if key == "last_digest_ts":
                    value = now_iso()
                elif key == "last_digest_id":
                    row = con.execute("SELECT COALESCE(MAX(id), 0) AS m FROM events").fetchone()
                    value = int(row["m"] or 0)
                set_setting(con, key, value)
        con.commit()
    finally:
        if own:
            con.close()


def get_setting(con: sqlite3.Connection, key: str, default: Any = None) -> Any:
    row = con.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    if row is None:
        return default
    try:
        return json.loads(row["value"])
    except (ValueError, TypeError):
        return row["value"]


def set_setting(con: sqlite3.Connection, key: str, value: Any) -> None:
    con.execute(
        "INSERT INTO settings(key, value) VALUES(?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, json.dumps(value, ensure_ascii=False)),
    )


def get_settings(con: sqlite3.Connection) -> dict[str, Any]:
    result = default_settings()
    for row in con.execute("SELECT key, value FROM settings"):
        try:
            result[row["key"]] = json.loads(row["value"])
        except (ValueError, TypeError):
            result[row["key"]] = row["value"]
    return result


def create_session(con: sqlite3.Connection, token: str, expires_at: str) -> None:
    con.execute(
        "INSERT OR REPLACE INTO sessions(token, created_at, expires_at) VALUES(?, ?, ?)",
        (token, now_iso(), expires_at),
    )


def session_valid(con: sqlite3.Connection, token: str) -> bool:
    if not token:
        return False
    row = con.execute("SELECT expires_at FROM sessions WHERE token = ?", (token,)).fetchone()
    if row is None:
        return False
    return str(row["expires_at"]) > now_iso()


def delete_session(con: sqlite3.Connection, token: str) -> None:
    con.execute("DELETE FROM sessions WHERE token = ?", (token,))


def purge_expired_sessions(con: sqlite3.Connection) -> int:
    cur = con.execute("DELETE FROM sessions WHERE expires_at <= ?", (now_iso(),))
    return cur.rowcount or 0


def log_alert(
    con: sqlite3.Connection,
    kind: str,
    title: str,
    body: str,
    targets: list[str],
    ok: bool,
    details: list[dict[str, Any]],
    event_id: int | None = None,
) -> None:
    con.execute(
        "INSERT INTO alert_log(ts, kind, title, body, targets, ok, details, event_id) "
        "VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
        (
            now_iso(),
            kind,
            title,
            body,
            json.dumps(targets, ensure_ascii=False),
            int(bool(ok)),
            json.dumps(details, ensure_ascii=False),
            event_id,
        ),
    )
    con.commit()


def insert_event(
    con: sqlite3.Connection,
    event: dict[str, Any],
    dedupe_key: str,
    artex_lead: bool,
    artex_reason: str | None,
) -> int | None:
    """Fügt ein Event ein. Gibt die neue ID oder None (Duplikat) zurück."""
    cur = con.execute(
        """
        INSERT OR IGNORE INTO events (
            dedupe_key, ts, received_at, source_ip, source_port, dest_port,
            service, action, severity, username, password, command, url,
            user_agent, session_id, client, message, payload_hash, payload_path,
            artex_lead, artex_reason, raw
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            dedupe_key,
            event.get("ts") or now_iso(),
            now_iso(),
            event.get("source_ip") or "",
            event.get("source_port"),
            event.get("dest_port"),
            event.get("service") or "unknown",
            event.get("action") or "event",
            event.get("severity") or "low",
            event.get("username"),
            event.get("password"),
            event.get("command"),
            event.get("url"),
            event.get("user_agent"),
            event.get("session_id"),
            event.get("client"),
            event.get("message"),
            event.get("payload_hash"),
            event.get("payload_path"),
            int(bool(artex_lead)),
            artex_reason,
            event.get("raw") or "",
        ),
    )
    if cur.rowcount == 0:
        return None
    return int(cur.lastrowid)
