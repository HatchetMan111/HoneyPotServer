#!/usr/bin/env python3
"""Collector: tailt Cowrie-/OpenCanary-JSON-Logs, normalisiert, speichert,
markiert ARTEX-Hinweise und stößt Alerts an."""

from __future__ import annotations

import hashlib
import sqlite3
import threading
import time
import traceback
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import artex
import config
import db
from alerts import AlertManager
from parsers import parse_line


class Collector:
    def __init__(self, alerts: AlertManager | None = None) -> None:
        self.alerts = alerts

    def _read_new_lines(
        self, con: sqlite3.Connection, path: Path
    ) -> tuple[list[str], str, int] | None:
        """Liest vollständige neue Zeilen seit dem gespeicherten Offset."""
        try:
            if not path.is_file():
                return None
            stat = path.stat()
        except OSError:
            return None
        inode = str(stat.st_ino)
        offset = 0
        row = con.execute(
            "SELECT inode, offset FROM offsets WHERE path = ?", (str(path),)
        ).fetchone()
        if row is not None and str(row["inode"]) == inode:
            old = int(row["offset"] or 0)
            if 0 <= old <= stat.st_size:
                offset = old
        try:
            with path.open("rb") as handle:
                handle.seek(offset)
                chunk = handle.read()
        except OSError:
            return None
        if not chunk:
            return None
        last_newline = chunk.rfind(b"\n")
        if last_newline < 0:
            # Noch keine vollständige Zeile – Offset bleibt stehen.
            return None
        complete = chunk[: last_newline + 1]
        new_offset = offset + len(complete)
        text = complete.decode("utf-8", errors="replace")
        lines = [line for line in text.splitlines() if line.strip()]
        return lines, inode, new_offset

    def process_lines(
        self, con: sqlite3.Connection, source: str, lines: list[str]
    ) -> list[dict[str, Any]]:
        events: list[dict[str, Any]] = []
        for line in lines:
            event = parse_line(line, source)
            if event is None:
                continue
            dedupe_key = hashlib.sha256(
                f"{source}|{line}".encode("utf-8", errors="replace")
            ).hexdigest()
            lead, reason = artex.annotate_event(event)
            event_id = db.insert_event(con, event, dedupe_key, lead, reason)
            if event_id is None:
                continue
            event["id"] = event_id
            event["artex_lead"] = lead
            event["artex_reason"] = reason
            if not lead:
                behavior = artex.apply_behavior(
                    con, event.get("source_ip") or "", event.get("ts") or ""
                )
                if behavior:
                    event["artex_lead"] = True
                    event["artex_reason"] = behavior
            con.commit()
            events.append(event)
            if self.alerts is not None:
                try:
                    self.alerts.notify_immediate(con, event)
                except Exception:
                    traceback.print_exc()
        return events

    def poll_once(self, con: sqlite3.Connection) -> list[dict[str, Any]]:
        all_events: list[dict[str, Any]] = []
        sources = (
            ("cowrie", config.cowrie_log_path()),
            ("opencanary", config.opencanary_log_path()),
            ("http", config.http_decoy_log_path()),
        )
        for source, path in sources:
            result = self._read_new_lines(con, path)
            if result is None:
                continue
            lines, inode, new_offset = result
            events = self.process_lines(con, source, lines)
            con.execute(
                "INSERT INTO offsets(path, inode, offset) VALUES(?, ?, ?) "
                "ON CONFLICT(path) DO UPDATE SET inode = excluded.inode, offset = excluded.offset",
                (str(path), inode, new_offset),
            )
            con.commit()
            all_events.extend(events)
        return all_events

    def cleanup(self, con: sqlite3.Connection, now: datetime | None = None) -> dict[str, int]:
        """Löscht alte Events/Alerts/Sessions und alte Cowrie-Payloads."""
        settings = db.get_settings(con)
        try:
            retention = max(1, int(settings.get("retention_days") or 30))
        except (TypeError, ValueError):
            retention = 30
        try:
            payload_days = max(1, int(settings.get("payload_retention_days") or 7))
        except (TypeError, ValueError):
            payload_days = 7
        now = now or datetime.now(timezone.utc)
        event_cutoff = (now - timedelta(days=retention)).strftime("%Y-%m-%dT%H:%M:%SZ")
        cur = con.execute("DELETE FROM events WHERE ts < ?", (event_cutoff,))
        events_deleted = cur.rowcount or 0
        cur = con.execute("DELETE FROM alert_log WHERE ts < ?", (event_cutoff,))
        alerts_deleted = cur.rowcount or 0
        sessions_deleted = db.purge_expired_sessions(con)
        con.commit()

        payloads_deleted = 0
        downloads = config.cowrie_downloads_dir()
        payload_cutoff = (now - timedelta(days=payload_days)).timestamp()
        if downloads.is_dir():
            try:
                for entry in downloads.iterdir():
                    try:
                        if entry.is_symlink() or not entry.is_file():
                            continue
                        if entry.stat().st_mtime < payload_cutoff:
                            entry.unlink()
                            payloads_deleted += 1
                    except OSError:
                        continue
            except OSError:
                pass
        return {
            "events": events_deleted,
            "alerts": alerts_deleted,
            "sessions": sessions_deleted,
            "payloads": payloads_deleted,
        }


def run_loop(stop_event: threading.Event) -> None:
    """Hintergrund-Schleife: pollen, Digest prüfen, stündlich aufräumen."""
    manager = AlertManager()
    collector = Collector(alerts=manager)
    con = db.connect()
    last_cleanup = 0.0
    try:
        while not stop_event.is_set():
            try:
                collector.poll_once(con)
                manager.process_digest(con)
                now = time.time()
                if now - last_cleanup >= 300:
                    collector.cleanup(con)
                    last_cleanup = now
            except Exception:
                traceback.print_exc()
                try:
                    con.rollback()
                except sqlite3.Error:
                    pass
            stop_event.wait(config.poll_interval())
    finally:
        con.close()
