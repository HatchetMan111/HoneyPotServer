#!/usr/bin/env python3
"""ARTEX-Hinweise: User-Agent-Fingerprints und Verhaltens-Korrelation.

Wichtig: Das sind nur Indizien (Konfidenz niedrig/mittel), kein Beweis.
ARTEX-Betreiber können User-Agents ändern, und `norma/` wird auch von
anderen norma-basierten Tools verwendet.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone

ARTEX_UA_PATTERNS: tuple[tuple[str, str], ...] = (
    ("artex-enrich/", "User-Agent artex-enrich/"),
    ("artex-selfupdate", "User-Agent artex-selfupdate"),
    ("norma/", "User-Agent norma/"),
)

BEHAVIOR_WINDOW_SECONDS = 600
BEHAVIOR_REASON = "Verhaltensmuster: mehrere Dienste in kurzem Zeitfenster"


def detect_ua(*texts: str | None) -> str | None:
    """Sucht ARTEX-/norma-User-Agent-Prefixe in beliebigen Textfeldern."""
    for text in texts:
        if not text:
            continue
        lowered = str(text).lower()
        for needle, label in ARTEX_UA_PATTERNS:
            if needle in lowered:
                return label
    return None


def annotate_event(event: dict) -> tuple[bool, str | None]:
    """Setzt artex_lead/artex_reason anhand von UA-Fingerprints."""
    reason = detect_ua(
        event.get("user_agent"),
        event.get("url"),
        event.get("client"),
        event.get("command"),
        event.get("raw"),
    )
    return (reason is not None, reason)


def _parse_ts(value: str) -> datetime | None:
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def apply_behavior(con: sqlite3.Connection, source_ip: str, ts: str) -> str | None:
    """Prüft, ob eine IP in kurzer Zeit mehrere Dienste angegriffen hat.

    Das aktuelle Ereignis muss bereits in der Tabelle stehen. Wenn die IP im
    Fenster (10 Minuten) mindestens 3 Ereignisse über mindestens 2 Dienste
    erzeugt hat, werden alle Ereignisse dieser IP im Fenster als artex_lead
    markiert (nur Indiz) und der Grund zurückgegeben.
    """
    if not source_ip:
        return None
    dt = _parse_ts(ts)
    if dt is None:
        return None
    cutoff = (dt - timedelta(seconds=BEHAVIOR_WINDOW_SECONDS)).strftime("%Y-%m-%dT%H:%M:%SZ")

    row = con.execute(
        "SELECT COUNT(*) AS n, COUNT(DISTINCT service) AS services FROM events "
        "WHERE source_ip = ? AND ts >= ? AND ts <= ?",
        (source_ip, cutoff, ts),
    ).fetchone()
    if row is None:
        return None
    if int(row["n"] or 0) < 3 or int(row["services"] or 0) < 2:
        return None

    con.execute(
        "UPDATE events SET artex_lead = 1, "
        "artex_reason = CASE WHEN artex_reason IS NULL OR artex_reason = '' "
        "THEN ? ELSE artex_reason || '; ' || ? END "
        "WHERE source_ip = ? AND ts >= ? AND ts <= ? AND artex_lead = 0",
        (BEHAVIOR_REASON, BEHAVIOR_REASON, source_ip, cutoff, ts),
    )
    return BEHAVIOR_REASON
