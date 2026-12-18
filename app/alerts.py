#!/usr/bin/env python3
"""Alerts: Sofortmeldung bei schweren Ereignissen, Digest für den Rest.

Versand über Apprise (ntfy, Telegram, E-Mail, Home-Assistant-Webhook, …).
"""

from __future__ import annotations

import hashlib
import sqlite3
from collections import Counter
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from apprise import Apprise, NotifyFormat

import db

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}
DIGEST_LIMIT = 1000

ACTION_LABELS = {
    "login_failed": "Login-Versuch",
    "login_success": "Login akzeptiert (Köder)",
    "login_attempt": "Login-Versuch",
    "command": "Befehl",
    "command_failed": "Befehl (unbekannt)",
    "http_request": "HTTP-Anfrage",
    "http_method": "HTTP-Methode",
    "http_redirect": "HTTP-Redirect",
    "connect": "Verbindung",
    "client_version": "Client-Version",
    "file_download": "Datei-Download",
    "file_upload": "Datei-Upload",
    "tcp_forward": "TCP-Weiterleitung",
    "redis_command": "Redis-Befehl",
    "proxy_request": "Proxy-Anfrage",
    "scan": "Portscan",
    "event": "Ereignis",
}


def severity_rank(value: str | None) -> int:
    return SEVERITY_RANK.get(str(value or "low").lower(), 1)


def mask_url(url: str) -> str:
    """Maskiert eine Apprise-URL vollständig für Logs/UI.

    Bei vielen Apprise-Schemata (Join, IFTTT, CallMeBot, …) steckt das Secret
    direkt im Hostnamen – deshalb wird nur das Schema plus ein kurzer,
    nicht umkehrbarer Fingerprint zur Unterscheidung angezeigt.
    """
    try:
        scheme = urlsplit(url).scheme.lower()
    except ValueError:
        scheme = ""
    if not scheme:
        return "…"
    digest = hashlib.sha256(url.encode("utf-8", errors="replace")).hexdigest()[:8]
    return f"{scheme}://…#{digest}"


def validate_alert_url(url: str) -> bool:
    text = (url or "").strip()
    if not text or "://" not in text or len(text) > 2048:
        return False
    try:
        return bool(Apprise().add(text))
    except Exception:
        return False


def send_via_apprise(urls: list[str], title: str, body: str) -> list[dict[str, Any]]:
    """Sendet einzeln an jede URL, damit der Status pro Ziel sichtbar ist."""
    results: list[dict[str, Any]] = []
    for raw in urls:
        url = (raw or "").strip()
        if not url:
            continue
        entry: dict[str, Any] = {"target": mask_url(url), "ok": False, "error": None}
        try:
            ap = Apprise()
            if not ap.add(url):
                entry["error"] = "URL nicht erkannt"
            elif ap.notify(title=title, body=body, body_format=NotifyFormat.TEXT):
                entry["ok"] = True
            else:
                entry["error"] = "Zustellung fehlgeschlagen"
        except Exception as exc:  # Apprise/Netzwerkfehler dürfen den Collector nicht killen
            entry["error"] = f"{type(exc).__name__}: {exc}"[:300]
        results.append(entry)
    return results


def _detail(event: dict[str, Any]) -> str:
    if event.get("command"):
        return f"Befehl: {event['command']}"
    if event.get("username") or event.get("password"):
        return f"Zugangsdaten: {event.get('username') or '?'} / {event.get('password') or '?'}"
    if event.get("url"):
        return f"URL: {event['url']}"
    return str(event.get("message") or event.get("action") or "")


def format_event_alert(event: dict[str, Any]) -> tuple[str, str]:
    service = str(event.get("service") or "unknown")
    action = str(event.get("action") or "event")
    label = ACTION_LABELS.get(action, action)
    title = f"🕵️ HonigWacht · {service.upper()} · {label}"

    ip = str(event.get("source_ip") or "?")
    if event.get("source_port"):
        ip = f"{ip}:{event['source_port']}"
    lines = [f"IP:        {ip}", f"Zeit:      {event.get('ts')}"]
    if event.get("dest_port"):
        lines.append(f"Dienst:    {service} (Port {event['dest_port']})")
    else:
        lines.append(f"Dienst:    {service}")
    lines.append(f"Aktion:    {action}")
    if event.get("message"):
        lines.append(f"Details:   {event['message']}")
    if event.get("username"):
        lines.append(f"Benutzer:  {event['username']}")
    if event.get("password"):
        lines.append(f"Passwort:  {event['password']}")
    if event.get("command"):
        lines.append(f"Befehl:    {event['command']}")
    if event.get("url"):
        lines.append(f"URL:       {event['url']}")
    if event.get("user_agent"):
        lines.append(f"User-Agent: {event['user_agent']}")
    if event.get("payload_hash"):
        lines.append(f"Payload:   SHA-256 {event['payload_hash']}")
    if event.get("session_id"):
        lines.append(f"Session:   {event['session_id']}")
    if event.get("artex_lead"):
        reason = event.get("artex_reason") or "Muster erkannt"
        lines.append(f"ARTEX-Hinweis: {reason} – nur ein Indiz, kein Beweis")
    return title, "\n".join(lines)


def format_digest(events: list[dict[str, Any]]) -> tuple[str, str]:
    count = len(events)
    ips = Counter(str(e.get("source_ip") or "?") for e in events)
    services = Counter(str(e.get("service") or "unknown") for e in events)
    artex = sum(1 for e in events if e.get("artex_lead"))
    first_ts = events[0].get("ts")
    last_ts = events[-1].get("ts")
    title = f"🕵️ HonigWacht · Digest: {count} Ereignisse von {len(ips)} IPs"
    lines = [
        f"Zeitraum:   {first_ts} – {last_ts}",
        f"Ereignisse: {count} · IPs: {len(ips)} · ARTEX-Hinweise: {artex}",
        "Dienste:    " + ", ".join(f"{svc} {n}" for svc, n in services.most_common(8)),
        "Top-IPs:",
    ]
    for ip, n in ips.most_common(5):
        lines.append(f"  - {ip} ({n})")
    lines.append("Beispiele:")
    for event in events[-5:]:
        lines.append(
            f"  [{event.get('ts')}] {event.get('source_ip')} · {event.get('service')} · "
            f"{event.get('action')} · {_detail(event)}"
        )
    body = "\n".join(lines)
    if len(body) > 4000:
        body = body[:3990] + "\n…"
    return title, body


def _parse_ts(value: str) -> datetime | None:
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


class AlertManager:
    """Versendet Sofortalarme und gebündelte Digests anhand der Einstellungen."""

    def notify_immediate(self, con: sqlite3.Connection, event: dict[str, Any]) -> bool:
        settings = db.get_settings(con)
        if not settings.get("alert_enabled", True):
            return False
        urls = [u for u in (settings.get("alert_urls") or []) if str(u).strip()]
        if not urls:
            return False
        threshold = severity_rank(settings.get("instant_severity"))
        if severity_rank(event.get("severity")) < threshold:
            return False
        title, body = format_event_alert(event)
        results = send_via_apprise(urls, title, body)
        ok = any(r["ok"] for r in results)
        db.log_alert(
            con,
            "instant",
            title,
            body,
            [mask_url(u) for u in urls],
            ok,
            results,
            event.get("id") if isinstance(event.get("id"), int) else None,
        )
        return ok

    def process_digest(self, con: sqlite3.Connection, now: datetime | None = None) -> bool:
        def max_event_id() -> int:
            row = con.execute("SELECT COALESCE(MAX(id), 0) AS m FROM events").fetchone()
            return int(row["m"] or 0)

        now = now or datetime.now(timezone.utc)
        now_s = now.strftime("%Y-%m-%dT%H:%M:%SZ")
        settings = db.get_settings(con)
        last = str(settings.get("last_digest_ts") or "")
        if not last:
            db.set_setting(con, "last_digest_ts", now_s)
            db.set_setting(con, "last_digest_id", max_event_id())
            con.commit()
            return False
        last_dt = _parse_ts(last)
        if last_dt is None:
            db.set_setting(con, "last_digest_ts", now_s)
            db.set_setting(con, "last_digest_id", max_event_id())
            con.commit()
            return False
        try:
            interval = max(1, int(settings.get("digest_interval_minutes") or 10))
        except (TypeError, ValueError):
            interval = 10
        if (now - last_dt).total_seconds() < interval * 60:
            return False

        try:
            cursor = int(settings.get("last_digest_id") or 0)
        except (TypeError, ValueError):
            cursor = 0
        urls = [u for u in (settings.get("alert_urls") or []) if str(u).strip()]
        threshold = severity_rank(settings.get("instant_severity"))
        digest_sevs = [s for s in ("low", "medium", "high") if severity_rank(s) < threshold]
        if (
            not settings.get("alert_enabled", True)
            or not settings.get("digest_enabled", True)
            or not urls
            or not digest_sevs
        ):
            db.set_setting(con, "last_digest_ts", now_s)
            db.set_setting(con, "last_digest_id", max_event_id())
            con.commit()
            return False

        placeholders = ",".join("?" for _ in digest_sevs)
        rows = con.execute(
            "SELECT id, ts, source_ip, service, action, severity, username, password, "
            "command, url, user_agent, message, artex_lead, artex_reason FROM events "
            f"WHERE id > ? AND severity IN ({placeholders}) "
            "ORDER BY id ASC LIMIT ?",
            (cursor, *digest_sevs, DIGEST_LIMIT),
        ).fetchall()
        events = []
        for row in rows:
            item = dict(row)
            item["artex_lead"] = bool(item.get("artex_lead"))
            events.append(item)
        if not events:
            db.set_setting(con, "last_digest_ts", now_s)
            db.set_setting(con, "last_digest_id", max_event_id())
            con.commit()
            return False

        title, body = format_digest(events)
        results = send_via_apprise(urls, title, body)
        ok = any(r["ok"] for r in results)
        db.log_alert(con, "digest", title, body, [mask_url(u) for u in urls], ok, results)
        if ok:
            # Cursor erst nach erfolgreicher Zustellung weiterziehen. Bei
            # Teilbatches (Limit erreicht) bleibt der Zeit-Cursor stehen, damit
            # der nächste Lauf die restlichen Ereignisse sofort versendet.
            db.set_setting(con, "last_digest_id", int(events[-1]["id"]))
            if len(events) < DIGEST_LIMIT:
                db.set_setting(con, "last_digest_ts", now_s)
        con.commit()
        return ok

    def test_alert(
        self, con: sqlite3.Connection, urls: list[str] | None = None
    ) -> dict[str, Any]:
        settings = db.get_settings(con)
        source = urls if urls is not None else (settings.get("alert_urls") or [])
        targets = [str(u).strip() for u in source if str(u).strip()]
        if not targets:
            return {"ok": False, "results": [], "message": "Keine Alert-URLs konfiguriert."}
        title = "🕵️ HoneyPotServer · Testalarm"
        body = (
            "Testalarm von HoneyPotServer\n"
            f"Zeit: {db.now_iso()}\n"
            "Wenn du das liest, funktionieren die Alerts."
        )
        results = send_via_apprise(targets, title, body)
        ok = any(r["ok"] for r in results)
        db.log_alert(con, "test", title, body, [mask_url(u) for u in targets], ok, results)
        message = "" if ok else "Zustellung fehlgeschlagen – URL/Netzwerk prüfen."
        return {"ok": ok, "results": results, "message": message}
