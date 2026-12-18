#!/usr/bin/env python3
"""HoneyPotServer – FastAPI-Backend: REST-API, Auth, Web-UI, Collector-Start."""

from __future__ import annotations

import csv
import io
import secrets
import threading
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from pydantic import BaseModel

import alerts
import collector
import config
import db
import http_decoy

SESSION_DAYS = 7
LOGIN_WINDOW_SECONDS = 300
LOGIN_MAX_FAILURES = 10
IP_EXPORT_MIN_EVENTS_DEFAULT = 1

_login_failures: dict[str, list[float]] = {}
_login_lock = threading.Lock()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    db.init_db()
    stop_event = threading.Event()
    thread: threading.Thread | None = None
    if config.collector_enabled():
        thread = threading.Thread(
            target=collector.run_loop,
            args=(stop_event,),
            name="honeypot-collector",
            daemon=True,
        )
        thread.start()
    decoy_servers = http_decoy.start_decoy_servers()
    try:
        yield
    finally:
        http_decoy.stop_decoy_servers(decoy_servers)
        stop_event.set()
        if thread is not None:
            thread.join(timeout=5)


app = FastAPI(
    title=config.APP_NAME,
    version=config.APP_VERSION,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    lifespan=lifespan,
)


# ── Auth ────────────────────────────────────────────────────────────────────
def require_auth(authorization: str | None = Header(default=None)) -> str:
    token = ""
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
    if not token:
        raise HTTPException(status_code=401, detail="Nicht angemeldet")
    con = db.connect()
    try:
        if not db.session_valid(con, token):
            raise HTTPException(status_code=401, detail="Sitzung abgelaufen oder ungültig")
    finally:
        con.close()
    return token


class LoginIn(BaseModel):
    password: str


class SettingsIn(BaseModel):
    alert_enabled: bool | None = None
    alert_urls: list[str] | None = None
    instant_severity: str | None = None
    digest_enabled: bool | None = None
    digest_interval_minutes: int | None = None
    retention_days: int | None = None
    payload_retention_days: int | None = None


class TestAlertIn(BaseModel):
    urls: list[str] | None = None


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso_ago(seconds: int) -> str:
    return (_now() - timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


@app.get("/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": config.APP_NAME,
        "version": config.APP_VERSION,
        "http_decoy": http_decoy.health_status(),
    }


@app.post("/api/login")
def login(payload: LoginIn, request: Request) -> dict[str, str]:
    password = config.ui_password()
    if not password:
        raise HTTPException(
            status_code=503,
            detail="UI-Passwort ist nicht konfiguriert (HONEYPOT_UI_PASSWORD).",
        )
    client = _client_ip(request)
    now = time.time()
    with _login_lock:
        failures = [t for t in _login_failures.get(client, []) if now - t < LOGIN_WINDOW_SECONDS]
        _login_failures[client] = failures
        if len(failures) >= LOGIN_MAX_FAILURES:
            raise HTTPException(
                status_code=429,
                detail="Zu viele Fehlversuche – bitte später erneut versuchen.",
            )
    if not secrets.compare_digest(
        (payload.password or "").encode("utf-8", "surrogatepass"),
        password.encode("utf-8", "surrogatepass"),
    ):
        with _login_lock:
            _login_failures.setdefault(client, []).append(now)
        raise HTTPException(status_code=401, detail="Falsches Passwort.")
    with _login_lock:
        _login_failures.pop(client, None)

    token = secrets.token_urlsafe(32)
    expires_at = (_now() + timedelta(days=SESSION_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
    con = db.connect()
    try:
        db.purge_expired_sessions(con)
        db.create_session(con, token, expires_at)
        con.commit()
    finally:
        con.close()
    return {"token": token, "expires_at": expires_at}


@app.post("/api/logout")
def logout(token: str = Depends(require_auth)) -> dict[str, bool]:
    con = db.connect()
    try:
        db.delete_session(con, token)
        con.commit()
    finally:
        con.close()
    return {"ok": True}


@app.get("/api/me")
def me(_token: str = Depends(require_auth)) -> dict[str, Any]:
    return {"ok": True, "app": config.APP_NAME, "version": config.APP_VERSION}


# ── Events & Statistik ──────────────────────────────────────────────────────
def _event_dict(row: Any, include_raw: bool = False) -> dict[str, Any]:
    item = dict(row)
    item["artex_lead"] = bool(item.get("artex_lead"))
    if not include_raw:
        item.pop("raw", None)
    return item


def _event_filters(
    service: str | None,
    severity: str | None,
    ip: str | None,
    artex: bool | None,
    q: str | None,
    hours: int | None,
) -> tuple[str, list[Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if service:
        clauses.append("service = ?")
        params.append(service)
    if severity:
        clauses.append("severity = ?")
        params.append(severity)
    if ip:
        clauses.append("source_ip = ?")
        params.append(ip)
    if artex is not None:
        clauses.append("artex_lead = ?")
        params.append(1 if artex else 0)
    if q:
        like = f"%{q}%"
        columns = (
            "source_ip",
            "service",
            "action",
            "username",
            "password",
            "command",
            "url",
            "user_agent",
            "message",
        )
        clauses.append("(" + " OR ".join(f"{col} LIKE ?" for col in columns) + ")")
        params.extend([like] * len(columns))
    if hours:
        clauses.append("ts >= ?")
        params.append(_iso_ago(hours * 3600))
    return ((" WHERE " + " AND ".join(clauses)) if clauses else ""), params


@app.get("/api/stats")
def stats(_token: str = Depends(require_auth)) -> dict[str, Any]:
    con = db.connect()
    try:
        cutoff24 = _iso_ago(24 * 3600)
        totals = con.execute(
            "SELECT COUNT(*) AS total, "
            "COALESCE(SUM(CASE WHEN ts >= ? THEN 1 ELSE 0 END), 0) AS events_24h, "
            "COALESCE(SUM(CASE WHEN artex_lead = 1 THEN 1 ELSE 0 END), 0) AS artex_total "
            "FROM events",
            (cutoff24,),
        ).fetchone()
        ips24 = con.execute(
            "SELECT COUNT(DISTINCT source_ip) AS n FROM events WHERE ts >= ?",
            (cutoff24,),
        ).fetchone()["n"]
        services = [
            {"service": row["service"], "count": row["count"]}
            for row in con.execute(
                "SELECT service, COUNT(*) AS count FROM events WHERE ts >= ? "
                "GROUP BY service ORDER BY count DESC, service ASC",
                (cutoff24,),
            )
        ]
        severities = {
            row["severity"]: row["count"]
            for row in con.execute("SELECT severity, COUNT(*) AS count FROM events GROUP BY severity")
        }
        top_attackers = [
            dict(row)
            for row in con.execute(
                "SELECT source_ip, COUNT(*) AS events, MAX(ts) AS last_seen, "
                "MAX(CASE severity WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END) AS severity_rank, "
                "SUM(CASE WHEN artex_lead = 1 THEN 1 ELSE 0 END) AS artex_leads "
                "FROM events WHERE ts >= ? GROUP BY source_ip "
                "ORDER BY events DESC, last_seen DESC LIMIT 5",
                (cutoff24,),
            )
        ]
        for item in top_attackers:
            item["artex_leads"] = int(item.get("artex_leads") or 0)
        recent = [
            _event_dict(row)
            for row in con.execute("SELECT * FROM events ORDER BY ts DESC, id DESC LIMIT 10")
        ]
        # Stunden-Timeline der letzten 24 Stunden
        start = (_now() - timedelta(hours=23)).replace(minute=0, second=0, microsecond=0)
        buckets = [
            {
                "hour": (start + timedelta(hours=i)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "count": 0,
            }
            for i in range(24)
        ]
        by_hour = {b["hour"][:13]: b for b in buckets}
        for row in con.execute(
            "SELECT substr(ts, 1, 13) AS h, COUNT(*) AS c FROM events WHERE ts >= ? GROUP BY h",
            (start.strftime("%Y-%m-%dT%H:%M:%SZ"),),
        ):
            bucket = by_hour.get(row["h"])
            if bucket is not None:
                bucket["count"] = row["c"]
        return {
            "total": int(totals["total"] or 0),
            "events_24h": int(totals["events_24h"] or 0),
            "unique_ips_24h": int(ips24 or 0),
            "artex_leads_total": int(totals["artex_total"] or 0),
            "services_24h": services,
            "severities": severities,
            "top_attackers_24h": top_attackers,
            "recent": recent,
            "timeline": buckets,
        }
    finally:
        con.close()


@app.get("/api/events")
def list_events(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    service: str | None = None,
    severity: str | None = None,
    ip: str | None = None,
    artex: bool | None = Query(default=None),
    q: str | None = Query(default=None, max_length=200),
    hours: int | None = Query(default=None, ge=1, le=8760),
    _token: str = Depends(require_auth),
) -> dict[str, Any]:
    where, params = _event_filters(service, severity, ip, artex, q, hours)
    con = db.connect()
    try:
        total = con.execute(f"SELECT COUNT(*) AS n FROM events{where}", params).fetchone()["n"]
        rows = con.execute(
            f"SELECT * FROM events{where} ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?",
            [*params, limit, offset],
        ).fetchall()
        return {
            "total": int(total),
            "limit": limit,
            "offset": offset,
            "items": [_event_dict(row) for row in rows],
        }
    finally:
        con.close()


@app.get("/api/events/{event_id}")
def get_event(event_id: int, _token: str = Depends(require_auth)) -> dict[str, Any]:
    con = db.connect()
    try:
        row = con.execute("SELECT * FROM events WHERE id = ?", (event_id,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Ereignis nicht gefunden.")
        return _event_dict(row, include_raw=True)
    finally:
        con.close()


@app.get("/api/attackers")
def list_attackers(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    _token: str = Depends(require_auth),
) -> dict[str, Any]:
    con = db.connect()
    try:
        total = con.execute("SELECT COUNT(DISTINCT source_ip) AS n FROM events").fetchone()["n"]
        rows = con.execute(
            "SELECT source_ip, COUNT(*) AS events, MIN(ts) AS first_seen, MAX(ts) AS last_seen, "
            "GROUP_CONCAT(DISTINCT service) AS services, "
            "SUM(CASE WHEN artex_lead = 1 THEN 1 ELSE 0 END) AS artex_leads, "
            "MAX(CASE severity WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END) AS severity_rank "
            "FROM events GROUP BY source_ip ORDER BY events DESC, last_seen DESC LIMIT ? OFFSET ?",
            (limit, offset),
        ).fetchall()
        items: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["services"] = sorted(
                {s for s in str(item.get("services") or "").split(",") if s}
            )
            item["artex_leads"] = int(item.get("artex_leads") or 0)
            items.append(item)
        return {"total": int(total), "limit": limit, "offset": offset, "items": items}
    finally:
        con.close()


@app.get("/api/attackers/{ip}")
def get_attacker(
    ip: str,
    event_limit: int = Query(100, ge=1, le=1000),
    event_offset: int = Query(0, ge=0),
    _token: str = Depends(require_auth),
) -> dict[str, Any]:
    con = db.connect()
    try:
        summary = con.execute(
            "SELECT source_ip, COUNT(*) AS events, MIN(ts) AS first_seen, MAX(ts) AS last_seen, "
            "SUM(CASE WHEN artex_lead = 1 THEN 1 ELSE 0 END) AS artex_leads, "
            "MAX(CASE severity WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END) AS severity_rank "
            "FROM events WHERE source_ip = ? GROUP BY source_ip",
            (ip,),
        ).fetchone()
        if summary is None:
            raise HTTPException(status_code=404, detail="Keine Ereignisse für diese IP.")
        service_counts = [
            {"service": row["service"], "count": row["count"]}
            for row in con.execute(
                "SELECT service, COUNT(*) AS count FROM events WHERE source_ip = ? "
                "GROUP BY service ORDER BY count DESC, service ASC",
                (ip,),
            )
        ]
        top_usernames = [
            {"username": row["username"], "count": row["count"]}
            for row in con.execute(
                "SELECT username, COUNT(*) AS count FROM events WHERE source_ip = ? "
                "AND username IS NOT NULL AND username != '' "
                "GROUP BY username ORDER BY count DESC LIMIT 10",
                (ip,),
            )
        ]
        events = [
            _event_dict(row)
            for row in con.execute(
                "SELECT * FROM events WHERE source_ip = ? ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?",
                (ip, event_limit, event_offset),
            )
        ]
        summary_dict = dict(summary)
        summary_dict["artex_leads"] = int(summary_dict.get("artex_leads") or 0)
        events_total = int(summary_dict.get("events") or 0)
        return {
            "ip": ip,
            "summary": summary_dict,
            "services": service_counts,
            "top_usernames": top_usernames,
            "events": events,
            "events_total": events_total,
            "events_limit": event_limit,
            "events_offset": event_offset,
            "events_truncated": event_offset + len(events) < events_total,
        }
    finally:
        con.close()


# ── Einstellungen & Alerts ──────────────────────────────────────────────────
@app.get("/api/settings")
def get_settings(_token: str = Depends(require_auth)) -> dict[str, Any]:
    con = db.connect()
    try:
        settings = db.get_settings(con)
        settings.pop("last_digest_ts", None)
        settings.pop("last_digest_id", None)
        return settings
    finally:
        con.close()


@app.put("/api/settings")
def update_settings(payload: SettingsIn, _token: str = Depends(require_auth)) -> dict[str, Any]:
    con = db.connect()
    try:
        old = db.get_settings(con)
        updates: dict[str, Any] = {}
        if payload.alert_enabled is not None:
            updates["alert_enabled"] = bool(payload.alert_enabled)
        if payload.alert_urls is not None:
            urls: list[str] = []
            for raw in payload.alert_urls:
                url = str(raw).strip()
                if not url:
                    continue
                if len(urls) >= 20:
                    raise HTTPException(status_code=400, detail="Maximal 20 Alert-URLs.")
                if url in urls:
                    continue
                if not alerts.validate_alert_url(url):
                    raise HTTPException(
                        status_code=400,
                        detail=f"Ungültige Apprise-URL: {alerts.mask_url(url)}",
                    )
                urls.append(url)
            updates["alert_urls"] = urls
        if payload.instant_severity is not None:
            severity = payload.instant_severity.strip().lower()
            if severity not in ("low", "medium", "high"):
                raise HTTPException(
                    status_code=400,
                    detail="instant_severity muss low, medium oder high sein.",
                )
            updates["instant_severity"] = severity
        if payload.digest_enabled is not None:
            updates["digest_enabled"] = bool(payload.digest_enabled)
        if payload.digest_interval_minutes is not None:
            if not 1 <= payload.digest_interval_minutes <= 1440:
                raise HTTPException(
                    status_code=400, detail="digest_interval_minutes muss 1–1440 sein."
                )
            updates["digest_interval_minutes"] = payload.digest_interval_minutes
        if payload.retention_days is not None:
            if not 1 <= payload.retention_days <= 3650:
                raise HTTPException(status_code=400, detail="retention_days muss 1–3650 sein.")
            updates["retention_days"] = payload.retention_days
        if payload.payload_retention_days is not None:
            if not 1 <= payload.payload_retention_days <= 3650:
                raise HTTPException(
                    status_code=400, detail="payload_retention_days muss 1–3650 sein."
                )
            updates["payload_retention_days"] = payload.payload_retention_days
        if "alert_urls" in updates and not old.get("alert_urls") and updates["alert_urls"]:
            updates["last_digest_ts"] = db.now_iso()
            row = con.execute("SELECT COALESCE(MAX(id), 0) AS m FROM events").fetchone()
            updates["last_digest_id"] = int(row["m"] or 0)
        for key, value in updates.items():
            db.set_setting(con, key, value)
        con.commit()
        result = db.get_settings(con)
        result.pop("last_digest_ts", None)
        result.pop("last_digest_id", None)
        return result
    finally:
        con.close()


@app.post("/api/settings/test-alert")
def test_alert(
    payload: TestAlertIn | None = None, _token: str = Depends(require_auth)
) -> dict[str, Any]:
    urls: list[str] | None = None
    if payload is not None and payload.urls is not None:
        urls = [str(u).strip() for u in payload.urls if str(u).strip()]
        for url in urls:
            if not alerts.validate_alert_url(url):
                raise HTTPException(
                    status_code=400, detail=f"Ungültige Apprise-URL: {alerts.mask_url(url)}"
                )
    con = db.connect()
    try:
        return alerts.AlertManager().test_alert(con, urls=urls)
    finally:
        con.close()


@app.get("/api/alert-log")
def alert_log(
    limit: int = Query(20, ge=1, le=100), _token: str = Depends(require_auth)
) -> dict[str, Any]:
    import json

    con = db.connect()
    try:
        items: list[dict[str, Any]] = []
        for row in con.execute(
            "SELECT id, ts, kind, title, body, targets, ok, details, event_id "
            "FROM alert_log ORDER BY ts DESC, id DESC LIMIT ?",
            (limit,),
        ):
            item = dict(row)
            item["ok"] = bool(item.get("ok"))
            for field in ("targets", "details"):
                try:
                    item[field] = json.loads(item.get(field) or "[]")
                except (ValueError, TypeError):
                    item[field] = []
            items.append(item)
        return {"items": items}
    finally:
        con.close()


# ── Export ──────────────────────────────────────────────────────────────────
CSV_COLUMNS = [
    "id",
    "ts",
    "source_ip",
    "source_port",
    "dest_port",
    "service",
    "action",
    "severity",
    "username",
    "password",
    "command",
    "url",
    "user_agent",
    "session_id",
    "client",
    "message",
    "payload_hash",
    "artex_lead",
    "artex_reason",
]


def _csv_safe(value: Any) -> Any:
    """Neutralisiert CSV-Formel-Injection (Excel/LibreOffice) in Zellwerten."""
    if not isinstance(value, str):
        return value
    if value and value[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


@app.get("/api/export/events.csv")
def export_events_csv(
    service: str | None = None,
    severity: str | None = None,
    ip: str | None = None,
    artex: bool | None = Query(default=None),
    q: str | None = Query(default=None, max_length=200),
    hours: int | None = Query(default=None, ge=1, le=8760),
    _token: str = Depends(require_auth),
) -> Response:
    where, params = _event_filters(service, severity, ip, artex, q, hours)

    def rows():
        con = db.connect()
        try:
            buffer = io.StringIO()
            writer = csv.writer(buffer)
            writer.writerow(CSV_COLUMNS)
            yield "\ufeff" + buffer.getvalue()
            for row in con.execute(
                f"SELECT * FROM events{where} ORDER BY ts DESC, id DESC", params
            ):
                buffer.seek(0)
                buffer.truncate(0)
                item = _event_dict(row)
                writer.writerow(
                    [
                        _csv_safe(item.get(col, "")) if item.get(col) is not None else ""
                        for col in CSV_COLUMNS
                    ]
                )
                yield buffer.getvalue()
        finally:
            con.close()

    return StreamingResponse(
        rows(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="honeypot-events.csv"'},
    )


@app.get("/api/export/ips.txt")
def export_ips(
    min_events: int = Query(IP_EXPORT_MIN_EVENTS_DEFAULT, ge=1, le=1000),
    _token: str = Depends(require_auth),
) -> Response:
    con = db.connect()
    try:
        rows = con.execute(
            "SELECT source_ip, COUNT(*) AS count FROM events GROUP BY source_ip "
            "HAVING count >= ? ORDER BY count DESC, source_ip ASC",
            (min_events,),
        ).fetchall()
        content = "\n".join(str(row["source_ip"]) for row in rows)
        if content:
            content += "\n"
        return Response(
            content=content,
            media_type="text/plain; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="honeypot-attacker-ips.txt"'},
        )
    finally:
        con.close()


# ── Frontend (SPA) ──────────────────────────────────────────────────────────
@app.get("/", include_in_schema=False)
def index() -> Response:
    target = config.STATIC_DIR / "index.html"
    if target.is_file():
        return FileResponse(target)
    return JSONResponse(
        {"detail": "Frontend nicht gebaut (app/static/index.html fehlt)."},
        status_code=404,
    )


@app.get("/{full_path:path}", include_in_schema=False)
def static_or_spa(full_path: str) -> Response:
    if full_path.startswith("api/") or full_path == "health":
        raise HTTPException(status_code=404, detail="Not Found")
    static_root = config.STATIC_DIR.resolve()
    candidate = (static_root / full_path).resolve()
    try:
        candidate.relative_to(static_root)
    except ValueError:
        raise HTTPException(status_code=404, detail="Not Found")
    if candidate.is_file():
        return FileResponse(candidate)
    index_file = static_root / "index.html"
    if index_file.is_file():
        return FileResponse(index_file)
    raise HTTPException(status_code=404, detail="Not Found")
