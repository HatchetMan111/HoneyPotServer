#!/usr/bin/env python3
"""HTTP/HTTPS-Köder: protokolliert ALLE Pfade, Methoden, Header und Credentials.

OpenCanary loggt HTTP standardmäßig nur auf /index.html – Scanner, die /, /.env,
/wp-login.php usw. abklappern, tauchen dort kaum auf. Dieser kleine Decoy läuft
im Backend-Prozess (Ports 80/443) und schreibt normalisierte JSON-Zeilen in
eine eigene Logdatei, die der Collector wie Cowrie/OpenCanary einliest.
"""

from __future__ import annotations

import base64
import json
import re
import ssl
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import config

LOGIN_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Admin Login</title></head>
<body><h1>Administration</h1>
<form method="post" action="/index.html">
<p><label>Username <input name="username" autocomplete="off"></label></p>
<p><label>Password <input name="password" type="password"></label></p>
<p><button type="submit">Sign in</button></p>
</form></body></html>
""".encode("utf-8")

_LOG_LOCK = threading.Lock()
_ERROR_LOCK = threading.Lock()
_ERROR_COUNT = 0
_LAST_ERROR: str | None = None
_LAST_ERROR_AT: str | None = None
_USER_KEYS = {"username", "user", "userid", "login", "email", "account", "name"}
_PASS_KEYS = {"password", "pass", "passwd", "passwort", "pwd"}


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _record_error(stage: str, exc: BaseException) -> None:
    """Macht Fehler beim Loggen sichtbar (Journal + Health-Status)."""
    global _ERROR_COUNT, _LAST_ERROR, _LAST_ERROR_AT
    message = f"{stage}: {type(exc).__name__}: {exc}"[:500]
    with _ERROR_LOCK:
        _ERROR_COUNT += 1
        _LAST_ERROR = message
        _LAST_ERROR_AT = _now_iso()
    print(f"http-decoy: {message}", flush=True)


def health_status() -> dict[str, Any]:
    enabled = config.http_decoy_enabled()
    with _ERROR_LOCK:
        errors_total = _ERROR_COUNT
        last_error = _LAST_ERROR
        last_error_at = _LAST_ERROR_AT
    return {
        "enabled": enabled,
        "ports": config.http_decoy_ports() if enabled else [],
        "errors_total": errors_total,
        "last_error": last_error,
        "last_error_at": last_error_at,
    }


def _norm_key(key: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(key).lower())


def extract_credentials(
    path: str, headers: Any, body: bytes
) -> tuple[str | None, str | None]:
    """Zieht Benutzer/Passwort aus Query, Formular, JSON oder Basic-Auth."""
    username: str | None = None
    password: str | None = None

    def scan(mapping: dict[str, Any]) -> None:
        nonlocal username, password
        for key, value in mapping.items():
            if isinstance(value, (list, tuple)):
                value = value[0] if value else ""
            text = str(value)[:500].strip()
            if not text:
                continue
            nk = _norm_key(key)
            if username is None and nk in _USER_KEYS:
                username = text
            elif password is None and nk in _PASS_KEYS:
                password = text

    query = urlsplit(path).query
    if query:
        scan(parse_qs(query, keep_blank_values=False))

    if body:
        content_type = (headers.get("Content-Type") or "").lower()
        try:
            if "json" in content_type:
                parsed = json.loads(body.decode("utf-8", errors="replace"))
                if isinstance(parsed, dict):
                    scan(parsed)
            else:
                scan(parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=False))
        except (ValueError, TypeError):
            pass

    auth = headers.get("Authorization") or ""
    if auth.lower().startswith("basic "):
        try:
            raw = base64.b64decode(auth[6:].strip()).decode("utf-8", errors="replace")
            if ":" in raw:
                basic_user, basic_pass = raw.split(":", 1)
                if username is None:
                    username = basic_user[:500] or None
                if password is None:
                    password = basic_pass[:500] or None
        except Exception:
            pass
    return username, password


def build_event(
    *,
    client_ip: str,
    client_port: int | None,
    server_port: int,
    tls: bool,
    method: str,
    path: str,
    headers: Any,
    body: bytes,
) -> dict[str, Any]:
    method = method.upper()
    path = (path or "/")[:2000]
    host = (headers.get("Host") or "")[:500] if headers else ""
    user_agent = (headers.get("User-Agent") or "")[:1000] if headers else ""
    username, password = extract_credentials(path, headers, body)

    if username is not None or password is not None:
        action, severity = "login_failed", "medium"
        message = f"{method} {path} · Login-Versuch: {username or '?'} / {password or '?'}"
    elif method not in ("GET", "HEAD"):
        action, severity = "http_method", "low"
        message = f"{method} {path}"
    else:
        action, severity = "http_request", "low"
        message = f"{method} {path}"
    if host:
        message += f" (Host: {host})"
    return {
        "ts": _now_iso(),
        "source_ip": client_ip,
        "source_port": client_port,
        "dest_port": server_port,
        "service": "https" if tls else "http",
        "action": action,
        "severity": severity,
        "username": username,
        "password": password,
        "command": None,
        "url": path,
        "user_agent": user_agent or None,
        "session_id": None,
        "client": None,
        "message": message,
        "payload_hash": None,
        "payload_path": None,
    }


def append_event(event: dict[str, Any], path: Path | None = None) -> None:
    target = path or config.http_decoy_log_path()
    line = json.dumps(event, ensure_ascii=False)
    with _LOG_LOCK:
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")


class DecoyHandler(BaseHTTPRequestHandler):
    server_version = "Apache/2.4.57 (Debian)"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _handle(self, method: str) -> None:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        body = b""
        if 0 < length <= 65536:
            try:
                body = self.rfile.read(min(length, 8192))
            except OSError:
                body = b""
        try:
            event = build_event(
                client_ip=self.client_address[0],
                client_port=self.client_address[1] if len(self.client_address) > 1 else None,
                server_port=int(getattr(self.server, "decoy_port", 80)),
                tls=bool(getattr(self.server, "decoy_tls", False)),
                method=method,
                path=self.path,
                headers=self.headers,
                body=body,
            )
            append_event(event)
        except Exception as exc:
            _record_error("request", exc)

        status = 200 if method in ("GET", "HEAD") else 401
        if method not in ("GET", "HEAD", "POST"):
            status = 405
        try:
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(LOGIN_HTML)))
            self.send_header("Connection", "close")
            self.end_headers()
            if method != "HEAD":
                self.wfile.write(LOGIN_HTML)
        except OSError:
            pass
        self.close_connection = True

    def do_GET(self) -> None:  # noqa: N802
        self._handle("GET")

    def do_HEAD(self) -> None:  # noqa: N802
        self._handle("HEAD")

    def do_POST(self) -> None:  # noqa: N802
        self._handle("POST")

    def do_PUT(self) -> None:  # noqa: N802
        self._handle("PUT")

    def do_DELETE(self) -> None:  # noqa: N802
        self._handle("DELETE")

    def do_PATCH(self) -> None:  # noqa: N802
        self._handle("PATCH")

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._handle("OPTIONS")

    def do_TRACE(self) -> None:  # noqa: N802
        self._handle("TRACE")

    def __getattr__(self, name: str):
        # BaseHTTPRequestHandler sucht do_<METHOD>; ohne diesen Fallback landen
        # unbekannte Methoden (PROPFIND, CONNECT, …) als 501 ohne Logeintrag.
        if name.startswith("do_") and len(name) > 3:
            method = name[3:]

            def handler() -> None:
                self._handle(method)

            return handler
        raise AttributeError(name)


class DecoyServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple[str, int], tls: bool = False):
        self.decoy_port = address[1]
        self.decoy_tls = tls
        super().__init__(address, DecoyHandler)

    def handle_error(self, request: Any, client_address: Any) -> None:
        # TLS-Handshake-Fehler/abgebrochene Verbindungen nicht ins Journal spammen.
        return


def create_server(
    host: str,
    port: int,
    *,
    tls: bool = False,
    cert: Path | None = None,
    key: Path | None = None,
) -> DecoyServer:
    server = DecoyServer((host, port), tls=tls)
    server.decoy_port = int(server.server_address[1])
    if tls:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(cert or config.http_decoy_cert()), str(key or config.http_decoy_key()))
        server.socket = context.wrap_socket(
            server.socket, server_side=True, do_handshake_on_connect=False
        )
    return server


def start_decoy_servers() -> list[DecoyServer]:
    """Startet HTTP/HTTPS-Köder (Ports aus HONEYPOT_HTTP_DECOY_PORTS)."""
    servers: list[DecoyServer] = []
    if not config.http_decoy_enabled():
        return servers
    for port in config.http_decoy_ports():
        try:
            server = create_server("0.0.0.0", port, tls=(port == 443))
        except Exception as exc:
            _record_error(f"bind {port}", exc)
            continue
        thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.5},
            name=f"http-decoy-{port}",
            daemon=True,
        )
        thread.start()
        servers.append(server)
    return servers


def stop_decoy_servers(servers: list[DecoyServer]) -> None:
    for server in servers:
        try:
            server.shutdown()
            server.server_close()
        except Exception:
            pass
