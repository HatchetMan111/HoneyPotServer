#!/usr/bin/env python3
"""Parser für Cowrie- und OpenCanary-JSON-Logs.

Normalisiert beide Quellen auf ein gemeinsames Event-Schema:
  ts, source_ip, source_port, dest_port, service, action, severity,
  username, password, command, url, user_agent, session_id, client,
  message, payload_hash, payload_path
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any

IGNORED_COWRIE_EVENTS = {
    "cowrie.session.closed",
    "cowrie.log.closed",
    "cowrie.client.kex",
    "cowrie.client.fingerprint",
    "cowrie.client.size",
    "cowrie.client.var",
    "cowrie.session.params",
}

PORT_SERVICE = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    69: "tftp",
    80: "http",
    110: "pop3",
    123: "ntp",
    143: "imap",
    161: "snmp",
    443: "https",
    445: "smb",
    1433: "mssql",
    3306: "mysql",
    3389: "rdp",
    5060: "sip",
    5900: "vnc",
    6379: "redis",
    8080: "http",
    27017: "mongodb",
}

# logtype -> (service, action, severity)
OPENCANARY_LOGTYPES: dict[int, tuple[str, str, str]] = {
    2000: ("ftp", "login_failed", "medium"),
    2001: ("ftp", "login_attempt", "medium"),
    3000: ("http", "http_request", "low"),
    3001: ("http", "login_failed", "medium"),
    3002: ("http", "http_request", "low"),
    3003: ("http", "http_request", "low"),
    4000: ("ssh", "connect", "low"),
    4001: ("ssh", "client_version", "low"),
    4002: ("ssh", "login_failed", "medium"),
    5000: ("smb", "file_open", "medium"),
    5001: ("portscan", "scan", "low"),
    5002: ("portscan", "scan", "low"),
    5003: ("portscan", "scan", "low"),
    5004: ("portscan", "scan", "low"),
    5005: ("portscan", "scan", "low"),
    6001: ("telnet", "login_failed", "medium"),
    6002: ("telnet", "connect", "low"),
    7001: ("httpproxy", "proxy_request", "medium"),
    8001: ("mysql", "login_failed", "medium"),
    9001: ("mssql", "login_failed", "medium"),
    9002: ("mssql", "login_failed", "medium"),
    9003: ("mysql", "connect", "low"),
    10001: ("tftp", "tftp_request", "low"),
    11001: ("ntp", "ntp_request", "low"),
    12001: ("vnc", "login_failed", "medium"),
    13001: ("snmp", "snmp_request", "low"),
    14001: ("rdp", "login_failed", "medium"),
    15001: ("sip", "sip_request", "low"),
    16001: ("git", "clone_request", "low"),
    17001: ("redis", "redis_command", "medium"),
    18001: ("tcpbanner", "connect", "low"),
    18002: ("tcpbanner", "connect", "low"),
    18003: ("tcpbanner", "data", "low"),
    18004: ("tcpbanner", "data", "low"),
    18005: ("tcpbanner", "data", "low"),
    19001: ("llmnr", "query", "low"),
    20001: ("mongodb", "login_failed", "medium"),
}

REDIS_HIGH_RISK = {"FLUSHALL", "FLUSHDB", "CONFIG", "EVAL", "SLAVEOF", "REPLICAOF", "SHUTDOWN"}


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _iso_utc(value: Any) -> str:
    """Wandelt ISO-/Log-Zeitstempel in 'YYYY-MM-DDTHH:MM:SSZ' (UTC) um."""
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except (OverflowError, OSError, ValueError):
            return _now_iso()
    if isinstance(value, str):
        text = value.strip()
        if text:
            iso = text[:-1] + "+00:00" if text.endswith("Z") else text
            try:
                dt = datetime.fromisoformat(iso)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            except ValueError:
                pass
            for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
                try:
                    dt = datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
                    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
                except ValueError:
                    continue
    return _now_iso()


def _s(value: Any, max_len: int = 4000) -> str | None:
    if value is None:
        return None
    if isinstance(value, bytes):
        text = value.decode("utf-8", errors="replace")
    else:
        text = str(value)
    text = text.strip()
    if not text:
        return None
    return text[:max_len]


def _i(value: Any) -> int | None:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    return number


def _norm_key(key: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(key).lower())


def _dget(data: dict, *names: str) -> Any:
    norm = {_norm_key(k): v for k, v in data.items()}
    for name in names:
        if name in norm and norm[name] not in (None, ""):
            return norm[name]
    return None


def _extract_creds(data: dict) -> tuple[str | None, str | None, str | None]:
    username = password = user_agent = None
    for key, value in data.items():
        nk = _norm_key(key)
        text = _s(value, 1000)
        if text is None:
            continue
        if username is None and nk in ("username", "user", "userid", "login", "account"):
            username = text
        elif password is None and nk in ("password", "pass", "passwd", "vncpassword", "passwort"):
            password = text
        elif user_agent is None and nk in ("useragent", "useragents", "httpuseragent"):
            user_agent = text
    return username, password, user_agent


def _base(service: str, action: str, severity: str, message: str | None) -> dict:
    return {
        "ts": _now_iso(),
        "source_ip": "",
        "source_port": None,
        "dest_port": None,
        "service": service,
        "action": action,
        "severity": severity,
        "username": None,
        "password": None,
        "command": None,
        "url": None,
        "user_agent": None,
        "session_id": None,
        "client": None,
        "message": message,
        "payload_hash": None,
        "payload_path": None,
    }


# ── Cowrie ──────────────────────────────────────────────────────────────────
def parse_cowrie(obj: dict) -> dict | None:
    eventid = str(obj.get("eventid") or "")
    if not eventid or eventid in IGNORED_COWRIE_EVENTS:
        return None

    source_ip = _s(obj.get("src_ip")) or _s(obj.get("src_host"))
    if not source_ip:
        return None

    protocol = (_s(obj.get("protocol")) or "").lower()
    if protocol not in ("ssh", "telnet"):
        protocol = "telnet" if "telnet" in eventid else "ssh"

    username = _s(obj.get("username"), 500)
    password = _s(obj.get("password"), 500)
    session_id = _s(obj.get("session"), 200)
    client = _s(obj.get("version"), 500)
    command = _s(obj.get("input"), 2000)
    payload_hash = _s(obj.get("shasum"), 200)
    payload_path = _s(obj.get("outfile") or obj.get("filename"), 1000)
    raw_message = _s(obj.get("message"), 2000)

    if eventid == "cowrie.session.connect":
        action, severity = "connect", "low"
        message = f"{protocol.upper()}-Verbindung"
    elif eventid == "cowrie.client.version":
        action, severity = "client_version", "low"
        message = f"Client: {client or 'unbekannt'}"
    elif eventid == "cowrie.login.failed":
        action, severity = "login_failed", "medium"
        message = f"Login fehlgeschlagen: {username or '?'} / {password or '?'}"
    elif eventid == "cowrie.login.success":
        action, severity = "login_success", "high"
        message = f"Login akzeptiert (Köder): {username or '?'} / {password or '?'}"
    elif eventid == "cowrie.command.input":
        action, severity = "command", "high"
        message = f"Befehl: {command or raw_message or '?'}"
    elif eventid == "cowrie.command.failed":
        action, severity = "command_failed", "high"
        message = f"Befehl nicht erkannt: {command or raw_message or '?'}"
    elif eventid == "cowrie.session.file_download":
        action, severity = "file_download", "high"
        url_val = _s(obj.get("url"), 2000)
        obj["url"] = url_val
        message = f"Datei-Download: {url_val or payload_path or '?'}"
    elif eventid == "cowrie.session.file_upload":
        action, severity = "file_upload", "high"
        message = f"Datei-Upload: {payload_path or payload_hash or '?'}"
    elif eventid == "cowrie.direct-tcpip.request":
        action, severity = "tcp_forward", "high"
        dst = f"{_s(obj.get('dst_ip')) or '?'}:{_s(obj.get('dst_port')) or '?'}"
        message = f"TCP-Weiterleitung: {dst}"
    else:
        action = eventid.split(".")[-1] or "event"
        severity = "low"
        message = raw_message or eventid

    event = _base(protocol, action, severity, message)
    event.update(
        {
            "ts": _iso_utc(obj.get("timestamp")),
            "source_ip": source_ip,
            "source_port": _i(obj.get("src_port")),
            "dest_port": _i(obj.get("dst_port")),
            "username": username,
            "password": password,
            "command": command,
            "url": _s(obj.get("url"), 2000),
            "session_id": session_id,
            "client": client,
            "payload_hash": payload_hash,
            "payload_path": payload_path,
        }
    )
    return event


# ── OpenCanary ──────────────────────────────────────────────────────────────
def parse_opencanary(obj: dict) -> dict | None:
    try:
        logtype = int(obj.get("logtype") or 0)
    except (TypeError, ValueError):
        logtype = 0
    # 1000–1006 sind Boot-/Debug-/Konfigurationsmeldungen von OpenCanary selbst.
    if logtype < 2000:
        return None

    source_ip = _s(obj.get("src_host")) or _s(obj.get("src_ip"))
    if not source_ip:
        return None

    logdata = obj.get("logdata")
    if isinstance(logdata, str):
        try:
            parsed = json.loads(logdata)
            logdata = parsed if isinstance(parsed, dict) else {"data": logdata}
        except (ValueError, TypeError):
            logdata = {"data": logdata}
    if not isinstance(logdata, dict):
        logdata = {"data": str(logdata)}

    dest_port = _i(obj.get("dst_port"))
    source_port = _i(obj.get("src_port"))

    service, action, severity = OPENCANARY_LOGTYPES.get(
        logtype, (PORT_SERVICE.get(dest_port or 0, "unknown"), "event", "low")
    )
    if service == "http" and dest_port == 443:
        service = "https"

    username, password, user_agent = _extract_creds(logdata)
    path = _s(_dget(logdata, "path"), 2000)
    host = _s(_dget(logdata, "hostname", "host"), 500)
    method = _s(_dget(logdata, "requesttype", "method"), 50) or ("POST" if logtype == 3001 else "GET")
    url = path
    command = None
    client = _s(_dget(logdata, "version"), 500)

    if logtype in (3000, 3002, 3003):
        message = f"{method} {path or '/'}"
        if host:
            message += f" (Host: {host})"
        if logtype == 3002:
            action = "http_method"
        elif logtype == 3003:
            action = "http_redirect"
    elif action.startswith("login"):
        if username or password:
            message = f"Login-Versuch: {username or '?'} / {password or '?'}"
        else:
            message = f"Login-Versuch ({service.upper()})"
        if path:
            message += f" · {path}"
    elif service == "redis" or logtype == 17001:
        cmd = _s(_dget(logdata, "cmd"), 1000) or ""
        args = _s(_dget(logdata, "args"), 3000) or ""
        command = f"{cmd} {args}".strip() or None
        message = f"Redis-Befehl: {command or '?'}"
        if cmd.strip().upper() in REDIS_HIGH_RISK:
            severity = "high"
    elif service == "portscan":
        message = "Portscan erkannt"
    elif action == "connect":
        message = f"{service.upper()}-Verbindung"
    else:
        detail = _s(_dget(logdata, "msg", "data", "command", "query"), 2000)
        if detail:
            message = f"{service.upper()} {action}: {detail}"
        else:
            compact = ", ".join(f"{k}={_s(v, 200) or ''}" for k, v in list(logdata.items())[:4])
            message = f"{service.upper()} {action}" + (f": {compact}" if compact else "")

    event = _base(service, action, severity, message)
    event.update(
        {
            "ts": _iso_utc(obj.get("utc_time") or obj.get("local_time")),
            "source_ip": source_ip,
            "source_port": source_port,
            "dest_port": dest_port,
            "username": username,
            "password": password,
            "command": command,
            "url": url,
            "user_agent": user_agent,
            "client": client,
        }
    )
    return event


def parse_http_decoy(obj: dict) -> dict | None:
    """Parst eine Zeile aus dem eigenen HTTP/HTTPS-Köder-Log."""
    source_ip = _s(obj.get("source_ip"))
    if not source_ip:
        return None
    event = _base(
        _s(obj.get("service")) or "http",
        _s(obj.get("action")) or "http_request",
        _s(obj.get("severity")) or "low",
        _s(obj.get("message"), 2000),
    )
    event.update(
        {
            "ts": _iso_utc(obj.get("ts")),
            "source_ip": source_ip,
            "source_port": _i(obj.get("source_port")),
            "dest_port": _i(obj.get("dest_port")),
            "username": _s(obj.get("username"), 500),
            "password": _s(obj.get("password"), 500),
            "url": _s(obj.get("url"), 2000),
            "user_agent": _s(obj.get("user_agent"), 1000),
        }
    )
    return event


def parse_line(line: str, source: str | None = None) -> dict | None:
    """Parst eine JSON-Logzeile. Liefert None bei Leerzeilen/Fehlern."""
    raw = (line or "").strip()
    if not raw:
        return None
    try:
        obj = json.loads(raw)
    except (ValueError, TypeError):
        return None
    if not isinstance(obj, dict):
        return None

    if source == "cowrie" or (source is None and "eventid" in obj):
        event = parse_cowrie(obj)
    elif source == "opencanary" or (source is None and "logtype" in obj):
        event = parse_opencanary(obj)
    elif source == "http" or (source is None and "action" in obj and "source_ip" in obj):
        event = parse_http_decoy(obj)
    else:
        return None
    if event is None:
        return None
    event["raw"] = raw[:10000]
    return event
