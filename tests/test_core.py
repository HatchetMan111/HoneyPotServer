from __future__ import annotations

import json
import os
from datetime import datetime, timezone

import alerts
import artex
import collector
import config
import db


def _event(**overrides):
    event = {
        "ts": "2026-12-17T15:55:00Z",
        "source_ip": "203.0.113.50",
        "source_port": 1234,
        "dest_port": 22,
        "service": "ssh",
        "action": "login_failed",
        "severity": "medium",
        "username": "root",
        "password": "toor",
        "command": None,
        "url": None,
        "user_agent": None,
        "session_id": "s1",
        "client": None,
        "message": "Login fehlgeschlagen: root / toor",
        "payload_hash": None,
        "payload_path": None,
        "raw": "{}",
    }
    event.update(overrides)
    return event


def _insert(con, event, key):
    event_id = db.insert_event(con, event, key, False, None)
    con.commit()
    event["id"] = event_id
    return event_id


# ── ARTEX ───────────────────────────────────────────────────────────────────
def test_detect_ua():
    assert artex.detect_ua("artex-enrich/1.0") == "User-Agent artex-enrich/"
    assert artex.detect_ua("foo", "norma/0.4") == "User-Agent norma/"
    assert artex.detect_ua("Mozilla/5.0") is None
    assert artex.detect_ua(None, "") is None


def test_behavior_correlation_marks_events(db_con):
    con = db_con
    _insert(con, _event(ts="2026-12-17T15:55:00Z", action="connect", severity="low"), "a1")
    _insert(
        con,
        _event(ts="2026-12-17T15:56:00Z", service="http", action="http_request", severity="low"),
        "a2",
    )
    _insert(con, _event(ts="2026-12-17T15:57:00Z"), "a3")
    reason = artex.apply_behavior(con, "203.0.113.50", "2026-12-17T15:57:00Z")
    con.commit()
    assert reason == artex.BEHAVIOR_REASON
    rows = con.execute("SELECT artex_lead, artex_reason FROM events").fetchall()
    assert len(rows) == 3
    assert all(row["artex_lead"] == 1 for row in rows)
    assert all(artex.BEHAVIOR_REASON in (row["artex_reason"] or "") for row in rows)


def test_behavior_requires_two_services_and_minimum_events(db_con):
    con = db_con
    _insert(con, _event(ts="2026-12-17T15:55:00Z"), "b1")
    _insert(con, _event(ts="2026-12-17T15:56:00Z"), "b2")
    assert artex.apply_behavior(con, "203.0.113.50", "2026-12-17T15:56:00Z") is None

    _insert(
        con,
        _event(source_ip="203.0.113.51", ts="2026-12-17T10:00:00Z"),
        "c1",
    )
    _insert(
        con,
        _event(source_ip="203.0.113.51", ts="2026-12-17T10:05:00Z", service="http"),
        "c2",
    )
    _insert(
        con,
        _event(source_ip="203.0.113.51", ts="2026-12-17T12:00:00Z"),
        "c3",
    )
    # 2 Stunden Abstand → außerhalb des 10-Minuten-Fensters
    assert artex.apply_behavior(con, "203.0.113.51", "2026-12-17T12:00:00Z") is None
    # Nur ein Dienst (3x ssh in 2 Minuten) → kein Verhaltensmuster
    for i in range(3):
        _insert(
            con,
            _event(source_ip="203.0.113.52", ts=f"2026-12-17T13:0{i}:00Z"),
            f"d{i}",
        )
    assert artex.apply_behavior(con, "203.0.113.52", "2026-12-17T13:02:00Z") is None


# ── Collector ───────────────────────────────────────────────────────────────
def _cowrie_line(eventid: str, ts: str, **extra) -> str:
    obj = {
        "eventid": eventid,
        "src_ip": "203.0.113.7",
        "src_port": 40000,
        "dst_port": 22,
        "session": "s1",
        "timestamp": ts,
        "protocol": "ssh",
    }
    obj.update(extra)
    return json.dumps(obj)


def test_collector_tails_offsets_and_dedupes(tmp_env, db_con):
    con = db_con
    tmp = tmp_env["tmp"]
    cowrie_log = tmp_env["cowrie_log"]
    opencanary_log = tmp_env["opencanary_log"]
    cowrie_log.write_text(
        _cowrie_line("cowrie.login.failed", "2026-12-17T14:00:00Z", username="root", password="a")
        + "\n",
        encoding="utf-8",
    )
    opencanary_log.write_text(
        json.dumps(
            {
                "src_host": "198.51.100.9",
                "dst_port": 80,
                "logtype": 3000,
                "logdata": {"PATH": "/", "USERAGENT": "curl"},
                "utc_time": "2026-12-17 14:00:01",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    col = collector.Collector()
    events = col.poll_once(con)
    assert len(events) == 2
    count = con.execute("SELECT COUNT(*) AS n FROM events").fetchone()["n"]
    assert count == 2
    # Zweiter Poll ohne neue Daten → nichts
    assert col.poll_once(con) == []
    # Dieselbe Zeile nochmal anhängen → Dedupe greift
    with cowrie_log.open("a", encoding="utf-8") as handle:
        handle.write(
            _cowrie_line("cowrie.login.failed", "2026-12-17T14:00:00Z", username="root", password="a")
            + "\n"
        )
        handle.write(_cowrie_line("cowrie.login.failed", "2026-12-17T14:00:05Z", username="admin", password="b") + "\n")
    events = col.poll_once(con)
    assert len(events) == 1
    assert events[0]["username"] == "admin"
    assert con.execute("SELECT COUNT(*) AS n FROM events").fetchone()["n"] == 3
    # Unvollständige Zeile bleibt liegen, bis Newline kommt
    partial = _cowrie_line("cowrie.command.input", "2026-12-17T14:00:10Z", input="id")
    with cowrie_log.open("a", encoding="utf-8") as handle:
        handle.write(partial)
    assert col.poll_once(con) == []
    with cowrie_log.open("a", encoding="utf-8") as handle:
        handle.write("\n")
    events = col.poll_once(con)
    assert len(events) == 1
    assert events[0]["action"] == "command"


def test_collector_marks_artex_ua_and_behavior(tmp_env, db_con):
    con = db_con
    opencanary_log = tmp_env["opencanary_log"]
    opencanary_log.write_text(
        json.dumps(
            {
                "src_host": "198.51.100.20",
                "dst_port": 80,
                "logtype": 3000,
                "logdata": {"PATH": "/robots.txt", "USERAGENT": "artex-enrich/1.0"},
                "utc_time": "2026-12-17 14:00:00",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    col = collector.Collector()
    events = col.poll_once(con)
    assert len(events) == 1
    assert events[0]["artex_lead"] is True
    row = con.execute("SELECT artex_lead, artex_reason FROM events").fetchone()
    assert row["artex_lead"] == 1
    assert "artex-enrich/" in (row["artex_reason"] or "")


def test_collector_cleanup(tmp_env, db_con):
    con = db_con
    now = datetime(2026, 12, 17, 16, 0, tzinfo=timezone.utc)
    col = collector.Collector()
    _insert(con, _event(ts="2026-11-01T00:00:00Z", source_ip="203.0.113.1"), "old1")
    _insert(con, _event(ts="2026-12-17T15:00:00Z", source_ip="203.0.113.2"), "fresh1")
    con.execute(
        "INSERT INTO alert_log(ts, kind, title, body, targets, ok, details) VALUES(?,?,?,?,?,?,?)",
        ("2026-11-01T00:00:00Z", "instant", "alt", "body", "[]", 1, "[]"),
    )
    con.commit()
    db.create_session(con, "expired-token", "2000-01-01T00:00:00Z")
    db.create_session(con, "valid-token", "2099-01-01T00:00:00Z")
    con.commit()

    downloads = tmp_env["downloads"]
    downloads.mkdir(parents=True, exist_ok=True)
    old_payload = downloads / "old.bin"
    fresh_payload = downloads / "fresh.bin"
    old_payload.write_bytes(b"x")
    fresh_payload.write_bytes(b"y")
    old_ts = (now.timestamp() - 10 * 86400)
    fresh_ts = (now.timestamp() - 1 * 86400)
    os.utime(old_payload, (old_ts, old_ts))
    os.utime(fresh_payload, (fresh_ts, fresh_ts))

    result = col.cleanup(con, now=now)
    assert result["events"] == 1
    assert result["alerts"] == 1
    assert result["payloads"] == 1
    assert result["sessions"] == 1
    assert old_payload.exists() is False
    assert fresh_payload.exists() is True
    remaining = con.execute("SELECT source_ip FROM events").fetchall()
    assert [row["source_ip"] for row in remaining] == ["203.0.113.2"]


# ── Alerts ──────────────────────────────────────────────────────────────────
def test_format_event_alert_contains_who_and_what():
    event = _event(
        source_ip="203.0.113.9",
        source_port=55555,
        dest_port=22,
        service="ssh",
        action="login_failed",
        severity="medium",
        username="root",
        password="admin123",
        message="Login fehlgeschlagen: root / admin123",
        artex_lead=True,
        artex_reason="User-Agent norma/",
    )
    title, body = alerts.format_event_alert(event)
    assert "SSH" in title and "Login-Versuch" in title
    assert "203.0.113.9:55555" in body
    assert "root" in body and "admin123" in body
    assert "ARTEX-Hinweis" in body and "norma/" in body


def test_format_digest():
    events = [
        _event(source_ip="203.0.113.1", service="ssh", action="login_failed", ts="2026-12-17T15:00:00Z"),
        _event(source_ip="203.0.113.1", service="http", action="http_request", ts="2026-12-17T15:01:00Z"),
        _event(source_ip="203.0.113.2", service="http", action="http_request", ts="2026-12-17T15:02:00Z", artex_lead=True),
    ]
    title, body = alerts.format_digest(events)
    assert "3 Ereignisse" in title and "2 IPs" in title
    assert "ARTEX-Hinweise: 1" in body
    assert "203.0.113.1" in body
    assert "ssh 1" in body and "http 2" in body


def test_mask_url_and_validate():
    masked = alerts.mask_url("ntfy://user:secret@ntfy.example:8080/geheim-topic")
    assert "geheim" not in masked
    assert "secret" not in masked
    assert masked == "ntfy://ntfy.example:8080/…"
    assert alerts.mask_url("kein-url") == "…"
    assert alerts.validate_alert_url("ntfy://127.0.0.1/mytest") is True
    assert alerts.validate_alert_url("kein-url") is False
    assert alerts.validate_alert_url("foo://bar") is False


def test_send_via_apprise_per_target_status(monkeypatch):
    class FakeApprise:
        def __init__(self):
            self.url = ""

        def add(self, url):
            self.url = url
            return not url.startswith("bad://")

        def notify(self, **kwargs):
            if "crash" in self.url:
                raise RuntimeError("boom")
            return "fail" not in self.url

    monkeypatch.setattr(alerts, "Apprise", FakeApprise)
    results = alerts.send_via_apprise(
        ["json://ok", "bad://x", "json://fail", "json://crash"], "Titel", "Text"
    )
    assert [r["ok"] for r in results] == [True, False, False, False]
    assert results[1]["error"] == "URL nicht erkannt"
    assert results[2]["error"] == "Zustellung fehlgeschlagen"
    assert "RuntimeError" in results[3]["error"]


def test_alert_manager_immediate_and_digest(tmp_env, db_con, monkeypatch):
    con = db_con
    calls = []

    def fake_send(urls, title, body):
        calls.append({"urls": urls, "title": title, "body": body})
        return [{"target": alerts.mask_url(u), "ok": True, "error": None} for u in urls]

    monkeypatch.setattr(alerts, "send_via_apprise", fake_send)
    db.set_setting(con, "alert_urls", ["ntfy://127.0.0.1/topic"])
    db.set_setting(con, "last_digest_ts", "2026-12-17T15:00:00Z")
    con.commit()

    manager = alerts.AlertManager()
    medium = _event(ts="2026-12-17T15:55:00Z", severity="medium")
    assert manager.notify_immediate(con, medium) is False
    assert calls == []

    high = _event(
        ts="2026-12-17T15:56:00Z",
        action="login_success",
        severity="high",
        message="Login akzeptiert (Köder): root / toor",
    )
    assert manager.notify_immediate(con, high) is True
    assert len(calls) == 1
    assert "Login akzeptiert" in calls[0]["title"]
    logged = con.execute("SELECT kind, ok, targets FROM alert_log ORDER BY id DESC LIMIT 1").fetchone()
    assert logged["kind"] == "instant" and logged["ok"] == 1
    assert "geheim" not in logged["targets"]

    # Digest (Intervall 10 min): enthält medium, nicht high
    _insert(con, medium, "m1")
    _insert(con, high, "h1")
    now = datetime(2026, 12, 17, 16, 10, tzinfo=timezone.utc)
    assert manager.process_digest(con, now=now) is True
    assert len(calls) == 2
    assert "Digest" in calls[1]["title"]
    assert "203.0.113.50" in calls[1]["body"]
    last = db.get_setting(con, "last_digest_ts")
    assert last == "2026-12-17T16:10:00Z"
    # Zu früh → kein weiterer Versand
    assert manager.process_digest(con, now=datetime(2026, 12, 17, 16, 15, tzinfo=timezone.utc)) is False

    # Deaktiviert → kein Versand
    db.set_setting(con, "alert_enabled", False)
    db.set_setting(con, "last_digest_ts", "2026-12-17T15:00:00Z")
    con.commit()
    assert manager.process_digest(con, now=now) is False
    assert manager.notify_immediate(con, high) is False


def test_alert_manager_test_alert_no_urls(db_con, monkeypatch):
    con = db_con
    manager = alerts.AlertManager()
    result = manager.test_alert(con, urls=[])
    assert result["ok"] is False
    assert result["results"] == []
    assert "Keine Alert-URLs" in result["message"]

    def fake_send(urls, title, body):
        return [{"target": alerts.mask_url(u), "ok": True, "error": None} for u in urls]

    monkeypatch.setattr(alerts, "send_via_apprise", fake_send)
    result = manager.test_alert(con, urls=["ntfy://127.0.0.1/test"])
    assert result["ok"] is True
    assert result["message"] == ""
