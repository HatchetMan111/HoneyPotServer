from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import alerts
import db
import main


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _headers(client) -> dict[str, str]:
    response = client.post("/api/login", json={"password": "testpass"})
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['token']}"}


def _seed(client) -> None:
    now = datetime.now(timezone.utc)
    con = db.connect()
    try:
        events = [
            (
                {
                    "ts": _iso(now - timedelta(minutes=50)),
                    "source_ip": "203.0.113.1",
                    "source_port": 40000,
                    "dest_port": 22,
                    "service": "ssh",
                    "action": "login_failed",
                    "severity": "medium",
                    "username": "root",
                    "password": "toor",
                    "message": "Login fehlgeschlagen: root / toor",
                    "raw": '{"eventid":"cowrie.login.failed"}',
                },
                "seed-1",
                False,
                None,
            ),
            (
                {
                    "ts": _iso(now - timedelta(minutes=30)),
                    "source_ip": "203.0.113.1",
                    "source_port": 40001,
                    "dest_port": 80,
                    "service": "http",
                    "action": "http_request",
                    "severity": "low",
                    "url": "/.env",
                    "user_agent": "artex-enrich/1.0",
                    "message": "GET /.env",
                    "raw": '{"logtype":3000}',
                },
                "seed-2",
                True,
                "User-Agent artex-enrich/",
            ),
            (
                {
                    "ts": _iso(now - timedelta(minutes=10)),
                    "source_ip": "203.0.113.2",
                    "source_port": 40002,
                    "dest_port": 22,
                    "service": "ssh",
                    "action": "login_success",
                    "severity": "high",
                    "username": "admin",
                    "password": "admin",
                    "message": "Login akzeptiert (Köder): admin / admin",
                    "raw": '{"eventid":"cowrie.login.success"}',
                },
                "seed-3",
                False,
                None,
            ),
            (
                {
                    "ts": _iso(now - timedelta(days=3)),
                    "source_ip": "203.0.113.3",
                    "source_port": 40003,
                    "dest_port": 6379,
                    "service": "redis",
                    "action": "redis_command",
                    "severity": "high",
                    "command": "FLUSHALL",
                    "message": "Redis-Befehl: FLUSHALL",
                    "raw": '{"logtype":17001}',
                },
                "seed-4",
                False,
                None,
            ),
        ]
        for event, key, lead, reason in events:
            assert db.insert_event(con, event, key, lead, reason) is not None
        con.commit()
    finally:
        con.close()


def test_health_and_auth(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"
    assert response.json()["service"] == "HoneyPotServer"

    assert client.get("/api/stats").status_code == 401
    assert client.get("/api/events").status_code == 401
    assert client.post("/api/login", json={"password": "falsch"}).status_code == 401

    response = client.post("/api/login", json={"password": "testpass"})
    assert response.status_code == 200
    token = response.json()["token"]
    headers = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/me", headers=headers).status_code == 200
    assert client.get("/api/stats", headers={"Authorization": "Bearer ungueltig"}).status_code == 401
    assert client.post("/api/logout", headers=headers).status_code == 200
    assert client.get("/api/me", headers=headers).status_code == 401


def test_login_rate_limit(client):
    main._login_failures.clear()
    for _ in range(10):
        assert client.post("/api/login", json={"password": "falsch"}).status_code == 401
    assert client.post("/api/login", json={"password": "falsch"}).status_code == 429
    assert client.post("/api/login", json={"password": "testpass"}).status_code == 429
    main._login_failures.clear()
    assert client.post("/api/login", json={"password": "testpass"}).status_code == 200


def test_events_filters_and_detail(client, monkeypatch):
    _seed(client)
    headers = _headers(client)

    response = client.get("/api/events", headers=headers)
    assert response.status_code == 200
    data = response.json()
    assert data["total"] == 4
    assert len(data["items"]) == 4
    # Neueste zuerst, ohne rohe Logzeile in der Liste
    assert data["items"][0]["source_ip"] == "203.0.113.2"
    assert "raw" not in data["items"][0]
    assert isinstance(data["items"][0]["artex_lead"], bool)

    assert client.get("/api/events?service=ssh", headers=headers).json()["total"] == 2
    assert client.get("/api/events?severity=high", headers=headers).json()["total"] == 2
    assert client.get("/api/events?ip=203.0.113.1", headers=headers).json()["total"] == 2
    assert client.get("/api/events?artex=true", headers=headers).json()["total"] == 1
    assert client.get("/api/events?artex=false", headers=headers).json()["total"] == 3
    assert client.get("/api/events?q=flush", headers=headers).json()["total"] == 1
    assert client.get("/api/events?q=/.env", headers=headers).json()["total"] == 1
    assert client.get("/api/events?hours=1", headers=headers).json()["total"] == 3
    assert client.get("/api/events?limit=1&offset=1", headers=headers).json()["items"][0]["source_ip"]

    first_id = data["items"][0]["id"]
    detail = client.get(f"/api/events/{first_id}", headers=headers)
    assert detail.status_code == 200
    assert "raw" in detail.json()
    assert detail.json()["raw"].startswith("{")
    assert client.get("/api/events/999999", headers=headers).status_code == 404


def test_stats_attackers_and_exports(client):
    _seed(client)
    headers = _headers(client)

    stats = client.get("/api/stats", headers=headers).json()
    assert stats["total"] == 4
    assert stats["events_24h"] == 3
    assert stats["unique_ips_24h"] == 2
    assert stats["artex_leads_total"] == 1
    services = {item["service"]: item["count"] for item in stats["services_24h"]}
    assert services["ssh"] == 2 and services["http"] == 1
    assert stats["top_attackers_24h"][0]["source_ip"] == "203.0.113.1"
    assert stats["top_attackers_24h"][0]["events"] == 2
    assert len(stats["timeline"]) == 24
    assert sum(bucket["count"] for bucket in stats["timeline"]) == 3
    assert len(stats["recent"]) == 4

    attackers = client.get("/api/attackers", headers=headers).json()
    assert attackers["total"] == 3
    by_ip = {item["source_ip"]: item for item in attackers["items"]}
    assert by_ip["203.0.113.1"]["events"] == 2
    assert by_ip["203.0.113.1"]["services"] == ["http", "ssh"]
    assert by_ip["203.0.113.1"]["artex_leads"] == 1

    profile = client.get("/api/attackers/203.0.113.1", headers=headers)
    assert profile.status_code == 200
    body = profile.json()
    assert body["ip"] == "203.0.113.1"
    assert len(body["events"]) == 2
    assert body["top_usernames"][0]["username"] == "root"
    assert {item["service"] for item in body["services"]} == {"http", "ssh"}
    assert client.get("/api/attackers/198.51.100.99", headers=headers).status_code == 404

    csv_response = client.get("/api/export/events.csv?service=redis", headers=headers)
    assert csv_response.status_code == 200
    assert "attachment" in csv_response.headers["content-disposition"]
    lines = csv_response.text.lstrip("\ufeff").splitlines()
    assert lines[0].startswith("id,ts,source_ip")
    assert len(lines) == 2
    assert "FLUSHALL" in lines[1]

    ips = client.get("/api/export/ips.txt", headers=headers)
    assert ips.status_code == 200
    assert set(ips.text.split()) == {"203.0.113.1", "203.0.113.2", "203.0.113.3"}
    ips_min = client.get("/api/export/ips.txt?min_events=2", headers=headers)
    assert ips_min.text.split() == ["203.0.113.1"]


def test_settings_and_test_alert(client, monkeypatch):
    headers = _headers(client)
    initial = client.get("/api/settings", headers=headers)
    assert initial.status_code == 200
    assert initial.json()["alert_enabled"] is True
    assert initial.json()["instant_severity"] == "high"
    assert "last_digest_ts" not in initial.json()

    assert client.put(
        "/api/settings", headers=headers, json={"instant_severity": "sehr-hoch"}
    ).status_code == 400
    assert client.put(
        "/api/settings", headers=headers, json={"alert_urls": ["kein-url"]}
    ).status_code == 400
    assert client.put(
        "/api/settings", headers=headers, json={"retention_days": 0}
    ).status_code == 400
    assert client.put(
        "/api/settings", headers=headers, json={"digest_interval_minutes": 99999}
    ).status_code == 400

    updated = client.put(
        "/api/settings",
        headers=headers,
        json={
            "alert_enabled": False,
            "alert_urls": ["ntfy://127.0.0.1/topic"],
            "instant_severity": "medium",
            "digest_enabled": False,
            "digest_interval_minutes": 5,
            "retention_days": 14,
            "payload_retention_days": 3,
        },
    )
    assert updated.status_code == 200, updated.text
    body = updated.json()
    assert body["alert_enabled"] is False
    assert body["alert_urls"] == ["ntfy://127.0.0.1/topic"]
    assert body["instant_severity"] == "medium"
    assert body["digest_enabled"] is False
    assert body["digest_interval_minutes"] == 5
    assert body["retention_days"] == 14
    assert body["payload_retention_days"] == 3
    assert client.get("/api/settings", headers=headers).json()["alert_urls"] == ["ntfy://127.0.0.1/topic"]

    calls = []

    def fake_send(urls, title, body):
        calls.append((urls, title))
        return [{"target": alerts.mask_url(u), "ok": True, "error": None} for u in urls]

    monkeypatch.setattr(alerts, "send_via_apprise", fake_send)
    test_response = client.post("/api/settings/test-alert", headers=headers)
    assert test_response.status_code == 200
    result = test_response.json()
    assert result["ok"] is True
    assert result["message"] == ""
    assert calls and calls[0][0] == ["ntfy://127.0.0.1/topic"]

    log = client.get("/api/alert-log", headers=headers).json()["items"]
    assert log and log[0]["kind"] == "test"
    assert log[0]["ok"] is True
    assert "topic" not in json.dumps(log[0]["targets"])
    assert log[0]["details"][0]["ok"] is True


def test_static_frontend_fallback(client):
    # Ohne gebautes Frontend liefert / 404 mit Hinweis; API bleibt JSON.
    response = client.get("/")
    assert response.status_code in (200, 404)
    assert client.get("/api/unbekannt").status_code == 404
