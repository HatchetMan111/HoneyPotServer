from __future__ import annotations

import sys
from pathlib import Path

import pytest

APP_DIR = Path(__file__).resolve().parents[1] / "app"
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))


@pytest.fixture
def tmp_env(tmp_path, monkeypatch):
    data = tmp_path / "data"
    downloads = tmp_path / "downloads"
    monkeypatch.setenv("HONEYPOT_DATA", str(data))
    monkeypatch.setenv("HONEYPOT_UI_PASSWORD", "testpass")
    monkeypatch.setenv("HONEYPOT_ALERT_URLS", "")
    monkeypatch.setenv("HONEYPOT_COLLECTOR_ENABLED", "0")
    monkeypatch.setenv("HONEYPOT_COWRIE_LOG", str(tmp_path / "cowrie.json"))
    monkeypatch.setenv("HONEYPOT_OPENCANARY_LOG", str(tmp_path / "opencanary.log"))
    monkeypatch.setenv("HONEYPOT_COWRIE_DOWNLOADS", str(downloads))
    monkeypatch.setenv("HONEYPOT_HTTP_DECOY_ENABLED", "0")
    monkeypatch.setenv("HONEYPOT_HTTP_DECOY_LOG", str(tmp_path / "http-decoy.jsonl"))
    monkeypatch.setenv("HONEYPOT_RETENTION_DAYS", "30")
    monkeypatch.setenv("HONEYPOT_PAYLOAD_RETENTION_DAYS", "7")
    return {
        "tmp": tmp_path,
        "data": data,
        "downloads": downloads,
        "cowrie_log": tmp_path / "cowrie.json",
        "opencanary_log": tmp_path / "opencanary.log",
    }


@pytest.fixture
def db_con(tmp_env):
    import db

    db.init_db()
    con = db.connect()
    try:
        yield con
    finally:
        con.close()


@pytest.fixture
def client(tmp_env):
    import main
    from fastapi.testclient import TestClient

    main._login_failures.clear()
    with TestClient(main.app) as test_client:
        yield test_client
    main._login_failures.clear()
