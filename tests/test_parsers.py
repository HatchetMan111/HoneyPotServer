from __future__ import annotations

import json

import artex
import parsers


def _line(obj: dict) -> str:
    return json.dumps(obj, ensure_ascii=False)


def test_cowrie_login_failed():
    line = _line(
        {
            "eventid": "cowrie.login.failed",
            "src_ip": "203.0.113.7",
            "src_port": 54321,
            "dst_ip": "10.0.0.5",
            "dst_port": 22,
            "session": "s1",
            "protocol": "ssh",
            "username": "root",
            "password": "admin123",
            "timestamp": "2026-12-17T14:22:11.123456Z",
            "message": "login failed",
        }
    )
    event = parsers.parse_line(line, "cowrie")
    assert event is not None
    assert event["ts"] == "2026-12-17T14:22:11Z"
    assert event["source_ip"] == "203.0.113.7"
    assert event["source_port"] == 54321
    assert event["dest_port"] == 22
    assert event["service"] == "ssh"
    assert event["action"] == "login_failed"
    assert event["severity"] == "medium"
    assert event["username"] == "root"
    assert event["password"] == "admin123"
    assert event["session_id"] == "s1"
    assert "root" in event["message"]
    assert event["raw"] == line


def test_cowrie_command_is_high():
    line = _line(
        {
            "eventid": "cowrie.command.input",
            "src_ip": "203.0.113.7",
            "src_port": 54321,
            "dst_port": 22,
            "session": "s1",
            "input": "uname -a",
            "timestamp": "2026-12-17T14:22:12Z",
        }
    )
    event = parsers.parse_line(line, "cowrie")
    assert event is not None
    assert event["action"] == "command"
    assert event["severity"] == "high"
    assert event["command"] == "uname -a"


def test_cowrie_file_download():
    line = _line(
        {
            "eventid": "cowrie.session.file_download",
            "src_ip": "203.0.113.7",
            "src_port": 54321,
            "dst_port": 22,
            "session": "s1",
            "url": "http://198.51.100.9/x.sh",
            "outfile": "abc123",
            "shasum": "deadbeef",
            "timestamp": "2026-12-17T14:22:13Z",
        }
    )
    event = parsers.parse_line(line, "cowrie")
    assert event is not None
    assert event["action"] == "file_download"
    assert event["severity"] == "high"
    assert event["url"] == "http://198.51.100.9/x.sh"
    assert event["payload_hash"] == "deadbeef"
    assert event["payload_path"] == "abc123"


def test_cowrie_ignored_and_invalid():
    assert parsers.parse_line(
        _line({"eventid": "cowrie.session.closed", "src_ip": "203.0.113.7"}), "cowrie"
    ) is None
    assert parsers.parse_line(
        _line({"eventid": "cowrie.log.closed", "src_ip": "203.0.113.7"}), "cowrie"
    ) is None
    assert parsers.parse_line(_line({"eventid": "cowrie.session.connect"}), "cowrie") is None
    assert parsers.parse_line("kein json", "cowrie") is None
    assert parsers.parse_line("", "cowrie") is None
    assert parsers.parse_line("[]", "cowrie") is None


def test_http_decoy_line_parsing():
    line = _line(
        {
            "ts": "2026-12-17T18:40:00Z",
            "source_ip": "198.51.100.33",
            "source_port": 41000,
            "dest_port": 80,
            "service": "http",
            "action": "login_failed",
            "severity": "medium",
            "username": "admin",
            "password": "secret",
            "url": "/wp-login.php",
            "user_agent": "norma/0.4",
            "message": "POST /wp-login.php · Login-Versuch: admin / secret",
        }
    )
    event = parsers.parse_line(line, "http")
    assert event is not None
    assert event["source_ip"] == "198.51.100.33"
    assert event["service"] == "http"
    assert event["action"] == "login_failed"
    assert event["username"] == "admin"
    assert event["password"] == "secret"
    assert event["url"] == "/wp-login.php"
    assert event["user_agent"] == "norma/0.4"
    lead, reason = artex.annotate_event(event)
    assert lead is True and "norma/" in (reason or "")
    assert parsers.parse_line(_line({"action": "http_request"}), "http") is None


def test_opencanary_http_get_with_artex_ua():
    line = _line(
        {
            "src_host": "198.51.100.9",
            "src_port": 40000,
            "dst_host": "10.0.0.5",
            "dst_port": 80,
            "logtype": 3000,
            "logdata": {
                "SKIN": "nasLogin",
                "HOSTNAME": "example.local",
                "PATH": "/.env",
                "USERAGENT": "artex-enrich/1.0",
            },
            "utc_time": "2026-12-17 14:23:00.123456",
            "node_id": "honeypot-server",
        }
    )
    event = parsers.parse_line(line, "opencanary")
    assert event is not None
    assert event["ts"] == "2026-12-17T14:23:00Z"
    assert event["source_ip"] == "198.51.100.9"
    assert event["dest_port"] == 80
    assert event["service"] == "http"
    assert event["action"] == "http_request"
    assert event["severity"] == "low"
    assert event["url"] == "/.env"
    assert event["user_agent"] == "artex-enrich/1.0"
    assert "GET /.env" in event["message"]

    lead, reason = artex.annotate_event(event)
    assert lead is True
    assert "artex-enrich/" in (reason or "")


def test_opencanary_http_post_login_https():
    line = _line(
        {
            "src_host": "198.51.100.10",
            "src_port": 40001,
            "dst_port": 443,
            "logtype": 3001,
            "logdata": {
                "USERNAME": "admin",
                "PASSWORD": "secret",
                "HOSTNAME": "example.local",
                "PATH": "/wp-login.php",
                "USERAGENT": "Mozilla/5.0",
            },
            "utc_time": "2026-12-17 14:24:00",
        }
    )
    event = parsers.parse_line(line, "opencanary")
    assert event is not None
    assert event["service"] == "https"
    assert event["action"] == "login_failed"
    assert event["severity"] == "medium"
    assert event["username"] == "admin"
    assert event["password"] == "secret"
    assert event["url"] == "/wp-login.php"
    assert event["user_agent"] == "Mozilla/5.0"


def test_opencanary_ftp_and_redis():
    ftp = parsers.parse_line(
        _line(
            {
                "src_host": "198.51.100.11",
                "dst_port": 21,
                "logtype": 2000,
                "logdata": {"USERNAME": "ftpuser", "PASSWORD": "ftpsecret"},
                "utc_time": "2026-12-17 14:25:00",
            }
        ),
        "opencanary",
    )
    assert ftp is not None
    assert ftp["service"] == "ftp"
    assert ftp["action"] == "login_failed"
    assert ftp["username"] == "ftpuser"

    redis = parsers.parse_line(
        _line(
            {
                "src_host": "198.51.100.12",
                "dst_port": 6379,
                "logtype": 17001,
                "logdata": {"CMD": "FLUSHALL", "ARGS": ""},
                "utc_time": "2026-12-17 14:26:00",
            }
        ),
        "opencanary",
    )
    assert redis is not None
    assert redis["service"] == "redis"
    assert redis["command"] == "FLUSHALL"
    assert redis["severity"] == "high"


def test_opencanary_boot_event_and_malformed():
    boot = _line(
        {
            "src_host": "",
            "logtype": 1005,
            "logdata": {},
            "utc_time": "2026-12-17 14:27:00",
        }
    )
    assert parsers.parse_line(boot, "opencanary") is None
    assert parsers.parse_line("kein json", "opencanary") is None
