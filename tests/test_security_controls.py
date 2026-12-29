"""
Automated security control tests for CS291 Lab 8 (Flask + SQLite AppSec workbench).

Covers:
- Auth bypass (vulnerable) vs. parameterized block & enumeration safety (safe)
- Failed-login rate limiting / backoff (HTTP 429 + Retry-After)
- Search LIKE tautology (vulnerable vs. safe)
- UNION-based read SQLi (vulnerable vs. safe)
- Boolean / blind SQLi oracle (vulnerable vs. safe)
- Toggleable HTTP security headers & Server banner stripping
- Session cookie attributes (HttpOnly, SameSite=Lax)
- CSRF token enforcement on state-changing routes
- POST /reset-db loopback + config + admin token guardrails
- Raw SQLite error suppression when SHOW_SQL_ERRORS is disabled
- Structured JSONL audit logging with redacted payload hashes
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

import app as lab

CSRF_RE = re.compile(r'name="csrf_token"\s+value="([^"]+)"')


def extract_csrf(client, path: str = "/") -> str:
    resp = client.get(path)
    assert resp.status_code == 200
    match = CSRF_RE.search(resp.get_data(as_text=True))
    assert match is not None, f"No CSRF token found on {path}"
    return match.group(1)


@pytest.fixture()
def client(tmp_path: Path):
    """Isolated Flask test client using a temporary SQLite DB and audit log."""
    orig_db = lab.app.config["DB_PATH"]
    orig_log = lab.app.config["AUDIT_LOG_PATH"]
    orig_headers = lab.app.config["SECURITY_HEADERS_ENABLED"]
    orig_csrf = lab.app.config["CSRF_ENABLED"]
    orig_errors = lab.app.config["SHOW_SQL_ERRORS"]
    orig_reset = lab.app.config["ALLOW_DB_RESET"]
    orig_loopback = lab.app.config["REQUIRE_LOOPBACK_FOR_RESET"]
    orig_token = lab.app.config["RESET_DB_TOKEN"]

    lab.app.config.update(
        TESTING=True,
        DB_PATH=tmp_path / "test_lab8.db",
        AUDIT_LOG_PATH=tmp_path / "audit.jsonl",
        SECURITY_HEADERS_ENABLED=True,
        CSRF_ENABLED=True,
        SHOW_SQL_ERRORS=True,
        ALLOW_DB_RESET=True,
        REQUIRE_LOOPBACK_FOR_RESET=True,
        RESET_DB_TOKEN="",
    )
    lab.rate_limiter.reset_all()
    lab.init_db(reset=True)

    with lab.app.test_client() as c:
        yield c

    lab.app.config.update(
        TESTING=False,
        DB_PATH=orig_db,
        AUDIT_LOG_PATH=orig_log,
        SECURITY_HEADERS_ENABLED=orig_headers,
        CSRF_ENABLED=orig_csrf,
        SHOW_SQL_ERRORS=orig_errors,
        ALLOW_DB_RESET=orig_reset,
        REQUIRE_LOOPBACK_FOR_RESET=orig_loopback,
        RESET_DB_TOKEN=orig_token,
    )
    lab.rate_limiter.reset_all()


# ---------------------------------------------------------------------------
# Security Headers & Cookie Attributes
# ---------------------------------------------------------------------------

def test_security_headers_enabled(client):
    resp = client.get("/")
    assert resp.status_code == 200
    assert "Content-Security-Policy" in resp.headers
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"
    assert resp.headers.get("Server") == "lab8"


def test_security_headers_toggle_off(client):
    lab.app.config["SECURITY_HEADERS_ENABLED"] = False
    resp = client.get("/")
    assert resp.status_code == 200
    assert "Content-Security-Policy" not in resp.headers
    assert "X-Frame-Options" not in resp.headers


def test_cookie_security_attributes():
    assert lab.app.config["SESSION_COOKIE_HTTPONLY"] is True
    assert lab.app.config["SESSION_COOKIE_SAMESITE"] == "Lax"


# ---------------------------------------------------------------------------
# CSRF Enforcement
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("route", ["/login-vuln", "/login-safe", "/reset-db"])
def test_csrf_required_on_post_routes(client, route: str):
    resp = client.post(route, data={"username": "alice", "password": "x"})
    assert resp.status_code == 403
    assert b"CSRF token" in resp.data


def test_csrf_invalid_token_rejected(client):
    client.get("/login-safe")
    resp = client.post(
        "/login-safe",
        data={"username": "alice", "password": "AlicePass#1", "csrf_token": "invalid-token"},
    )
    assert resp.status_code == 403


# ---------------------------------------------------------------------------
# Authentication & SQLi Bypass vs. Remediation
# ---------------------------------------------------------------------------

def test_login_vuln_auth_bypass_still_works(client):
    token = extract_csrf(client, "/login-vuln")
    resp = client.post(
        "/login-vuln",
        data={"username": "' OR '1'='1", "password": "' OR '1'='1", "csrf_token": token},
    )
    body = resp.get_data(as_text=True)
    assert resp.status_code == 200
    assert "Authentication Succeeded" in body
    assert "Lab Administrator" in body


def test_login_safe_blocks_sqli_and_allows_valid_user(client):
    token = extract_csrf(client, "/login-safe")
    for payload in ["' OR '1'='1", "' OR '1'='1' --", "'"]:
        resp = client.post(
            "/login-safe",
            data={"username": payload, "password": "x", "csrf_token": token},
        )
        body = resp.get_data(as_text=True)
        assert resp.status_code == 200
        assert "Invalid username or password." in body
        assert "OperationalError" not in body

    lab.rate_limiter.reset_all()
    good = client.post(
        "/login-safe",
        data={"username": "alice", "password": "AlicePass#1", "csrf_token": token},
    )
    assert good.status_code == 200
    assert "Authentication Succeeded" in good.get_data(as_text=True)


def test_login_safe_enumeration_safe_error_message(client):
    token = extract_csrf(client, "/login-safe")
    r_existing = client.post(
        "/login-safe",
        data={"username": "alice", "password": "wrong", "csrf_token": token},
    )
    r_missing = client.post(
        "/login-safe",
        data={"username": "does_not_exist_99", "password": "wrong", "csrf_token": token},
    )
    assert "Invalid username or password." in r_existing.get_data(as_text=True)
    assert "Invalid username or password." in r_missing.get_data(as_text=True)


def test_login_safe_rate_limiting(client):
    token = extract_csrf(client, "/login-safe")
    for _ in range(lab.app.config["LOGIN_RATE_LIMIT_MAX"]):
        r = client.post(
            "/login-safe",
            data={"username": "alice", "password": "bad", "csrf_token": token},
        )
        assert r.status_code == 200

    blocked = client.post(
        "/login-safe",
        data={"username": "alice", "password": "bad", "csrf_token": token},
    )
    assert blocked.status_code == 429
    assert "Retry-After" in blocked.headers


# ---------------------------------------------------------------------------
# Search, UNION, and Boolean/Blind SQLi Modules
# ---------------------------------------------------------------------------

def test_search_tautology_vuln_vs_safe(client):
    vuln = client.get("/search", query_string={"mode": "vuln", "q": "' OR '1'='1"})
    safe = client.get("/search", query_string={"mode": "safe", "q": "' OR '1'='1"})
    assert vuln.status_code == 200 and "6 records" in vuln.get_data(as_text=True)
    assert safe.status_code == 200 and "0 records" in safe.get_data(as_text=True)


def test_union_lookup_vuln_vs_safe(client):
    payload = "0 UNION SELECT id, username, role FROM users"
    vuln = client.get("/union-lookup", query_string={"mode": "vuln", "id": payload})
    safe = client.get("/union-lookup", query_string={"mode": "safe", "id": payload})
    assert vuln.status_code == 200
    assert "alice" in vuln.get_data(as_text=True)
    assert "admin" in vuln.get_data(as_text=True)
    assert safe.status_code == 200
    assert "Product ID must be a valid integer." in safe.get_data(as_text=True)


def test_blind_check_vuln_vs_safe(client):
    vuln_true = client.get("/blind-check", query_string={"mode": "vuln", "username": "admin' AND 1=1 --"})
    vuln_false = client.get("/blind-check", query_string={"mode": "vuln", "username": "admin' AND 1=2 --"})
    safe_true = client.get("/blind-check", query_string={"mode": "safe", "username": "admin' AND 1=1 --"})
    assert "Oracle Result (TRUE)" in vuln_true.get_data(as_text=True)
    assert "Oracle Result (FALSE)" in vuln_false.get_data(as_text=True)
    assert "Oracle Result (FALSE)" in safe_true.get_data(as_text=True)


# ---------------------------------------------------------------------------
# Error Disclosure Toggle & Reset Guardrails
# ---------------------------------------------------------------------------

def test_sql_error_suppressed_when_flag_off(client):
    lab.app.config["SHOW_SQL_ERRORS"] = False
    token = extract_csrf(client, "/login-vuln")
    resp = client.post(
        "/login-vuln",
        data={"username": "'", "password": "x", "csrf_token": token},
    )
    body = resp.get_data(as_text=True)
    assert resp.status_code == 200
    assert "OperationalError" not in body
    assert "A database error occurred" in body


def test_reset_db_guardrails(client):
    token = extract_csrf(client, "/")

    # Disabled flag
    lab.app.config["ALLOW_DB_RESET"] = False
    r_disabled = client.post("/reset-db", data={"csrf_token": token})
    assert r_disabled.status_code == 403

    # Non-loopback remote address
    lab.app.config["ALLOW_DB_RESET"] = True
    r_remote = client.post(
        "/reset-db",
        data={"csrf_token": token},
        environ_base={"REMOTE_ADDR": "203.0.113.10"},
    )
    assert r_remote.status_code == 403

    # Required admin token header
    lab.app.config["RESET_DB_TOKEN"] = "lab8-secret-reset"
    r_no_hdr = client.post("/reset-db", data={"csrf_token": token})
    assert r_no_hdr.status_code == 403

    r_ok = client.post(
        "/reset-db",
        data={"csrf_token": token},
        headers={"X-Lab8-Reset-Token": "lab8-secret-reset"},
    )
    assert r_ok.status_code == 302


# ---------------------------------------------------------------------------
# Audit Logging (Structured JSONL, Redacted Payloads)
# ---------------------------------------------------------------------------

def test_audit_log_written_without_raw_secrets(client):
    secret_input = "super-sensitive-sqli-probe"
    client.get("/search", query_string={"mode": "safe", "q": secret_input})

    log_path = Path(lab.app.config["AUDIT_LOG_PATH"])
    assert log_path.exists()
    raw_lines = log_path.read_text(encoding="utf-8").strip().splitlines()
    assert len(raw_lines) >= 1

    entry = json.loads(raw_lines[-1])
    assert entry["route"] == "/search"
    assert entry["mode"] == "safe"
    assert entry["payload_len"] == len(secret_input)
    assert entry["payload_sha256"] and len(entry["payload_sha256"]) == 16
    assert secret_input not in raw_lines[-1]
