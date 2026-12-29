"""
Capture reproducible manual SQLi, remediation, and HTTP header evidence
from the local Flask app into evidence/manual_sqli_transcript.txt.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
EVIDENCE_DIR = BASE_DIR / "evidence"
EVIDENCE_DIR.mkdir(exist_ok=True)

sys.path.insert(0, str(BASE_DIR))
import app as lab

CSRF_RE = re.compile(r'name="csrf_token"\s+value="([^"]+)"')


def get_csrf(client, path: str) -> str:
    resp = client.get(path)
    match = CSRF_RE.search(resp.get_data(as_text=True))
    return match.group(1) if match else ""


lab.rate_limiter.reset_all()
client = lab.app.test_client()
lines: list[str] = []


def record(title: str, resp, snippet_keywords: list[str]) -> None:
    lines.append("=" * 72)
    lines.append(f"CASE: {title}")
    lines.append(f"STATUS: {resp.status_code}")
    lines.append("HEADERS:")
    for k, v in resp.headers.items():
        lines.append(f"  {k}: {v}")
    body = resp.get_data(as_text=True)
    matched = [kw for kw in snippet_keywords if kw in body]
    lines.append(f"MATCHED EVIDENCE MARKERS: {matched}")
    lines.append("")


r_home = client.get("/")
record("GET / (baseline headers check)", r_home, ["BinfGuard", "admin", "alice", "bob"])

expected_headers = ["Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy"]
missing = [h for h in expected_headers if h not in r_home.headers]
lines.append(f"MISSING SECURITY HEADERS ON /: {missing}")
lines.append("")

csrf_vuln = get_csrf(client, "/login-vuln")
record(
    "POST /login-vuln | username=' OR '1'='1 | password=' OR '1'='1 (Lab Manual Auth Bypass)",
    client.post("/login-vuln", data={"username": "' OR '1'='1", "password": "' OR '1'='1", "csrf_token": csrf_vuln}),
    ["Authentication Succeeded", "Lab Administrator", "admin"],
)
record(
    "POST /login-vuln | username=' OR '1'='1' -- | password=anything (Comment Auth Bypass)",
    client.post("/login-vuln", data={"username": "' OR '1'='1' --", "password": "anything", "csrf_token": csrf_vuln}),
    ["Authentication Succeeded", "Lab Administrator", "admin"],
)
record(
    "POST /login-vuln | username=' | password=x (Unusual Response / SQL Error)",
    client.post("/login-vuln", data={"username": "'", "password": "x", "csrf_token": csrf_vuln}),
    ["OperationalError", "A database error occurred"],
)

csrf_safe = get_csrf(client, "/login-safe")
record(
    "POST /login-safe | username=' OR '1'='1 | password=' OR '1'='1 (Lab Manual Payload Blocked)",
    client.post("/login-safe", data={"username": "' OR '1'='1", "password": "' OR '1'='1", "csrf_token": csrf_safe}),
    ["Invalid username or password."],
)
record(
    "POST /login-safe | username=' OR '1'='1' -- | password=anything (Remediation Block)",
    client.post("/login-safe", data={"username": "' OR '1'='1' --", "password": "anything", "csrf_token": csrf_safe}),
    ["Invalid username or password."],
)
record(
    "POST /login-safe | username=alice | password=AlicePass#1 (Legitimate Login)",
    client.post("/login-safe", data={"username": "alice", "password": "AlicePass#1", "csrf_token": csrf_safe}),
    ["Authentication Succeeded", "Alice Rahman"],
)
record(
    "GET /search?mode=vuln&q=' OR '1'='1 (Vulnerable Search Dump)",
    client.get("/search", query_string={"mode": "vuln", "q": "' OR '1'='1"}),
    ["6 records"],
)
record(
    "GET /search?mode=safe&q=' OR '1'='1 (Safe Search Literal Match)",
    client.get("/search", query_string={"mode": "safe", "q": "' OR '1'='1"}),
    ["0 records"],
)
record(
    "GET /union-lookup?mode=vuln&id=0 UNION SELECT id, username, role FROM users",
    client.get("/union-lookup", query_string={"mode": "vuln", "id": "0 UNION SELECT id, username, role FROM users"}),
    ["admin", "alice"],
)
record(
    "GET /union-lookup?mode=safe&id=0 UNION SELECT id, username, role FROM users",
    client.get("/union-lookup", query_string={"mode": "safe", "id": "0 UNION SELECT id, username, role FROM users"}),
    ["Product ID must be a valid integer."],
)
record(
    "GET /blind-check?mode=vuln&username=admin' AND 1=1 --",
    client.get("/blind-check", query_string={"mode": "vuln", "username": "admin' AND 1=1 --"}),
    ["Oracle Result (TRUE)"],
)
record(
    "GET /blind-check?mode=safe&username=admin' AND 1=1 --",
    client.get("/blind-check", query_string={"mode": "safe", "username": "admin' AND 1=1 --"}),
    ["Oracle Result (FALSE)"],
)

out_path = EVIDENCE_DIR / "manual_sqli_transcript.txt"
out_path.write_text("\n".join(lines), encoding="utf-8")
print(f"SAVED: {out_path}")
print(f"MISSING_HEADERS: {missing}")
