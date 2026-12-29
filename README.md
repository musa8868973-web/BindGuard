# CS291 Lab 8 — Dual-Mode SQLi & OWASP ZAP AppSec Workbench

A self-contained, local-first **Flask + SQLite** application security workbench built for **CS291 — Information Security Lab 8** (*BSAI-2025, Fall 2026*). It pairs intentionally vulnerable educational endpoints with hardened remediated implementations, CSRF/header middleware, rate limiting, structured audit telemetry, automated security tests, and OWASP ZAP triage tooling.

> **WARNING — Strictly Local Educational Use Only**  
> Vulnerable routes (`/login-vuln`, `/search?mode=vuln`, `/union-lookup?mode=vuln`, `/blind-check?mode=vuln`) are **intentionally unsafe** and **must never be deployed to production or exposed to a public network**. All synthetic accounts and products live in local SQLite (`lab8.db`), bound strictly to `127.0.0.1:5000`.

---

## Architecture

```mermaid
flowchart LR
    U["Browser / OWASP ZAP (127.0.0.1)"] --> MW["Security Middleware\n(security.py)"]
    MW --> CSRF["CSRF + Loopback/Token\nGuardrails"]
    MW --> HDR["Toggleable Headers\nCSP · XFO · XCTO · RP"]
    CSRF --> APP["Flask Routes (app.py)"]
    APP --> V["Vulnerable Demo Modes\n(/login-vuln, mode=vuln)"]
    APP --> S["Hardened Safe Modes\n(/login-safe, mode=safe)"]
    S --> RL["Login Rate Limiter\n+ Constant-Time Check"]
    V --> DB[("SQLite\nlab8.db")]
    S --> DB
    APP --> LOG[("Structured Audit Log\nlogs/audit.jsonl")]
    DB --> TEST["pytest · bandit · ruff\n(tests/ & CI)"]
```

---

## One-Command Setup

### Local Python (Windows PowerShell)
```powershell
python -m venv .venv; .\.venv\Scripts\Activate.ps1; python -m pip install -r requirements.txt; python app.py
```
Open: **http://127.0.0.1:5000/**

### Docker Compose (Loopback-Bound Only)
```bash
docker compose up --build
```
Bound strictly to `127.0.0.1:5000:5000` with `no-new-privileges:true` and non-root runtime user.

---

## Endpoints & Security Modules

| Module | Route | Vulnerable Mode | Hardened / Safe Mode |
| --- | --- | --- | --- |
| **Auth Tautology** | `POST /login-vuln` vs `/login-safe` | Raw SQL string interpolation; bypass with `' OR '1'='1` | Parameterized `?`, salted hash verification, constant-time dummy check, `429` rate limiting |
| **Search `LIKE` SQLi** | `GET /search?q=&mode=safe\|vuln` | Unparameterized `LIKE '%{q}%'` dumps all 6 products | Parameterized `LIKE ?` treats payload as literal text (`0 records`) |
| **UNION Read SQLi** | `GET /union-lookup?id=&mode=safe\|vuln` | Unvalidated ID allows `0 UNION SELECT id, username, role FROM users` | Strict integer parsing + parameterized `WHERE id = ?` |
| **Boolean / Blind SQLi** | `GET /blind-check?username=&mode=safe\|vuln` | True/false oracle reflects injected condition (`admin' AND 1=1 --`) | Parameterized `SELECT 1 FROM users WHERE username = ?` |
| **DB Reset Guardrail** | `POST /reset-db` | Previously fuzzed during ZAP scans | Protected by CSRF token, `ALLOW_DB_RESET`, loopback check, and optional `X-Lab8-Reset-Token` |

---

## Before vs. After Hardening

| Control | Before (Initial Lab) | After (Portfolio AppSec Workbench) | Evidence / Verification |
| --- | --- | --- | --- |
| **Security Headers** | Missing `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy` | Toggleable middleware (`SECURITY_HEADERS_ENABLED=1`) + `Server: lab8` banner mask | `tests/test_security_controls.py` |
| **CSRF Protection** | Unprotected `POST` forms & `/reset-db` | Session-backed CSRF token (`hmac.compare_digest`) + `SameSite=Lax`, `HttpOnly` cookies | `tests/test_security_controls.py` |
| **SQL Error Handling** | Raw SQLite `OperationalError` exposed by default | Suppressed when `APP_ENV=production` or `SHOW_SQL_ERRORS=0`; opt-in lab toggle only | [manual_sqli_transcript.txt](evidence/manual_sqli_transcript.txt) |
| **Auth Enumeration & Brute Force** | No rate limit; short-circuit missing-user check | Sliding-window `429 Too Many Requests` + `Retry-After` + dummy `check_password_hash()` | `tests/test_security_controls.py` |
| **Audit Telemetry** | Console output only | Structured JSONL (`logs/audit.jsonl`) with truncated SHA-256 hash & length (no raw secrets) | `logs/audit.jsonl` |
| **Evidence Artifacts** | Manual transcript + ZAP screenshots placeholders | Add captured screenshots under `evidence/` (`zap_sites_tree.png`, `zap_alerts_summary.png`, `manual_vuln_bypass.png`, `manual_safe_proof.png`) | [REPORT_DRAFT.md](REPORT_DRAFT.md) |

---

## OWASP ZAP Triage Context (10 Alerts Workflow)

When triaging an exported OWASP ZAP scan (`evidence/zap_report.json`), run:

```powershell
python scripts/triage_zap_report.py evidence/zap_report.json --out evidence/zap_triage.md
```

This normalizes raw alerts (typically ~10 baseline findings on local Flask apps, spanning SQL Injection, missing security headers, Server banner leakage, and informational/false-positive rules) into a Markdown table tagged **`Confirmed`**, **`False Positive`**, or **`Needs Review`** with CWE/WASC identifiers.

---

## Testing, SAST & CI/CD

Install dev tools and run locally:
```powershell
python -m pip install -r requirements-dev.txt
pytest -q
bandit -r app.py security.py scripts -ll -s B608
ruff check app.py security.py scripts tests
pip-audit -r requirements.txt
```

- **CI Pipeline:** [`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs `ruff`, `pytest`, `bandit`, and `pip-audit` on every push/PR.
- **Manual ZAP Baseline:** [`.github/workflows/zap-baseline.yml`](.github/workflows/zap-baseline.yml) runs via `workflow_dispatch` against an ephemeral loopback server.

---

## Configuration Flags

| Environment Variable | Default (`APP_ENV=lab`) | Purpose |
| --- | --- | --- |
| `APP_ENV` | `lab` | Set to `production` to disable error disclosure, DB reset, and enable `Secure` cookies |
| `SECURITY_HEADERS_ENABLED` | `1` | Toggle `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy` |
| `CSRF_ENABLED` | `1` | Enforce CSRF token validation on all `POST` routes |
| `SHOW_SQL_ERRORS` | `1` (lab) / `0` (prod) | Opt-in raw SQLite syntax error display on vulnerable routes |
| `ALLOW_DB_RESET` | `1` (lab) / `0` (prod) | Enable/disable `POST /reset-db` |
| `RESET_DB_TOKEN` | *(empty)* | Optional required `X-Lab8-Reset-Token` header for `POST /reset-db` |
| `LOGIN_RATE_LIMIT_MAX` | `5` | Failed attempts allowed before HTTP `429` backoff |
| `LOGIN_RATE_LIMIT_WINDOW` | `60` | Sliding window duration in seconds |

---

## What I'd Harden Next

1. **Persistent Distributed Rate Limiting:** Move `LoginRateLimiter` from in-memory deque storage to Redis/SQLite with exponential backoff per IP + account pair.
2. **CSP Nonces (Remove `'unsafe-inline'`):** Replace inline script/style allowances with per-request cryptographic nonces for strict CSP Level 3 compliance.
3. **WSGI & Reverse Proxy Deployment:** Serve via Gunicorn behind a hardened reverse proxy with TLS termination, HSTS, and strict request size/timeout limits.
4. **Centralized Log Shipping & Integrity:** Ship `logs/audit.jsonl` to a structured SIEM sink with log rotation and tamper-evident chaining.
5. **Pre-commit Secret Scanning:** Add `gitleaks` / `detect-secrets` hooks and GitHub branch protection requiring all AppSec CI checks to pass before merge.
6. **ORM / Query Builder Separation:** Enforce parameterized query interfaces by lint rule (e.g., Semgrep custom rule banning f-strings in `db.execute(...)`) so vulnerable patterns cannot accidentally ship.
