"""
Modular security controls and telemetry helpers for CS291 Lab 8.

Includes:
- Session-backed CSRF token generation & constant-time validation
- Configurable HTTP security headers middleware (and Server banner removal)
- Simple in-memory sliding-window failed-login rate limiter / backoff
- Structured JSONL audit logger with redacted payload hashes (no raw secrets)
- Loopback + optional header guard for state-changing admin routes
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from flask import Flask, Response, g, request, session
from werkzeug.security import generate_password_hash

# Precomputed dummy hash so /login-safe performs hash verification work
# even when the username does not exist (reduces timing-based enumeration).
DUMMY_PASSWORD_HASH = generate_password_hash("lab8-constant-time-dummy-password")

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "object-src 'none'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'"
    ),
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
}

LOCAL_LOOPBACK_ADDRS = {"127.0.0.1", "::1", "localhost"}


def env_bool(name: str, default: bool) -> bool:
    """Parse boolean environment variables safely."""
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


# ---------------------------------------------------------------------------
# CSRF Protection
# ---------------------------------------------------------------------------

def get_csrf_token() -> str:
    """Return the current session CSRF token, generating one if absent."""
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def validate_csrf_token() -> bool:
    """Validate CSRF token submitted via form field or X-CSRF-Token header."""
    expected = session.get("_csrf_token")
    if not expected:
        return False
    submitted = (
        request.form.get("csrf_token")
        or request.headers.get("X-CSRF-Token")
        or ""
    )
    if not submitted:
        return False
    return hmac.compare_digest(str(expected), str(submitted))


# ---------------------------------------------------------------------------
# Rate Limiting / Failed-Login Backoff
# ---------------------------------------------------------------------------

class LoginRateLimiter:
    """Thread-light in-memory sliding window limiter for failed logins."""

    def __init__(self, max_attempts: int = 5, window_seconds: int = 60) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._failures: dict[str, deque[float]] = defaultdict(deque)

    def _prune(self, key: str, now: float) -> deque[float]:
        q = self._failures[key]
        cutoff = now - self.window_seconds
        while q and q[0] < cutoff:
            q.popleft()
        return q

    def check(self, key: str) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds)."""
        now = time.monotonic()
        q = self._prune(key, now)
        if len(q) >= self.max_attempts:
            retry_after = max(1, int(self.window_seconds - (now - q[0])))
            return False, retry_after
        return True, 0

    def record_failure(self, key: str) -> None:
        now = time.monotonic()
        self._prune(key, now).append(now)

    def clear(self, key: str) -> None:
        self._failures.pop(key, None)

    def reset_all(self) -> None:
        self._failures.clear()


# ---------------------------------------------------------------------------
# Structured JSONL Audit Logging
# ---------------------------------------------------------------------------

def payload_digest(raw: str | None) -> tuple[str | None, int]:
    """Return (truncated_sha256, length) without exposing raw payload content."""
    if not raw:
        return None, 0
    text = str(raw)
    digest = hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:16]
    return digest, len(text)


def write_audit_event(
    log_path: Path,
    *,
    route: str,
    method: str,
    mode: str,
    payload: str | None,
    outcome: str,
    status_code: int,
    latency_ms: float,
    extra: dict[str, Any] | None = None,
) -> None:
    """Append one compact structured JSON event to logs/audit.jsonl."""
    digest, length = payload_digest(payload)
    event: dict[str, Any] = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "route": route,
        "method": method,
        "mode": mode,
        "payload_sha256": digest,
        "payload_len": length,
        "outcome": outcome,
        "status_code": status_code,
        "latency_ms": round(latency_ms, 2),
    }
    if extra:
        event.update(extra)

    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(event, separators=(",", ":")) + "\n")
    except OSError:
        # Never crash request handling if disk logging is temporarily unavailable.
        pass


# ---------------------------------------------------------------------------
# Request Guardrails
# ---------------------------------------------------------------------------

def is_loopback_request() -> bool:
    """Return True if the request originates from loopback."""
    remote = (request.remote_addr or "").strip()
    return remote in LOCAL_LOOPBACK_ADDRS


def is_reset_authorized(app: Flask) -> tuple[bool, str]:
    """Check whether POST /reset-db is permitted under current guardrails."""
    if not app.config.get("ALLOW_DB_RESET", True):
        return False, "Database reset is disabled by configuration."

    if app.config.get("REQUIRE_LOOPBACK_FOR_RESET", True) and not is_loopback_request():
        return False, "Database reset is restricted to local loopback requests."

    required_token = app.config.get("RESET_DB_TOKEN", "")
    if required_token:
        provided = request.headers.get("X-Lab8-Reset-Token", "")
        if not provided or not hmac.compare_digest(required_token, provided):
            return False, "Missing or invalid X-Lab8-Reset-Token header."

    return True, ""


def register_security_middleware(app: Flask) -> None:
    """Attach timing, CSRF template helper, and toggleable security headers."""
    app.jinja_env.globals["csrf_token"] = get_csrf_token

    @app.before_request
    def _start_timer() -> None:
        g._req_start = time.perf_counter()

    @app.after_request
    def _apply_headers(response: Response) -> Response:
        if app.config.get("SECURITY_HEADERS_ENABLED", True):
            for header, value in SECURITY_HEADERS.items():
                response.headers.setdefault(header, value)
            # Strip server version banner when hardened headers are enabled
            response.headers["Server"] = "lab8"
        return response
