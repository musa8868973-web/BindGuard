"""
Information Security Lab 8 (CS291) — Local SQL Injection & OWASP ZAP Workbench

STRICTLY LOCAL EDUCATIONAL DEMO:
- Intentionally vulnerable modes are UNSAFE and must NEVER be deployed to production.
- Binds exclusively to 127.0.0.1:5000 (never 0.0.0.0).
- Auto-creates and seeds local SQLite DB (lab8.db) on startup.
- Zero external network calls or third-party CDNs.
"""

from __future__ import annotations

import os
import sqlite3
import time
from pathlib import Path

from flask import Flask, g, redirect, render_template, request, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from security import (
    DUMMY_PASSWORD_HASH,
    LoginRateLimiter,
    env_bool,
    is_reset_authorized,
    register_security_middleware,
    validate_csrf_token,
    write_audit_event,
)

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "lab8.db"
AUDIT_LOG_PATH = BASE_DIR / "logs" / "audit.jsonl"

app = Flask(__name__)

APP_ENV = os.getenv("APP_ENV", "lab").strip().lower()
IS_LAB_MODE = APP_ENV != "production"

app.config.update(
    SECRET_KEY=os.getenv("SECRET_KEY") or os.urandom(32),
    APP_ENV=APP_ENV,
    SECURITY_HEADERS_ENABLED=env_bool("SECURITY_HEADERS_ENABLED", True),
    CSRF_ENABLED=env_bool("CSRF_ENABLED", True),
    # Suppress raw SQLite errors in production; allow opt-in educational toggle in lab mode.
    SHOW_SQL_ERRORS=env_bool("SHOW_SQL_ERRORS", IS_LAB_MODE),
    ALLOW_DB_RESET=env_bool("ALLOW_DB_RESET", IS_LAB_MODE),
    REQUIRE_LOOPBACK_FOR_RESET=env_bool("REQUIRE_LOOPBACK_FOR_RESET", True),
    RESET_DB_TOKEN=os.getenv("RESET_DB_TOKEN", ""),
    LOGIN_RATE_LIMIT_MAX=int(os.getenv("LOGIN_RATE_LIMIT_MAX", "5")),
    LOGIN_RATE_LIMIT_WINDOW=int(os.getenv("LOGIN_RATE_LIMIT_WINDOW", "60")),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=not IS_LAB_MODE,
    AUDIT_LOG_PATH=AUDIT_LOG_PATH,
    DB_PATH=DB_PATH,
)

rate_limiter = LoginRateLimiter(
    max_attempts=app.config["LOGIN_RATE_LIMIT_MAX"],
    window_seconds=app.config["LOGIN_RATE_LIMIT_WINDOW"],
)

register_security_middleware(app)


# ---------------------------------------------------------------------------
# Internal Helpers
# ---------------------------------------------------------------------------

def _elapsed_ms() -> float:
    start = getattr(g, "_req_start", None)
    if start is None:
        return 0.0
    return (time.perf_counter() - start) * 1000.0


def _audit(
    route: str,
    mode: str,
    payload: str | None,
    outcome: str,
    status_code: int,
    extra: dict | None = None,
) -> None:
    write_audit_event(
        Path(app.config["AUDIT_LOG_PATH"]),
        route=route,
        method=request.method,
        mode=mode,
        payload=payload,
        outcome=outcome,
        status_code=status_code,
        latency_ms=_elapsed_ms(),
        extra=extra,
    )


def _check_csrf() -> bool:
    if not app.config.get("CSRF_ENABLED", True):
        return True
    return validate_csrf_token()


# ---------------------------------------------------------------------------
# Database Helpers
# ---------------------------------------------------------------------------

def get_db() -> sqlite3.Connection:
    if "db" not in g:
        conn = sqlite3.connect(app.config["DB_PATH"])
        conn.row_factory = sqlite3.Row
        g.db = conn
    return g.db


@app.teardown_appcontext
def close_db(_exc=None) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db(reset: bool = False) -> None:
    """Create schema and seed demo users/products into SQLite DB."""
    db_path = Path(app.config["DB_PATH"])
    if reset and db_path.exists():
        db = g.pop("db", None)
        if db is not None:
            db.close()
        db_path.unlink()

    conn = sqlite3.connect(db_path)
    cur = conn.cursor()

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_plain TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL,
            full_name TEXT NOT NULL
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS products (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            category TEXT NOT NULL,
            price REAL NOT NULL,
            description TEXT NOT NULL
        )
        """
    )

    if cur.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        demo_users = [
            ("admin", "AdminLab8!2026", "admin", "Lab Administrator"),
            ("alice", "AlicePass#1", "user", "Alice Rahman"),
            ("bob", "BobPass#2", "user", "Bob Chen"),
        ]
        for username, plain_pw, role, full_name in demo_users:
            cur.execute(
                """
                INSERT INTO users (username, password_plain, password_hash, role, full_name)
                VALUES (?, ?, ?, ?, ?)
                """,
                (username, plain_pw, generate_password_hash(plain_pw), role, full_name),
            )

    if cur.execute("SELECT COUNT(*) FROM products").fetchone()[0] == 0:
        demo_products = [
            ("Hardware Security Key", "Authentication", 49.99, "FIDO2 USB-C MFA token for phishing-resistant logins."),
            ("Encrypted USB Drive", "Storage", 79.50, "AES-256 hardware-encrypted flash drive (64 GB)."),
            ("Privacy Screen Filter", "Physical", 29.00, "14-inch laptop anti-glare viewing angle filter."),
            ("Network Tap Adapter", "Monitoring", 119.00, "Passive Ethernet tap for local lab packet capture."),
            ("Security Lab Handbook", "Books", 34.25, "Concise reference on OWASP Top 10 and secure coding."),
            ("Webcam Cover Slider", "Physical", 7.99, "Ultra-thin sliding shutter for laptop cameras."),
        ]
        cur.executemany(
            "INSERT INTO products (name, category, price, description) VALUES (?, ?, ?, ?)",
            demo_products,
        )

    conn.commit()
    conn.close()


init_db(reset=False)


# ---------------------------------------------------------------------------
# Error Handlers
# ---------------------------------------------------------------------------

@app.errorhandler(500)
def handle_internal_error(_exc):
    _audit(request.path, "system", None, "internal_error", 500)
    return (
        render_template(
            "index.html",
            user_count=0,
            product_count=0,
            message=None,
            error_message="An unexpected server error occurred. Details have been suppressed.",
        ),
        500,
    )


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    message = request.args.get("msg")
    db = get_db()
    user_count = db.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    product_count = db.execute("SELECT COUNT(*) FROM products").fetchone()[0]
    return render_template(
        "index.html",
        user_count=user_count,
        product_count=product_count,
        message=message,
        error_message=None,
    )


@app.route("/login-vuln", methods=["GET", "POST"])
def login_vuln():
    """Intentionally vulnerable login using raw SQL string concatenation."""
    error = None
    sql_error = None
    executed_query = None
    user = None
    username = ""
    status_code = 200

    if request.method == "POST":
        if not _check_csrf():
            error = "Invalid or missing CSRF token."
            status_code = 403
            _audit("/login-vuln", "vuln", None, "csrf_rejected", status_code)
        else:
            username = request.form.get("username", "")
            password = request.form.get("password", "")

            # VULNERABLE: Direct string interpolation allows SQL injection.
            # Kept intentionally for Lab 8 educational demonstration.
            executed_query = (
                f"SELECT id, username, role, full_name FROM users "
                f"WHERE username = '{username}' AND password_plain = '{password}'"
            )

            db = get_db()
            try:
                row = db.execute(executed_query).fetchone()
                if row:
                    user = dict(row)
                    _audit("/login-vuln", "vuln", username, "auth_success", 200)
                else:
                    error = "Invalid username or password."
                    _audit("/login-vuln", "vuln", username, "auth_failed", 200)
            except sqlite3.Error as exc:
                if app.config.get("SHOW_SQL_ERRORS", False):
                    sql_error = f"{type(exc).__name__}: {exc}"
                error = "A database error occurred while executing the query."
                _audit("/login-vuln", "vuln", username, "sql_error", 200)

    return (
        render_template(
            "login.html",
            mode="vuln",
            title="Vulnerable Login",
            action_url=url_for("login_vuln"),
            username=username,
            user=user,
            error=error,
            sql_error=sql_error,
            executed_query=executed_query,
            rate_limited=False,
        ),
        status_code,
    )


@app.route("/login-safe", methods=["GET", "POST"])
def login_safe():
    """Fixed login using parameterized SQLite queries, hash verification & rate limiting."""
    error = None
    executed_query = None
    user = None
    username = ""
    status_code = 200
    rate_limited = False
    retry_after = 0

    if request.method == "POST":
        if not _check_csrf():
            error = "Invalid or missing CSRF token."
            status_code = 403
            _audit("/login-safe", "safe", None, "csrf_rejected", status_code)
        else:
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            limiter_key = f"{request.remote_addr or 'local'}:{username.lower() or '*'}"

            allowed, retry_after = rate_limiter.check(limiter_key)
            if not allowed:
                error = f"Too many failed login attempts. Try again in {retry_after}s."
                status_code = 429
                rate_limited = True
                _audit("/login-safe", "safe", username, "rate_limited", status_code)
            elif not username or not password:
                error = "Username and password are required."
                _audit("/login-safe", "safe", username, "validation_failed", 200)
            else:
                # SAFE: Parameterized query binds user input as data, never SQL syntax.
                executed_query = (
                    "SELECT id, username, password_hash, role, full_name "
                    "FROM users WHERE username = ?"
                )
                db = get_db()
                row = db.execute(executed_query, (username,)).fetchone()
                # Constant-time style verification: always run hash check to reduce enumeration timing.
                stored_hash = row["password_hash"] if row else DUMMY_PASSWORD_HASH
                pw_ok = check_password_hash(stored_hash, password)

                if row and pw_ok:
                    rate_limiter.clear(limiter_key)
                    user = {
                        "id": row["id"],
                        "username": row["username"],
                        "role": row["role"],
                        "full_name": row["full_name"],
                    }
                    _audit("/login-safe", "safe", username, "auth_success", 200)
                else:
                    rate_limiter.record_failure(limiter_key)
                    error = "Invalid username or password."
                    _audit("/login-safe", "safe", username, "auth_failed", 200)

    response = app.make_response(
        render_template(
            "login.html",
            mode="safe",
            title="Safe Login (Parameterized)",
            action_url=url_for("login_safe"),
            username=username,
            user=user,
            error=error,
            sql_error=None,
            executed_query=executed_query,
            rate_limited=rate_limited,
        )
    )
    response.status_code = status_code
    if rate_limited and retry_after > 0:
        response.headers["Retry-After"] = str(retry_after)
    return response


@app.route("/search", methods=["GET"])
def search():
    """Product search route supporting safe (default) and vulnerable demo modes."""
    q = request.args.get("q", "")
    mode = request.args.get("mode", "safe")
    if mode not in ("safe", "vuln"):
        mode = "safe"

    products = []
    executed_query = None
    sql_error = None
    db = get_db()

    if mode == "vuln":
        # VULNERABLE: Raw string interpolation for educational GET-parameter testing.
        executed_query = (
            "SELECT id, name, category, price, description FROM products "
            f"WHERE name LIKE '%{q}%' OR description LIKE '%{q}%'"
        )
        try:
            products = db.execute(executed_query).fetchall()
            _audit("/search", "vuln", q, "query_ok", 200, {"rows": len(products)})
        except sqlite3.Error as exc:
            if app.config.get("SHOW_SQL_ERRORS", False):
                sql_error = f"{type(exc).__name__}: {exc}"
            _audit("/search", "vuln", q, "sql_error", 200)
    else:
        # SAFE: Parameterized LIKE query.
        executed_query = (
            "SELECT id, name, category, price, description FROM products "
            "WHERE name LIKE ? OR description LIKE ?"
        )
        pattern = f"%{q}%"
        products = db.execute(executed_query, (pattern, pattern)).fetchall()
        _audit("/search", "safe", q, "query_ok", 200, {"rows": len(products)})

    return render_template(
        "search.html",
        q=q,
        mode=mode,
        products=products,
        executed_query=executed_query,
        sql_error=sql_error,
    )


@app.route("/union-lookup", methods=["GET"])
def union_lookup():
    """UNION-based read SQLi module (vulnerable string interpolation vs. safe integer binding)."""
    item_id = request.args.get("id", "1")
    mode = request.args.get("mode", "safe")
    if mode not in ("safe", "vuln"):
        mode = "safe"

    rows = []
    executed_query = None
    sql_error = None
    validation_error = None
    db = get_db()

    if mode == "vuln":
        # VULNERABLE: Unvalidated numeric ID allows UNION SELECT data extraction.
        executed_query = (
            "SELECT id, name, category FROM products "
            f"WHERE id = {item_id}"
        )
        try:
            rows = db.execute(executed_query).fetchall()
            _audit("/union-lookup", "vuln", item_id, "query_ok", 200, {"rows": len(rows)})
        except sqlite3.Error as exc:
            if app.config.get("SHOW_SQL_ERRORS", False):
                sql_error = f"{type(exc).__name__}: {exc}"
            _audit("/union-lookup", "vuln", item_id, "sql_error", 200)
    else:
        executed_query = "SELECT id, name, category FROM products WHERE id = ?"
        try:
            parsed_id = int(item_id)
        except (TypeError, ValueError):
            validation_error = "Product ID must be a valid integer."
            _audit("/union-lookup", "safe", item_id, "validation_failed", 200)
        else:
            rows = db.execute(executed_query, (parsed_id,)).fetchall()
            _audit("/union-lookup", "safe", item_id, "query_ok", 200, {"rows": len(rows)})

    return render_template(
        "union_lookup.html",
        item_id=item_id,
        mode=mode,
        rows=rows,
        executed_query=executed_query,
        sql_error=sql_error,
        validation_error=validation_error,
    )


@app.route("/blind-check", methods=["GET"])
def blind_check():
    """Boolean/blind SQLi oracle module (vulnerable interpolation vs. safe parameterized lookup)."""
    username = request.args.get("username", "")
    mode = request.args.get("mode", "safe")
    if mode not in ("safe", "vuln"):
        mode = "safe"

    exists = None
    executed_query = None
    sql_error = None
    db = get_db()

    if username:
        if mode == "vuln":
            # VULNERABLE: Boolean oracle reflects truthiness of injected SQL condition.
            executed_query = f"SELECT 1 FROM users WHERE username = '{username}'"
            try:
                exists = db.execute(executed_query).fetchone() is not None
                _audit("/blind-check", "vuln", username, f"exists_{str(exists).lower()}", 200)
            except sqlite3.Error as exc:
                if app.config.get("SHOW_SQL_ERRORS", False):
                    sql_error = f"{type(exc).__name__}: {exc}"
                _audit("/blind-check", "vuln", username, "sql_error", 200)
        else:
            executed_query = "SELECT 1 FROM users WHERE username = ?"
            exists = db.execute(executed_query, (username,)).fetchone() is not None
            _audit("/blind-check", "safe", username, f"exists_{str(exists).lower()}", 200)

    return render_template(
        "blind_check.html",
        username=username,
        mode=mode,
        exists=exists,
        executed_query=executed_query,
        sql_error=sql_error,
    )


@app.route("/reset-db", methods=["POST"])
def reset_db():
    """Reset and reseed SQLite DB cleanly, protected by CSRF + loopback/admin guardrails."""
    authorized, reason = is_reset_authorized(app)
    if not authorized:
        _audit("/reset-db", "admin", None, "reset_forbidden", 403)
        return (
            render_template(
                "index.html",
                user_count=0,
                product_count=0,
                message=None,
                error_message=reason,
            ),
            403,
        )

    if not _check_csrf():
        _audit("/reset-db", "admin", None, "csrf_rejected", 403)
        return (
            render_template(
                "index.html",
                user_count=0,
                product_count=0,
                message=None,
                error_message="Invalid or missing CSRF token for database reset.",
            ),
            403,
        )

    init_db(reset=True)
    rate_limiter.reset_all()
    _audit("/reset-db", "admin", None, "reset_ok", 302)
    return redirect(url_for("index", msg="Database reset and reseeded cleanly."))


if __name__ == "__main__":
    # Strictly loopback only; never bind to 0.0.0.0.
    app.run(host="127.0.0.1", port=5000, debug=False)
