# Lab 8 — 5-Minute Live Demo Cheatsheet

**Before you present:**
```powershell
cd C:\lab8-sqli-demo
python app.py
```
Keep `http://127.0.0.1:5000` open in one browser tab and your ZAP screenshots (or ZAP Desktop) ready in another.

---

## Minute 0:00 – 0:45 | Context & Scope Pivot
- **Say:** "Lab 8 covers automated scanning with OWASP ZAP, manual SQL injection testing, unusual response analysis, and remediation proof. Because the Linux VM hit `BADSIG`, `Hash Sum mismatch`, and TLS `bad record MAC` blockers installing Juice Shop, I pivoted to a self-contained Flask + SQLite lab bound strictly to `127.0.0.1:5000`."
- **Show:** Home page (`/`), highlighting side-by-side Vulnerable vs. Safe cards and zero external network calls.

---

## Minute 0:45 – 1:45 | Automated Scan (OWASP ZAP)
- **Show:** `zap_sites_tree.png` and `zap_alerts_summary.png` (plus `zap_request_response.png`).
- **Say:** "After running Traditional Spider, AJAX Spider, and Active Scan on `http://127.0.0.1:5000`, ZAP discovered `/`, `/login-vuln`, `/login-safe`, and `/search` with its query parameters, and flagged `[mention your top alerts, e.g. SQL Injection & missing headers]`."

---

## Minute 1:45 – 3:00 | Live Manual SQLi & Unusual Response (`/login-vuln` & `/search`)

### Payload 1 — Unusual Response / Error Disclosure
- **Route:** `http://127.0.0.1:5000/login-vuln`
- **Input:** Username = `'` | Password = `x`
- **Expected Output:** Raw SQLite `OperationalError` displayed.
- **Point out:** "Instead of a normal login failure, we get a raw database error — classic unusual response proving user input breaks out of the SQL string."

### Payload 2 — Authentication Bypass
- **Route:** `http://127.0.0.1:5000/login-vuln`
- **Input:** Username = `' OR '1'='1' --` | Password = `anything`
- **Expected Output:** `Authentication succeeded!` as **Lab Administrator** (`admin`, role: `admin`).
- **Point out:** "The `--` comments out the password check, and `'1'='1'` forces the `WHERE` clause true, returning the first user (`admin`)."

### Payload 3 — GET Parameter Dump (`/search`)
- **URL:** `http://127.0.0.1:5000/search?mode=vuln&q=' OR '1'='1`
- **Expected Output:** `Results (6)` — dumps every product in `lab8.db`.

---

## Minute 3:00 – 4:00 | Remediation Proof (`/login-safe` & `/search`)

### Test 1 — Blocked Bypass on `/login-safe`
- **Route:** `http://127.0.0.1:5000/login-safe`
- **Input:** Username = `' OR '1'='1' --` | Password = `anything`
- **Expected Output:** `Invalid username or password.` (no error, no bypass).

### Test 2 — Legitimate Login Still Works
- **Input:** Username = `alice` | Password = `AlicePass#1`
- **Expected Output:** `Authentication succeeded!` as **Alice Rahman** (`user`).

### Test 3 — Safe Search
- **URL:** `http://127.0.0.1:5000/search?mode=safe&q=' OR '1'='1`
- **Expected Output:** `Results (0)` — payload treated as literal text.

---

## Minute 4:00 – 5:00 | ZAP vs. Manual Comparison & Takeaway
- **Say:** "ZAP excels at broad crawling, security headers, and repeatable fuzzing. Manual testing excels at confirming business-logic impact — knowing that a HTTP 200 login response actually handed us the `admin` role. Fixing SQLi at the root requires parameterized queries (`?` placeholders), supported by password hashing, generic errors, and least privilege."

---

## Crisp Q&A Answers

1. **What is the root cause of SQL injection?**  
   Mixing untrusted data directly into SQL code (string concatenation), letting the database parser execute user input as syntax.
2. **Why do parameterized queries fix it completely?**  
   The SQL statement structure is parsed first with `?` placeholders; user input is bound strictly as literal data afterward, so quotes or `--` can never alter query logic.
3. **Why did you use `check_password_hash` on `/login-safe`?**  
   Even if the database is leaked, salted password hashes prevent trivial plaintext credential recovery.
4. **Why might ZAP miss an auth bypass?**  
   Scanners rely on error signatures and response diffs; they don't always understand whether a `200 OK` page means "failed login" or "logged in as admin" without app-specific context.
5. **Is this app safe to leave running?**  
   It binds strictly to `127.0.0.1:5000` (loopback only), uses synthetic data, and should be stopped with `Ctrl+C` after the demo.
