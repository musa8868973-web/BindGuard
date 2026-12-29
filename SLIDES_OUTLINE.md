# Lab 8 — 5-Slide Presentation Outline & Speaker Cues

**Target length:** ~5 minutes + Q&A  
**Live Demo URL:** `http://127.0.0.1:5000` (see also `DEMO_CHEATSHEET.md`)

---

## Slide 1 — Title & Scope Pivot
**On-slide bullets:**
- **Information Security Lab 8:** SQL Injection, OWASP ZAP & Remediation
- Local self-contained Flask + SQLite lab (`127.0.0.1:5000` only)
- Pivot note: Earlier Linux VM hit `BADSIG`, `Hash Sum mismatch`, and TLS `bad record MAC` blockers -> custom local lab fulfills all objectives offline

**Speaker cue:**
> "For Lab 8, we needed OWASP ZAP scanning, manual SQL injection testing, unusual response analysis, and remediation proof. Because the Linux VM hit APT/TLS blockers (`BADSIG`, `Hash Sum mismatch`, and `bad record MAC`), I pivoted to a self-contained Flask + SQLite lab bound strictly to `127.0.0.1:5000`."

---

## Slide 2 — Architecture & OWASP ZAP Scan
**On-slide bullets:**
- Routes discovered: `/`, `/login-vuln`, `/login-safe`, `/search?q=&mode=safe|vuln`
- Key ZAP findings: `[Paste top alerts from scripts/parse_zap_report.py]`
- **Visual placeholders:**
  - `evidence/zap_sites_tree.png`
  - `evidence/zap_alerts_summary.png`
  - `evidence/zap_request_response.png`

**Speaker cue:**
> "After running Traditional Spider, AJAX Spider, and Active Scan on `http://127.0.0.1:5000`, ZAP discovered all four core routes and flagged `[name your top alerts]`. Here are the Sites tree, Alerts summary, and a Request/Response detail."

---

## Slide 3 — Live Demo: Manual SQLi & Unusual Response
**On-slide bullets:**
- `/login-vuln` error trigger: username `'` -> raw SQLite `OperationalError`
- `/login-vuln` auth bypass: username `' OR '1'='1' --` -> logs in as `admin`
- `/search?mode=vuln&q=' OR '1'='1` -> returns all 6 products
- **Visual placeholders:** `evidence/manual_vuln_error.png`, `evidence/manual_vuln_bypass.png`

**Speaker cue (live action):**
1. Submit `'` on `/login-vuln` -> point out the raw SQLite error (unusual response).
2. Submit `' OR '1'='1' --` with any password -> show login as `Lab Administrator` (`admin`).
3. Mention or show `/search?mode=vuln&q=' OR '1'='1` dumping all 6 rows.

---

## Slide 4 — Remediation Proof (`/login-safe` & `/search?mode=safe`)
**On-slide bullets:**
- Fix: **Parameterized queries** (`?` placeholders) separate SQL code from data
- Salted password hashing (`check_password_hash`) + generic errors
- Verified: `' OR '1'='1' --` blocked; `alice / AlicePass#1` succeeds; `/search?mode=safe` returns 0 rows
- **Visual placeholder:** `evidence/manual_safe_proof.png`

**Speaker cue (live action):**
1. On `/login-safe`, submit `' OR '1'='1' --` -> clean `Invalid username or password.`
2. Log in with `alice` / `AlicePass#1` -> legitimate workflow still works.

---

## Slide 5 — Automated (ZAP) vs. Manual Testing & Key Takeaway
**On-slide bullets:**
- **OWASP ZAP:** Fast, repeatable baseline coverage & missing security headers
- **Manual testing:** Closes auth-bypass & business-logic blind spots; interprets unusual responses
- **Takeaway:** Combine both; fix SQLi structurally with parameterized queries + defense in depth

**Speaker cue:**
> "ZAP is great for broad crawling, header hygiene, and regression checks, while manual testing proves real impact like bypassing login as `admin` and catches subtle unusual responses. Happy to take any questions."

---

## Quick Q&A Prep

1. **Why not just escape or strip quotes?**  
   Blacklists are brittle across SQL dialects and encodings. Parameterized queries (`?`) eliminate the root cause by never letting input be parsed as SQL syntax.
2. **Why keep `lab8.db` strictly on `127.0.0.1`?**  
   Because `/login-vuln` and `/search?mode=vuln` are intentionally vulnerable; loopback binding prevents external exposure.
3. **What blind spot does ZAP have on login forms?**  
   Automated scanners don't always know whether an HTTP 200 response means "login failed" or "logged in as admin" without app-specific context.
4. **What defense-in-depth controls complement parameterized queries?**  
   Password hashing, generic error handling, least-privilege DB accounts, input allowlists, and HTTP security headers (`CSP`, `X-Frame-Options`, `X-Content-Type-Options`).
