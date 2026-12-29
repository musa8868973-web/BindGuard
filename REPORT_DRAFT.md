# Information Security Lab 8 — Submission Report Draft

| Field | Details |
| --- | --- |
| **Course Title** | Information Security Lab |
| **Course Code** | CS291 |
| **Lab Title** | Lab 8: Database Security Assessment with OWASP ZAP and Juice Shop *(Local Flask + SQLite Substitute)* |
| **Batch** | `[BSAI-2025 A / BSAI-2025 B]` |
| **Semester** | Fall 2026 |
| **Instructor** | Lec. Murtaza Mehdi |
| **Lab Engineer** | `[Lab Engineer Name]` |
| **Student Name / Roll No.** | `[Muhammad Musa / F25607234.]` |
| **Target Environment** | `http://127.0.0.1:5000` (Loopback Only) |
| **Submission Date** | `[Date]` |

---

## 1. Objectives, Scope & Pivot Note

### Lab Objectives (CS291 Manual)
1. Become familiar with **OWASP ZAP** for identifying web application security vulnerabilities.
2. Conduct **automated** and **manual** security testing to detect database-related vulnerabilities, especially **SQL Injection**.
3. Understand the importance of securing databases by analyzing attack vectors, unusual responses, and structural remediation.

### Scope & Pivot Note (Juice Shop → Local Flask + SQLite)
Originally, the Lab 8 manual instructed setting up Node.js v18, OWASP Juice Shop (port `3000`), and OWASP ZAP on Ubuntu Linux. During setup, package-repository integrity and TLS blockers (`BADSIG`, `Hash Sum mismatch`, and TLS `bad record MAC`) prevented reliable installation *(see Appendix A)*.

To complete all Lab 8 learning objectives reliably and safely without external network exposure, this submission uses a **self-contained local Flask + SQLite lab** (`C:\lab8-sqli-demo`) that mirrors Juice Shop's core SQLi and database security concepts:
- Bound strictly to loopback (`127.0.0.1:5000`, never `0.0.0.0`).
- Zero external network calls or third-party CDNs.
- Side-by-side **intentionally vulnerable** and **remediated** endpoints:
  - `/login-vuln` vs. `/login-safe` (POST authentication forms)
  - `/search?q=...&mode=vuln` vs. `/search?q=...&mode=safe` (GET query parameter search)
  - `POST /reset-db` (resets and reseeds `lab8.db` cleanly between runs)

### Service & Open Port Verification (Manual Step Equivalent)
In the lab manual, `nmap localhost` verifies that the target port (`3000/tcp`) is open before running ZAP. For our local Flask lab on Windows (`127.0.0.1:5000`), verify the open TCP port with either command:

```powershell
# PowerShell built-in port check
Test-NetConnection -ComputerName 127.0.0.1 -Port 5000

# Or with Nmap (if installed)
nmap -p 5000 127.0.0.1
```

*Attach screenshot if desired:* `![Port Check 127.0.0.1:5000](evidence/port_check.png)`

---

## 2. Automated Vulnerability Scan (OWASP ZAP)

### Scan Configuration
- **Tool:** OWASP ZAP Desktop `[version]` *(Session not persisted — option 3 in startup dialog)*
- **Target URL:** `http://127.0.0.1:5000`
- **Context Exclusion (optional):** `http://127\.0\.0\.1:5000/reset-db.*`
- **Discovery:** Traditional Spider + AJAX Spider (confirmed `/`, `/login-vuln`, `/login-safe`, `/search`)
- **Attack:** Automated Scan / Active Scan (Default Policy)
- **Scan Date / Duration:** `[Insert date & duration]`
- **Exported Reports:** `evidence/zap_report.html`, `evidence/zap_report.json`

### Summary of Alerts
*(Tip: run `python scripts/parse_zap_report.py evidence/zap_report.json` and paste its output below.)*

| Risk | Alert Name | Confidence | CWE / WASC | Count | Affected URLs / Evidence |
| --- | --- | --- | --- | ---: | --- |
| High | `[e.g., SQL Injection (SQLite)]` | `[High/Medium]` | `[CWE-89 / WASC-19]` | `[count]` | `[http://127.0.0.1:5000/search?mode=vuln&q=...]` |
| Medium | `[e.g., Content Security Policy (CSP) Header Not Set]` | `[High]` | `[CWE-693 / WASC-15]` | `[count]` | `[http://127.0.0.1:5000/]` |
| Medium | `[e.g., Missing Anti-clickjacking Header]` | `[Medium]` | `[CWE-1021 / WASC-15]` | `[count]` | `[http://127.0.0.1:5000/]` |
| Low | `[e.g., X-Content-Type-Options Header Missing]` | `[Medium]` | `[CWE-693 / WASC-15]` | `[count]` | `[http://127.0.0.1:5000/]` |
| Informational | `[Add any informational ZAP alert]` | `[Low]` | `[CWE / WASC]` | `[count]` | `[URL]` |

### Evidence Screenshots (Placeholders)
- **Sites Tree:** `![ZAP Sites Tree](evidence/zap_sites_tree.png)`  
  *Shows `/`, `/login-vuln`, `/login-safe`, and `/search` discovered by ZAP.*
- **Alerts Summary:** `![ZAP Alerts Summary](evidence/zap_alerts_summary.png)`  
  *Shows alert counts grouped by risk level.*
- **Request / Response Detail:** `![ZAP Request/Response Evidence](evidence/zap_request_response.png)`  
  *Shows injected request, server response, CWE/WASC metadata, and evidence.*

---

## 3. Manual SQL Injection Testing & Unusual Response Analysis (Post-Lab Task)

All manual tests were performed directly in the browser **outside of OWASP ZAP**, plus verified programmatically into `evidence/manual_sqli_transcript.txt`.

### Summary Matrix

| Test | Route / URL | Payload | Expected / Observed Result |
| --- | --- | --- | --- |
| **Auth Bypass (Lab Manual Payload)** | `POST /login-vuln` | Username: `' OR '1'='1`, Password: `' OR '1'='1` | HTTP 200 — Logged in as `Lab Administrator` (`admin`) |
| **Auth Bypass (Comment Variant)** | `POST /login-vuln` | Username: `' OR '1'='1' --`, Password: `anything` | HTTP 200 — Logged in as `Lab Administrator` (`admin`) |
| **Unusual Response (SQL Error)** | `POST /login-vuln` | Username: `'`, Password: `x` | HTTP 200 — Raw SQLite `OperationalError` disclosed |
| **Remediation Block (Lab Manual)** | `POST /login-safe` | Username: `' OR '1'='1`, Password: `' OR '1'='1` | HTTP 200 — `Invalid username or password.` (blocked) |
| **Remediation Block (Comment)** | `POST /login-safe` | Username: `' OR '1'='1' --`, Password: `anything` | HTTP 200 — `Invalid username or password.` (blocked) |
| **Legitimate Login** | `POST /login-safe` | Username: `alice`, Password: `AlicePass#1` | HTTP 200 — Logged in as `Alice Rahman` (`user`) |
| **GET Param SQLi (Vuln)** | `GET /search?mode=vuln&q=' OR '1'='1` | `' OR '1'='1` | Returns all 6 products (`6 records`) |
| **GET Param SQLi (Safe)** | `GET /search?mode=safe&q=' OR '1'='1` | `' OR '1'='1` | Returns 0 products (`0 records`) |

### 3.1 Authentication Bypass on `/login-vuln`
- **Step 1 (Lab Manual exact payload):** Submitted `' OR '1'='1` in both Username and Password fields.
  ```sql
  SELECT id, username, role, full_name FROM users
  WHERE username = '' OR '1'='1' AND password_plain = '' OR '1'='1'
  ```
- **Step 2 (Comment variant):** Submitted Username = `' OR '1'='1' --` and Password = `anything`.
  ```sql
  SELECT id, username, role, full_name FROM users
  WHERE username = '' OR '1'='1' --' AND password_plain = 'anything'
  ```
- **Observed Impact:** The tautology `'1'='1'` forces the SQL `WHERE` clause to evaluate to true (and `--` comments out the password check in the comment variant). The query returns the first row in the `users` table (`admin` — `Lab Administrator`), completely bypassing authentication without valid credentials.
- **Screenshot:** `![Manual Auth Bypass on /login-vuln](evidence/manual_vuln_bypass.png)`

### 3.2 Unusual Response / Error Disclosure on `/login-vuln`
- **Payload:** Username = `'`, Password = `x`
- **Observed Response:** Raw SQLite `OperationalError` (unrecognized token / syntax error) displayed in the page instead of a generic authentication failure message.
- **What This Indicates About Security:**
  1. **Input is treated as executable SQL syntax**, not escaped or bound as literal data.
  2. **Poor error handling (CWE-209)** leaks the underlying database engine (SQLite) and query syntax clues that help attackers craft targeted extraction or bypass payloads.
- **Screenshot:** `![Raw SQLite Error on /login-vuln](evidence/manual_vuln_error.png)`

### 3.3 Remediation Proof on `/login-safe` & `/search?mode=safe`
- Repeating `' OR '1'='1`, `' OR '1'='1' --`, and `'` on `/login-safe` returns a clean `Invalid username or password.` message with zero SQL errors and no bypass.
- Valid login `alice` / `AlicePass#1` continues to work normally.
- `/search?mode=safe&q=' OR '1'='1` returns `0 records` because the input is bound as literal text.
- **Screenshot:** `![Blocked SQLi and Valid Login on /login-safe](evidence/manual_safe_proof.png)`

---

## 4. Comparison: Automated Scan (OWASP ZAP) vs. Manual Testing

| Dimension | OWASP ZAP (Automated Scan) | Manual Testing |
| --- | --- | --- |
| **Speed & Coverage** | Quickly crawls routes, checks headers, and fuzzes parameters consistently. | Slower; targeted toward high-value endpoints and specific hypotheses. |
| **Header & Config Findings** | Excels at detecting missing security headers (`CSP`, `X-Frame-Options`, `X-Content-Type-Options`). | Easy to overlook low-risk config headers unless checked explicitly. |
| **Auth Bypass & Business Logic** | **Blind spot:** Often fails to tell whether an HTTP 200 login response means a failed login or a successful `admin` bypass. | Clearly confirms semantic impact (gaining `admin` access without credentials). |
| **Unusual Response Interpretation** | Relies on known error regexes; may miss subtle anomalies or produce false positives. | Human tester spots subtle differences immediately (raw SQLite errors, 6 records vs. 0 records). |
| **Remediation Verification** | Good for repeatable regression scans after fixes. | Essential to confirm both exploit mitigation and intact legitimate user flows (`alice / AlicePass#1`). |

---

## 5. Remediation & Reflection

### Structural Fixes Implemented
1. **Parameterized Queries (Prepared Statements):** Replaced raw string concatenation with SQLite `?` placeholders (`WHERE username = ?`). User input is strictly isolated as literal data and can never alter SQL syntax.
2. **Salted Password Hashing:** Used `werkzeug.security.generate_password_hash` and `check_password_hash` instead of plaintext password comparisons in SQL.
3. **Safe Error Handling:** Never expose raw database exceptions in production; log diagnostics server-side and return generic failure messages.
4. **Defense in Depth:** Enforce least-privilege DB accounts, strict allowlist validation (`mode in ("safe", "vuln")`), and HTTP security headers (`Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`).

### Reflection: How Manual Testing Differs from Automated Scans
Automated scanners such as OWASP ZAP excel at breadth, speed, and consistency: they rapidly spider routes, catalog endpoints, flag missing HTTP security headers, and probe common vulnerability signatures across every discovered parameter. However, automated tools lack semantic understanding of application intent—for example, they may not recognize that an HTTP `200 OK` response from a login form actually represents an unauthorized `admin` login bypass.

Conducting manual SQL injection attacks directly against the application deepened my understanding of **why** the vulnerability occurs rather than just knowing *that* a scanner flagged it. Watching an unmatched quote (`'`) trigger a raw SQLite `OperationalError` revealed the exact boundary where untrusted user input crossed into executable SQL syntax, and testing `' OR '1'='1` confirmed how a single tautology completely breaks authentication logic. Verifying the fix on `/login-safe` and `/search?mode=safe` reinforced that automated scans and manual testing are complementary: automated tools provide broad baseline coverage and regression checks, while manual testing validates real-world impact, business-logic flaws, and remediation quality.

---

## 6. Final Submission Checklist (CS291 Lab 8)

- [ ] Student name, roll number, batch, and lab engineer filled in the header table.
- [ ] Port check screenshot/output captured (`127.0.0.1:5000`).
- [ ] OWASP ZAP scan executed and screenshots saved (`zap_sites_tree.png`, `zap_alerts_summary.png`, `zap_request_response.png`).
- [ ] ZAP Alerts table populated using `python scripts/parse_zap_report.py evidence/zap_report.json`.
- [ ] Manual SQLi screenshots saved (`manual_vuln_bypass.png`, `manual_vuln_error.png`, `manual_safe_proof.png`).
- [ ] `evidence/manual_sqli_transcript.txt` verified up to date.
- [ ] Appendix A Linux VM blocker log/screenshot attached (context for local Flask pivot).

---

## Appendix A — Earlier Linux VM Blocker Evidence (Context for Pivot)

During initial attempts to install OWASP Juice Shop / required packages on the Linux VM, the following APT and TLS errors blocked reproducible setup:
- `BADSIG` — APT repository signature verification failure.
- `Hash Sum mismatch` — Corrupted or intercepted package metadata/download checksum mismatch.
- TLS `bad record MAC` — Transport-level TLS decryption/integrity failure during package downloads.

`[Insert screenshot(s) or terminal log snippet of the VM APT/TLS errors here.]`

Pivoting to the local Flask + SQLite lab (`C:\lab8-sqli-demo`, bound strictly to `127.0.0.1:5000`) ensured all Lab 8 objectives were completed cleanly offline without bypassing or weakening VM security controls.
