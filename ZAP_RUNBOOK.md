# OWASP ZAP Runbook — Lab 8 Local Demo (`127.0.0.1:5000`)

Step-by-step guide for scanning the self-contained Flask + SQLite lab on Windows.

> **Scope & Safety:** Target **only** `http://127.0.0.1:5000`. Do not bind the app to `0.0.0.0` or point ZAP at any external host.

---

## 1. Start & Verify the Flask Server

Open PowerShell:

```powershell
cd C:\lab8-sqli-demo
.\.venv\Scripts\Activate.ps1   # skip if Flask is installed globally
python app.py
```

In a second tab (or browser), quickly confirm all 4 core routes load cleanly:
- `http://127.0.0.1:5000/` — Home / scope page
- `http://127.0.0.1:5000/login-vuln` — Vulnerable login form
- `http://127.0.0.1:5000/login-safe` — Parameterized login form
- `http://127.0.0.1:5000/search?mode=safe&q=Security` — Safe product search
- `http://127.0.0.1:5000/search?mode=vuln&q=Security` — Vulnerable product search

---

## 2. Optional Guard: Exclude `POST /reset-db` During Scanning

`POST /reset-db` resets `lab8.db`. It is safe to call repeatedly, but excluding it keeps your active scan focused on attack surfaces:
1. In ZAP, right-click `http://127.0.0.1:5000` → **Include in Context** → **New Context** (e.g., `Lab8-Local`).
2. Open **Session Properties → Contexts → Lab8-Local → Exclude from Context**.
3. Add regex:
   ```regex
   http://127\.0\.0\.1:5000/reset-db.*
   ```
4. Click **OK**.

---

## 3. Spider & AJAX Spider Checklist

1. Open **OWASP ZAP Desktop**.
2. Choose **Quick Start → Automated Scan** (or **Manual Explore** if you prefer browser-driven discovery).
3. Enter **URL to attack:** `http://127.0.0.1:5000`
4. Run **Traditional Spider** first, then **AJAX Spider** (optional here because all routes are standard HTML links, but good practice for Lab 8 completeness).
5. Expand **Sites → `http://127.0.0.1:5000`** and verify these appear:
   - [ ] `/` (`GET`)
   - [ ] `/login-vuln` (`GET`, `POST` with `username`, `password`)
   - [ ] `/login-safe` (`GET`, `POST` with `username`, `password`)
   - [ ] `/search` (`GET` with `q`, `mode`)
6. If any `POST` form wasn't exercised by the spider, submit it once through ZAP's **Manual Explore** browser (or right-click → **Resend**).

---

## 4. Active Scan Setup

1. Right-click `http://127.0.0.1:5000` in the **Sites** tree → **Attack → Active Scan**.
2. Confirm:
   - **Starting Point:** `http://127.0.0.1:5000`
   - **Context:** `Lab8-Local` (if created)
   - **Recurse:** Checked
   - **Policy:** `Default Policy` (fast on localhost; typically < 1–3 minutes)
3. Click **Start Scan** and wait for the **Active Scan** progress bar to reach `100%`.
4. Open the **Alerts** tab to review findings by risk (High / Medium / Low / Informational).
   - Check specifically whether ZAP flagged **SQL Injection** on `/search` (`mode=vuln&q=...`) and/or `/login-vuln`, and note common header alerts (`X-Frame-Options`, `CSP`, `X-Content-Type-Options`).

---

## 5. Exact 3 Screenshots to Capture

Save these under `C:\lab8-sqli-demo\evidence\` (create the folder if needed):

1. **`zap_sites_tree.png`** — **Sites** tree expanded showing `/`, `/login-vuln`, `/login-safe`, and `/search` (with query parameters).
2. **`zap_alerts_summary.png`** — **Alerts** tab expanded showing risk levels (High/Medium/Low/Info) and alert counts.
3. **`zap_request_response.png`** — Clicking a key finding (e.g., SQL Injection or a missing security header) showing both the **Request** and **Response** panes side by side with the evidence highlighted.

---

## 6. Export HTML & JSON Reports

1. In ZAP Desktop, go to **Report → Generate Report...**
2. Set:
   - **Report Title:** `Lab 8 - Local SQLi Demo (127.0.0.1:5000)`
   - **Template:**
     - Export once as **Traditional HTML Report** → save to `C:\lab8-sqli-demo\evidence\zap_report.html`
     - Export once as **Traditional JSON Report** → save to `C:\lab8-sqli-demo\evidence\zap_report.json`
3. Parse the JSON export into a ready-to-paste Markdown table for `REPORT_DRAFT.md`:
   ```powershell
   python C:\lab8-sqli-demo\scripts\parse_zap_report.py C:\lab8-sqli-demo\evidence\zap_report.json
   ```

---

## 7. Headless / CLI Fallback (`zap.bat` on Windows)

If the GUI is slow or unresponsive, run ZAP in quick headless mode (requires default ZAP installation path; adjust if installed elsewhere):

```powershell
# Windows (adjust path if installed elsewhere)
& "C:\Program Files\ZAP\Zed Attack Proxy\zap.bat" -cmd `
  -quickurl http://127.0.0.1:5000 `
  -quickprogress `
  -quickout C:\lab8-sqli-demo\evidence\zap_report.json
```

Equivalent syntax on Linux/macOS (`zap.sh`, for reference only):
```bash
zap.sh -cmd -quickurl http://127.0.0.1:5000 -quickprogress -quickout ./evidence/zap_report.json
```

After the CLI run finishes, parse the output with:
```powershell
python C:\lab8-sqli-demo\scripts\parse_zap_report.py C:\lab8-sqli-demo\evidence\zap_report.json
```
