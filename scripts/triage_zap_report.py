"""
Normalize an OWASP ZAP Traditional JSON report into a triaged Markdown table
with status tags: Confirmed | False Positive | Needs Review.

Usage:
    python scripts/triage_zap_report.py evidence/zap_report.json
    python scripts/triage_zap_report.py evidence/zap_report.json --out evidence/zap_triage.md
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

RISK_ORDER = {"High": 0, "Medium": 1, "Low": 2, "Informational": 3}

# Conservative AppSec triage heuristics tailored to the local Lab 8 app.
CONFIRMED_KEYWORDS = (
    "sql injection",
    "content security policy",
    "x-frame-options",
    "anti-clickjacking",
    "x-content-type-options",
    "server leaks version",
)
FALSE_POSITIVE_KEYWORDS = (
    "cloud metadata",
    "cross-domain javascript source file inclusion",
)


def _risk_label(raw: str) -> str:
    text = (raw or "").strip()
    first = text.split("(", 1)[0].strip().lower()
    for label in ("High", "Medium", "Low", "Informational"):
        if first.startswith(label.lower()):
            return label
    code_map = {"3": "High", "2": "Medium", "1": "Low", "0": "Informational"}
    return code_map.get(first, text or "Unknown")


def _triage_alert(name: str, risk: str, urls: list[str]) -> tuple[str, str]:
    lower_name = name.lower()
    joined_urls = " ".join(urls).lower()

    if any(k in lower_name for k in FALSE_POSITIVE_KEYWORDS):
        return "False Positive", "Not applicable to local offline Flask/SQLite app"

    if "sql injection" in lower_name:
        if any(p in joined_urls for p in ("login-vuln", "mode=vuln", "union-lookup", "blind-check")):
            return "Confirmed", "Intentional vulnerable demo route; fixed in safe mode"
        return "Needs Review", "Verify whether alert targets parameterized route"

    if any(k in lower_name for k in CONFIRMED_KEYWORDS):
        return "Confirmed", "Reproducible baseline header/server banner finding"

    if risk == "Informational":
        return "Needs Review", "Informational signal; validate context manually"

    return "Needs Review", "Requires manual request/response verification"


def parse_and_triage(path: Path) -> list[dict]:
    data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    sites = data.get("site", [])
    if isinstance(sites, dict):
        sites = [sites]

    merged: dict[tuple[str, str], dict] = {}
    for site in sites:
        for alert in site.get("alerts", []):
            name = alert.get("name") or alert.get("alert") or "Unnamed Alert"
            risk = _risk_label(alert.get("riskdesc") or str(alert.get("riskcode", "")))
            cwe = alert.get("cweid") or "-"
            wasc = alert.get("wascid") or "-"
            instances = alert.get("instances", [])
            urls = sorted({inst.get("uri", "") for inst in instances if inst.get("uri")})
            count = len(instances) if instances else int(alert.get("count", 0) or 0)

            key = (risk, name)
            if key not in merged:
                merged[key] = {
                    "risk": risk,
                    "name": name,
                    "cwe": cwe,
                    "wasc": wasc,
                    "count": 0,
                    "urls": set(),
                }
            merged[key]["count"] += count
            merged[key]["urls"].update(urls)

    results: list[dict] = []
    for item in merged.values():
        urls = sorted(u for u in item["urls"] if u)
        status, note = _triage_alert(item["name"], item["risk"], urls)
        results.append(
            {
                "risk": item["risk"],
                "name": item["name"],
                "cwe": item["cwe"],
                "wasc": item["wasc"],
                "count": item["count"],
                "urls": urls,
                "status": status,
                "note": note,
            }
        )

    results.sort(key=lambda r: (RISK_ORDER.get(r["risk"], 99), r["name"].lower()))
    return results


def render_markdown(rows: list[dict]) -> str:
    if not rows:
        return "No alerts found in ZAP JSON report."

    status_counts = Counter(r["status"] for r in rows)
    risk_counts = Counter(r["risk"] for r in rows)

    lines = [
        "### OWASP ZAP Triage Summary",
        "",
        f"- **Unique Alerts:** {len(rows)}",
        (
            "- **By Status:** "
            f"Confirmed ({status_counts['Confirmed']}), "
            f"False Positive ({status_counts['False Positive']}), "
            f"Needs Review ({status_counts['Needs Review']})"
        ),
        (
            "- **By Risk:** "
            f"High ({risk_counts['High']}), "
            f"Medium ({risk_counts['Medium']}), "
            f"Low ({risk_counts['Low']}), "
            f"Informational ({risk_counts['Informational']})"
        ),
        "",
        "| Risk | Alert | CWE / WASC | Count | Status | Triage Note |",
        "| --- | --- | --- | ---: | --- | --- |",
    ]
    for r in rows:
        cwe_val = str(r["cwe"]).strip()
        wasc_val = str(r["wasc"]).strip()
        cwe_str = f"CWE-{cwe_val}" if cwe_val not in {"", "-", "-1", "0"} else "-"
        wasc_str = f"WASC-{wasc_val}" if wasc_val not in {"", "-", "-1", "0"} else "-"
        if cwe_str == "-" and wasc_str == "-":
            cwe_wasc = "-"
        elif wasc_str == "-":
            cwe_wasc = cwe_str
        elif cwe_str == "-":
            cwe_wasc = wasc_str
        else:
            cwe_wasc = f"{cwe_str} / {wasc_str}"
        lines.append(
            f"| {r['risk']} | {r['name']} | {cwe_wasc} | {r['count']} | **{r['status']}** | {r['note']} |"
        )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Triage OWASP ZAP JSON report into Markdown.")
    parser.add_argument("report", type=Path, help="Path to ZAP Traditional JSON report")
    parser.add_argument("--out", type=Path, default=None, help="Optional output Markdown file")
    args = parser.parse_args()

    if not args.report.exists():
        print(f"Error: report not found: {args.report}", file=sys.stderr)
        return 1

    rows = parse_and_triage(args.report)
    md = render_markdown(rows)

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(md + "\n", encoding="utf-8")
        print(f"SAVED: {args.out}")
    else:
        print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
