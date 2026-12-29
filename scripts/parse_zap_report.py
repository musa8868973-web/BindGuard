"""
Parse an OWASP ZAP Traditional JSON (or basic HTML) report into a clean
Markdown summary table for pasting into REPORT_DRAFT.md.

Usage:
    python scripts/parse_zap_report.py path/to/zap_report.json
    python scripts/parse_zap_report.py path/to/zap_report.html
"""

import html
import json
import re
import sys
from pathlib import Path

RISK_ORDER = {"High": 0, "Medium": 1, "Low": 2, "Informational": 3}


def _risk_label(raw: str) -> str:
    text = (raw or "").strip()
    first = text.split("(", 1)[0].strip().lower()
    for label in ("High", "Medium", "Low", "Informational"):
        if first.startswith(label.lower()):
            return label
    code_map = {"3": "High", "2": "Medium", "1": "Low", "0": "Informational"}
    return code_map.get(first, text or "Unknown")


def parse_json_report(path: Path) -> list[dict]:
    data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    rows: list[dict] = []

    # ZAP Traditional JSON format: {"site": [{"@name": ..., "alerts": [...]}]}
    sites = data.get("site", [])
    if isinstance(sites, dict):
        sites = [sites]

    for site in sites:
        for alert in site.get("alerts", []):
            name = alert.get("name") or alert.get("alert") or "Unnamed Alert"
            risk = _risk_label(alert.get("riskdesc") or alert.get("riskcode", ""))
            instances = alert.get("instances", [])
            urls = sorted({inst.get("uri", "") for inst in instances if inst.get("uri")})
            count = len(instances) if instances else int(alert.get("count", 0) or 0)
            rows.append(
                {
                    "risk": risk,
                    "name": name,
                    "count": count,
                    "urls": urls,
                }
            )
    return rows


def parse_html_report(path: Path) -> list[dict]:
    """Best-effort parser for ZAP Traditional HTML reports."""
    content = path.read_text(encoding="utf-8", errors="replace")
    rows: list[dict] = []

    # Match alert summary rows or alert detail headers commonly emitted by ZAP HTML templates
    pattern = re.compile(
        r'<th[^>]*class="[^"]*risk-(\d)[^"]*"[^>]*>(.*?)</th>\s*<th[^>]*>(.*?)</th>',
        re.IGNORECASE | re.DOTALL,
    )
    code_map = {"3": "High", "2": "Medium", "1": "Low", "0": "Informational"}

    for risk_code, _risk_html, name_html in pattern.findall(content):
        name = re.sub(r"<[^>]+>", "", name_html)
        name = html.unescape(name).strip()
        rows.append(
            {
                "risk": code_map.get(risk_code, "Unknown"),
                "name": name,
                "count": 1,
                "urls": [],
            }
        )
    return rows


def format_markdown_table(rows: list[dict], max_urls: int = 3) -> str:
    if not rows:
        return "No alerts found in report (or unrecognized report format)."

    # Merge duplicate (risk, name) entries across sites
    merged: dict[tuple[str, str], dict] = {}
    for row in rows:
        key = (row["risk"], row["name"])
        if key not in merged:
            merged[key] = {"risk": row["risk"], "name": row["name"], "count": 0, "urls": set()}
        merged[key]["count"] += row["count"]
        merged[key]["urls"].update(row["urls"])

    sorted_rows = sorted(
        merged.values(),
        key=lambda r: (RISK_ORDER.get(r["risk"], 99), r["name"].lower()),
    )

    lines = [
        "| Risk | Alert Name | Count | Affected URLs |",
        "| --- | --- | ---: | --- |",
    ]
    for r in sorted_rows:
        urls = sorted(u for u in r["urls"] if u)
        if not urls:
            url_str = "`[see full report]`"
        else:
            shown = urls[:max_urls]
            url_str = ", ".join(f"`{u}`" for u in shown)
            if len(urls) > max_urls:
                url_str += f" (+{len(urls) - max_urls} more)"
        lines.append(f"| {r['risk']} | {r['name']} | {r['count']} | {url_str} |")

    return "\n".join(lines)


def main() -> int:
    if len(sys.argv) != 2:
        print("Usage: python scripts/parse_zap_report.py <zap_report.json|zap_report.html>")
        return 2

    report_path = Path(sys.argv[1])
    if not report_path.exists():
        print(f"Error: file not found: {report_path}")
        return 1

    suffix = report_path.suffix.lower()
    if suffix == ".json":
        rows = parse_json_report(report_path)
    elif suffix in (".html", ".htm"):
        rows = parse_html_report(report_path)
    else:
        print(f"Error: unsupported file extension '{suffix}'. Use .json or .html.")
        return 1

    print(format_markdown_table(rows))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
