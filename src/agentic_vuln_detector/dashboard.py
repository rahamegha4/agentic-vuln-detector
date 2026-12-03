from __future__ import annotations

import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional


def _coalesce_report(report: Dict[str, Any]) -> Dict[str, Any]:
    analysis = report.get("analysis") or {}
    contract_name = analysis.get("contract_name") or "UnknownContract"
    scan_summary = analysis.get("scan_summary") or {}
    findings = analysis.get("findings") or []
    return {
        "address": report.get("address", "unknown"),
        "status": report.get("status", "unknown"),
        "contract_name": contract_name,
        "scan_summary": scan_summary,
        "findings": findings,
        "chain": report.get("chain", {}),
        "source_status": report.get("source_status", "unknown"),
    }


def build_dashboard_html(report: Dict[str, Any], refresh_seconds: Optional[int] = None) -> str:
    report = _coalesce_report(report)
    address = html.escape(str(report["address"]))
    status = html.escape(str(report["status"]))
    contract_name = html.escape(str(report["contract_name"]))
    source_status = html.escape(str(report["source_status"]))
    scan_summary = report["scan_summary"]
    total_findings = int(scan_summary.get("total_findings", len(report["findings"])))
    critical = int(scan_summary.get("critical", 0))
    high = int(scan_summary.get("high", 0))
    medium = int(scan_summary.get("medium", 0))
    low = int(scan_summary.get("low", 0))
    refresh_meta = ""
    if refresh_seconds and refresh_seconds > 0:
        refresh_meta = (
            f"<meta http-equiv=\"refresh\" content=\"{refresh_seconds}\">\n"
            "<script>setInterval(() => location.reload(), "
            f"{refresh_seconds * 1000});</script>\n"
        )

    rows: List[str] = []
    for finding in report["findings"]:
        finding_type = html.escape(str(finding.get("type", "Unknown")))
        severity = html.escape(str(finding.get("severity", "Unknown")))
        severity_key = str(severity).lower() if severity else "unknown"
        summary = html.escape(str(finding.get("summary") or finding.get("reasoning", {}).get("summary", "No summary available.")))
        rows.append(
            "<tr>"
            f"<td>{finding_type}</td>"
            f"<td><span class=\"badge {severity_key}\">{severity}</span></td>"
            f"<td>{summary}</td>"
            "</tr>"
        )

    if not rows:
        rows.append(
            "<tr><td colspan=\"3\">No findings detected by the current scan.</td></tr>"
        )

    cards = (
        "<div class=\"cards\">"
        f"<div class=\"card\"><span>Total findings</span><strong>{total_findings}</strong></div>"
        f"<div class=\"card\"><span>Status</span><strong>{status}</strong></div>"
        f"<div class=\"card\"><span>Source</span><strong>{source_status}</strong></div>"
        f"<div class=\"card\"><span>Address</span><strong>{address}</strong></div>"
        "</div>"
    )

    details = (
        "<div class=\"meta\">"
        f"<div><span>Contract</span><strong>{contract_name}</strong></div>"
        f"<div><span>Critical</span><strong>{critical}</strong></div>"
        f"<div><span>High</span><strong>{high}</strong></div>"
        f"<div><span>Medium</span><strong>{medium}</strong></div>"
        f"<div><span>Low</span><strong>{low}</strong></div>"
        "</div>"
    )

    return (
        "<!doctype html>\n"
        "<html lang=\"en\">\n"
        "<head>\n"
        "  <meta charset=\"utf-8\" />\n"
        "  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />\n"
        f"  {refresh_meta}"
        "  <title>Agentic Vulnerability Dashboard</title>\n"
        "  <style>\n"
        "    body { font-family: Arial, sans-serif; margin: 0; background: #0f172a; color: #e2e8f0; }\n"
        "    .wrap { max-width: 1200px; margin: 48px auto; padding: 24px; }\n"
        "    .header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 24px; }\n"
        "    .header h1 { margin: 0; font-size: 2rem; }\n"
        "    .status-pill { padding: 8px 12px; border-radius: 999px; background: #1e293b; color: #f8fafc; }\n"
        "    .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 16px; margin-bottom: 22px; }\n"
        "    .card { background: #111827; border: 1px solid #334155; border-radius: 12px; padding: 18px; }\n"
        "    .card span { display: block; font-size: 12px; text-transform: uppercase; letter-spacing: 0.08em; color: #94a3b8; }\n"
        "    .card strong { display: block; margin-top: 8px; font-size: 1.5rem; word-break: break-all; }\n"
        "    .meta { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin: 24px 0; }\n"
        "    .meta div { background: #111827; border: 1px solid #334155; border-radius: 10px; padding: 12px; }\n"
        "    .meta span { display: block; color: #94a3b8; font-size: 12px; text-transform: uppercase; }\n"
        "    .meta strong { font-size: 1.2rem; }\n"
        "    table { width: 100%; border-collapse: collapse; background: #111827; border-radius: 12px; overflow: hidden; }\n"
        "    th, td { padding: 14px 16px; border-bottom: 1px solid #334155; text-align: left; vertical-align: top; }\n"
        "    th { background: #0b1220; color: #cbd5e1; }\n"
        "    .badge { display: inline-block; padding: 5px 8px; border-radius: 999px; font-size: 12px; font-weight: bold; }\n"
        "    .critical { background: #7f1d1d; color: #fee2e2; }\n"
        "    .high { background: #9a5d00; color: #fef3c7; }\n"
        "    .medium { background: #5b3a00; color: #fde68a; }\n"
        "    .low { background: #1d4ed8; color: #dbeafe; }\n"
        "    .unknown { background: #475569; color: #e2e8f0; }\n"
        "  </style>\n"
        "</head>\n"
        "<body>\n"
        "  <div class=\"wrap\">\n"
        "    <div class=\"header\">\n"
        f"      <h1>Agentic Vulnerability Dashboard</h1>\n"
        f"      <div class=\"status-pill\">{status}</div>\n"
        "    </div>\n"
        f"    {cards}\n"
        f"    {details}\n"
        "    <table>\n"
        "      <thead>\n"
        "        <tr>\n"
        "          <th>Type</th>\n"
        "          <th>Severity</th>\n"
        "          <th>Summary</th>\n"
        "        </tr>\n"
        "      </thead>\n"
        "      <tbody>\n"
        f"        {''.join(rows)}\n"
        "      </tbody>\n"
        "    </table>\n"
        "  </div>\n"
        "</body>\n"
        "</html>\n"
    )


def write_dashboard_html(report: Dict[str, Any], output_path: str, refresh_seconds: Optional[int] = None) -> str:
    path = Path(output_path)
    html_out = build_dashboard_html(report, refresh_seconds=refresh_seconds)
    path.write_text(html_out, encoding="utf-8")
    return str(path)


def serve_dashboard(report: Dict[str, Any], host: str = "127.0.0.1", port: int = 8000, refresh_seconds: int = 5):
    html_out = build_dashboard_html(report, refresh_seconds=refresh_seconds)

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = html_out.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args):
            return

    server = ThreadingHTTPServer((host, port), Handler)
    print(f"Dashboard running at http://{host}:{port}")
    try:
        server.serve_forever()
    finally:
        server.server_close()


__all__ = ["build_dashboard_html", "write_dashboard_html", "serve_dashboard"]
