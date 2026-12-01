"""Output formatters for mcpwatch: Terminal, JSON, SARIF 2.1.0, and HTML."""

from __future__ import annotations

import html
import json
from collections import Counter
from datetime import datetime, timezone
from typing import Any

from mcpwatch import __version__
from mcpwatch.models import Finding, Severity


def format_text(findings: list[Finding]) -> str:
    """Format findings into a human-readable terminal report."""
    if not findings:
        return "[mcpwatch] OK: 0 security findings detected."

    counts = Counter(f.severity.value for f in findings)
    lines = [
        f"[mcpwatch] Found {len(findings)} issue(s) "
        f"(critical={counts['critical']}, high={counts['high']}, "
        f"medium={counts['medium']}, low={counts['low']}, info={counts['info']})",
        "-" * 72,
    ]
    for idx, f in enumerate(findings, start=1):
        lines.append(f"{idx}. [{f.severity.value.upper()}] {f.rule_id} - {f.title}")
        if f.location:
            lines.append(f"   Location:    {f.location}")
        lines.append(f"   Description: {f.description}")
        if f.evidence:
            lines.append(f"   Evidence:    {f.evidence}")
        if f.remediation:
            lines.append(f"   Remediation: {f.remediation}")
    return "\n".join(lines)


def format_json(findings: list[Finding]) -> str:
    """Serialize findings to JSON."""
    payload = {
        "tool": "mcpwatch",
        "vendor": "VIEH Security",
        "version": __version__,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_findings": len(findings),
        "findings": [f.to_dict() for f in findings],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def format_sarif(findings: list[Finding]) -> str:
    """Generate SARIF 2.1.0 output for GitHub Code Scanning."""
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in findings:
        if f.rule_id not in rules_map:
            rules_map[f.rule_id] = {
                "id": f.rule_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.remediation or f.description},
                "defaultConfiguration": {"level": f.severity.sarif_level},
            }

        results.append(
            {
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level,
                "message": {"text": f.description},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": f.location.split(":", 1)[0] if f.location else "mcpwatch"
                            }
                        }
                    }
                ],
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "mcpwatch",
                        "organization": "VIEH Security",
                        "version": __version__,
                        "informationUri": "https://github.com/viehgroup/mcpwatch",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)


def format_html(findings: list[Finding]) -> str:
    """Generate a self-contained dark-mode HTML security report."""
    counts = Counter(f.severity.value for f in findings)
    rows: list[str] = []
    for f in findings:
        sev = f.severity.value
        rows.append(
            f"<tr>"
            f"<td><span class='badge badge-{html.escape(sev)}'>{html.escape(sev.upper())}</span></td>"
            f"<td><code>{html.escape(f.rule_id)}</code></td>"
            f"<td><strong>{html.escape(f.title)}</strong><br><small>{html.escape(f.description)}</small></td>"
            f"<td><code>{html.escape(f.location or '-')}</code></td>"
            f"<td>{html.escape(f.remediation or '-')}</td>"
            f"</tr>"
        )

    table_body = "\n".join(rows) if rows else (
        "<tr><td colspan='5' style='text-align:center;color:#94a3b8;'>No findings detected.</td></tr>"
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>mcpwatch Security Report — VIEH Security</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
         background: #0b1120; color: #e2e8f0; margin: 0; padding: 32px; }}
  .container {{ max-width: 1100px; margin: 0 auto; }}
  h1 {{ margin: 0 0 6px; font-size: 26px; color: #f8fafc; }}
  .sub {{ color: #94a3b8; margin-bottom: 24px; font-size: 14px; }}
  .cards {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 12px; margin-bottom: 24px; }}
  .card {{ background: #111827; border: 1px solid #1e293b; border-radius: 10px; padding: 14px; }}
  .card .num {{ font-size: 24px; font-weight: 700; }}
  .card .lbl {{ font-size: 12px; color: #94a3b8; text-transform: uppercase; }}
  table {{ width: 100%; border-collapse: collapse; background: #111827;
           border: 1px solid #1e293b; border-radius: 10px; overflow: hidden; }}
  th, td {{ padding: 12px 14px; text-align: left; border-bottom: 1px solid #1e293b; vertical-align: top; font-size: 13px; }}
  th {{ background: #0f172a; color: #cbd5e1; font-weight: 600; }}
  code {{ background: #1e293b; padding: 2px 6px; border-radius: 4px; font-size: 12px; }}
  .badge {{ padding: 3px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }}
  .badge-critical {{ background: #7f1d1d; color: #fecaca; }}
  .badge-high {{ background: #7c2d12; color: #fed7aa; }}
  .badge-medium {{ background: #713f12; color: #fef08a; }}
  .badge-low {{ background: #1e3a8a; color: #bfdbfe; }}
  .badge-info {{ background: #1e293b; color: #cbd5e1; }}
</style>
</head>
<body>
<div class="container">
  <h1>mcpwatch Security Report</h1>
  <div class="sub">Generated by <strong>VIEH Security</strong> &bull; v{html.escape(__version__)} &bull; {datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")}</div>
  <div class="cards">
    <div class="card"><div class="num">{counts[Severity.CRITICAL.value]}</div><div class="lbl">Critical</div></div>
    <div class="card"><div class="num">{counts[Severity.HIGH.value]}</div><div class="lbl">High</div></div>
    <div class="card"><div class="num">{counts[Severity.MEDIUM.value]}</div><div class="lbl">Medium</div></div>
    <div class="card"><div class="num">{counts[Severity.LOW.value]}</div><div class="lbl">Low</div></div>
    <div class="card"><div class="num">{len(findings)}</div><div class="lbl">Total</div></div>
  </div>
  <table>
    <thead>
      <tr><th>Severity</th><th>Rule</th><th>Finding</th><th>Location</th><th>Remediation</th></tr>
    </thead>
    <tbody>
      {table_body}
    </tbody>
  </table>
</div>
</body>
</html>
"""
