"""Markdown and standalone HTML report generators."""

from __future__ import annotations

import html

from auditbot.models import ScanResult


def to_markdown(result: ScanResult) -> str:
    """Render ScanResult as a GitHub-flavored Markdown report."""
    counts = result.counts_by_severity()
    lines = [
        "# AuditBot Security Report",
        "",
        f"- **Scan Type:** `{result.scan_type}`",
        f"- **Target:** `{result.target}`",
        f"- **Items Scanned:** {result.scanned_items}",
        f"- **Suppressed (Baseline):** {result.suppressed_count}",
        f"- **Duration:** {result.duration_ms:.1f} ms",
        f"- **Summary:** CRITICAL={counts['critical']}, HIGH={counts['high']}, "
        f"MEDIUM={counts['medium']}, LOW={counts['low']}, INFO={counts['info']}",
        "",
    ]
    if not result.findings:
        lines.append("**Result:** PASS — No findings detected.")
        return "\n".join(lines)

    lines.extend(
        [
            "| Severity | Rule | Target | Issue | Snippet |",
            "|---|---|---|---|---|",
        ]
    )
    for f in sorted(result.findings, key=lambda x: x.severity.rank, reverse=True):
        loc = f"{f.target}:{f.line}" if f.line else f.target
        lines.append(
            f"| {f.severity.value.upper()} | `{f.rule_id}` | `{loc}` | {f.title} | `{f.snippet}` |"
        )
    return "\n".join(lines)


def to_html(result: ScanResult) -> str:
    """Render ScanResult as a self-contained HTML report."""
    counts = result.counts_by_severity()
    rows = []
    for f in sorted(result.findings, key=lambda x: x.severity.rank, reverse=True):
        loc = f"{f.target}:{f.line}" if f.line else f.target
        rows.append(
            "<tr>"
            f"<td><span class='sev sev-{html.escape(f.severity.value)}'>{html.escape(f.severity.value.upper())}</span></td>"
            f"<td><code>{html.escape(f.rule_id)}</code></td>"
            f"<td><code>{html.escape(loc)}</code></td>"
            f"<td>{html.escape(f.title)}</td>"
            f"<td><code>{html.escape(f.snippet)}</code></td>"
            f"<td>{html.escape(f.remediation)}</td>"
            "</tr>"
        )
    table_body = "\n".join(rows) if rows else "<tr><td colspan='6'>No findings detected.</td></tr>"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>AuditBot Security Report</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; margin: 2rem; background: #0f172a; color: #e2e8f0; }}
  h1 {{ margin-bottom: 0.5rem; }}
  .meta {{ color: #94a3b8; margin-bottom: 1.5rem; }}
  table {{ width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 8px; overflow: hidden; }}
  th, td {{ padding: 0.75rem 1rem; border-bottom: 1px solid #334155; text-align: left; font-size: 0.9rem; }}
  th {{ background: #0f172a; color: #cbd5e1; }}
  .sev {{ padding: 0.2rem 0.5rem; border-radius: 4px; font-weight: 600; font-size: 0.75rem; }}
  .sev-critical {{ background: #7f1d1d; color: #fecaca; }}
  .sev-high {{ background: #991b1b; color: #fee2e2; }}
  .sev-medium {{ background: #78350f; color: #fef3c7; }}
  .sev-low {{ background: #164e63; color: #cffafe; }}
  .sev-info {{ background: #334155; color: #e2e8f0; }}
  code {{ color: #93c5fd; }}
</style>
</head>
<body>
  <h1>AuditBot Security Report</h1>
  <div class="meta">
    Scan: <code>{html.escape(result.scan_type)}</code> |
    Target: <code>{html.escape(result.target)}</code> |
    CRITICAL: {counts['critical']} | HIGH: {counts['high']} |
    MEDIUM: {counts['medium']} | LOW: {counts['low']} | INFO: {counts['info']}
  </div>
  <table>
    <thead>
      <tr><th>Severity</th><th>Rule</th><th>Target</th><th>Issue</th><th>Snippet</th><th>Remediation</th></tr>
    </thead>
    <tbody>
      {table_body}
    </tbody>
  </table>
</body>
</html>
"""
