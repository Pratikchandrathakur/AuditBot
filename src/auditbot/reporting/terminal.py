"""Rich terminal report renderer."""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from auditbot.models import ScanResult, Severity

SEVERITY_COLORS = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}


def render_terminal(result: ScanResult, console: Console | None = None) -> None:
    """Print a structured Rich summary and findings table."""
    con = console or Console()
    counts = result.counts_by_severity()
    summary = (
        f"[bold]Scan:[/bold] {result.scan_type}  "
        f"[bold]Target:[/bold] {result.target}\n"
        f"[bold]Items Scanned:[/bold] {result.scanned_items}  "
        f"[bold]Suppressed:[/bold] {result.suppressed_count}  "
        f"[bold]Duration:[/bold] {result.duration_ms:.1f} ms\n"
        f"[bold red]CRITICAL: {counts['critical']}[/bold red] | "
        f"[red]HIGH: {counts['high']}[/red] | "
        f"[yellow]MEDIUM: {counts['medium']}[/yellow] | "
        f"[cyan]LOW: {counts['low']}[/cyan] | "
        f"[dim]INFO: {counts['info']}[/dim]"
    )
    con.print(Panel(summary, title="AuditBot Security Report", border_style="blue"))

    if not result.findings:
        con.print("[bold green]PASS: No security findings detected.[/bold green]")
        return

    table = Table(show_header=True, header_style="bold")
    table.add_column("Severity", width=10)
    table.add_column("Rule", width=16)
    table.add_column("Target")
    table.add_column("Issue")
    table.add_column("Snippet")

    for finding in sorted(result.findings, key=lambda f: f.severity.rank, reverse=True):
        loc = f"{finding.target}:{finding.line}" if finding.line else finding.target
        color = SEVERITY_COLORS[finding.severity]
        table.add_row(
            f"[{color}]{finding.severity.value.upper()}[/{color}]",
            finding.rule_id,
            loc,
            finding.title,
            finding.snippet,
        )
    con.print(table)
