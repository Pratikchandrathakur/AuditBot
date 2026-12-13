"""AuditBot command-line interface."""

from __future__ import annotations

import sys
from pathlib import Path

import click

from auditbot.cloud import audit_aws
from auditbot.guardrails.hooks import evaluate_content, evaluate_file_access, install_guardrails
from auditbot.guardrails.mcp_server import serve_stdio
from auditbot.models import ScanResult, Severity
from auditbot.plugins.hardening import audit_sshd_config
from auditbot.policy import AuditPolicy, save_baseline
from auditbot.reporting import render_terminal, to_html, to_json, to_markdown, to_sarif
from auditbot.scanner import scan_directory, scan_git_history, scan_staged_git
from auditbot.url_scanner import scan_url


def _emit_report(result: ScanResult, fmt: str, output: Path | None) -> None:
    if fmt == "terminal" and output is None:
        render_terminal(result)
        return

    if fmt == "json":
        rendered = to_json(result)
    elif fmt == "sarif":
        rendered = to_sarif(result)
    elif fmt == "html":
        rendered = to_html(result)
    elif fmt == "md":
        rendered = to_markdown(result)
    else:
        rendered = to_json(result)

    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered, encoding="utf-8")
        click.echo(f"Report written to {output}")
    else:
        click.echo(rendered)


@click.group()
@click.version_option(package_name="auditbot")
def main() -> None:
    """AuditBot: Bulletproof codebase/AI guardrails & URL security auditor."""


@main.command()
@click.argument("path", default=".", type=click.Path(exists=True, path_type=Path))
@click.option("--staged", is_flag=True, help="Scan only git-staged files (fast pre-commit mode).")
@click.option("--history", is_flag=True, help="Scan past git commit history (git log -p).")
@click.option("--max-commits", default=200, show_default=True, help="Max commits to inspect with --history.")
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["terminal", "json", "sarif", "html", "md"]),
    default="terminal",
)
@click.option("--output", type=click.Path(path_type=Path), default=None)
@click.option(
    "--fail-on",
    type=click.Choice([s.value for s in Severity]),
    default=None,
    help="Exit non-zero if any finding meets or exceeds this severity.",
)
@click.option("--no-baseline", is_flag=True, help="Ignore .auditbot-baseline.json.")
@click.option("--write-baseline", is_flag=True, help="Save current findings to baseline.")
def scan(
    path: Path,
    staged: bool,
    history: bool,
    max_commits: int,
    fmt: str,
    output: Path | None,
    fail_on: str | None,
    no_baseline: bool,
    write_baseline: bool,
) -> None:
    """Scan a codebase, staged diff, or git commit history for secrets."""
    root = path.resolve()
    policy = AuditPolicy.load(root)
    threshold = Severity(fail_on) if fail_on else policy.fail_on

    if staged:
        result = scan_staged_git(root, policy)
    elif history:
        result = scan_git_history(root, policy, max_commits=max_commits, use_baseline=not no_baseline)
    else:
        result = scan_directory(root, policy, use_baseline=not no_baseline)

    if write_baseline:
        bp = save_baseline(root, policy, result.findings)
        click.echo(f"Baseline saved to {bp} ({len(result.findings)} finding(s)).")
        return

    _emit_report(result, fmt, output)
    if result.has_failures(threshold):
        sys.exit(1)


@main.command()
@click.argument("target")
@click.option("--no-ports", is_flag=True, help="Skip async TCP port scanning.")
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["terminal", "json", "sarif", "html", "md"]),
    default="terminal",
)
@click.option("--output", type=click.Path(path_type=Path), default=None)
@click.option(
    "--fail-on",
    type=click.Choice([s.value for s in Severity]),
    default="high",
)
def url(target: str, no_ports: bool, fmt: str, output: Path | None, fail_on: str) -> None:
    """Audit a live URL/domain for leaked secrets, exposed paths, TLS, headers, and open ports."""
    policy = AuditPolicy.load()
    result = scan_url(target, policy, scan_ports=not no_ports)
    _emit_report(result, fmt, output)
    if result.has_failures(Severity(fail_on)):
        sys.exit(1)


@main.command()
@click.argument("path", default=".", type=click.Path(exists=True, path_type=Path))
@click.option("--no-git", is_flag=True, help="Skip Git pre-commit/pre-push hooks.")
@click.option("--no-ai", is_flag=True, help="Skip AI-agent ignore files.")
@click.option("--no-ci", is_flag=True, help="Skip GitHub Actions workflow.")
def init(path: Path, no_git: bool, no_ai: bool, no_ci: bool) -> None:
    """Plug AuditBot guardrails into any repository in one command."""
    created = install_guardrails(
        path,
        install_git=not no_git,
        install_ai=not no_ai,
        install_ci=not no_ci,
    )
    for item in created:
        click.echo(f"Configured: {item}")


@main.command()
@click.option("--file", "file_path", type=click.Path(path_type=Path), default=None)
@click.option("--stdin", "use_stdin", is_flag=True, help="Read content from stdin to check/redact.")
@click.option("--redact", is_flag=True, help="Print redacted content instead of failing.")
def guard(file_path: Path | None, use_stdin: bool, redact: bool) -> None:
    """Check a file path or stdin payload against AuditBot AI/human guardrails."""
    root = Path.cwd()
    policy = AuditPolicy.load(root)

    if file_path is not None:
        dec = evaluate_file_access(file_path, root, policy)
        if not dec.allowed:
            click.echo(dec.reason, err=True)
            sys.exit(2)
        if file_path.is_file():
            content_dec = evaluate_content(
                file_path.read_text(encoding="utf-8", errors="replace"),
                str(file_path),
                policy,
            )
            if not content_dec.allowed:
                if redact and content_dec.redacted_content is not None:
                    click.echo(content_dec.redacted_content)
                    return
                click.echo(content_dec.reason, err=True)
                sys.exit(1)
        click.echo("OK")
        return

    if use_stdin:
        text = sys.stdin.read()
        content_dec = evaluate_content(text, "stdin", policy)
        if redact and content_dec.redacted_content is not None:
            click.echo(content_dec.redacted_content)
            return
        if not content_dec.allowed:
            click.echo(content_dec.reason, err=True)
            sys.exit(1)
        click.echo("OK")
        return

    raise click.UsageError("Provide either --file or --stdin.")


@main.command()
@click.argument("path", default=".", type=click.Path(exists=True, path_type=Path))
def mcp(path: Path) -> None:
    """Start the AuditBot MCP Guardrail Server over stdio for AI agents."""
    serve_stdio(path)


@main.command("audit-sshd")
@click.argument("path", type=click.Path(exists=True, path_type=Path))
@click.option("--fail-on", type=click.Choice([s.value for s in Severity]), default="high")
def audit_sshd(path: Path, fail_on: str) -> None:
    """Audit an OpenSSH sshd_config file against hardening standards."""
    result = audit_sshd_config(path)
    render_terminal(result)
    if result.has_failures(Severity(fail_on)):
        sys.exit(1)


@main.command()
@click.option("--profile", default=None, help="AWS CLI profile name.")
@click.option("--region", default=None, help="AWS region (e.g. us-east-1).")
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["terminal", "json", "sarif", "html", "md"]),
    default="terminal",
)
@click.option("--output", type=click.Path(path_type=Path), default=None)
@click.option("--fail-on", type=click.Choice([s.value for s in Severity]), default="high")
def aws(
    profile: str | None,
    region: str | None,
    fmt: str,
    output: Path | None,
    fail_on: str,
) -> None:
    """Audit AWS S3, IAM, and EC2 Security Groups against CIS benchmarks."""
    try:
        result = audit_aws(profile=profile, region=region)
    except RuntimeError as exc:
        raise click.ClickException(str(exc)) from exc
    _emit_report(result, fmt, output)
    if result.has_failures(Severity(fail_on)):
        sys.exit(1)


if __name__ == "__main__":
    main()
