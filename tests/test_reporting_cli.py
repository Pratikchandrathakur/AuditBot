"""Tests for SARIF/JSON/HTML/MD reporting, SSH audit plugin, and CLI."""

import json
from pathlib import Path

from click.testing import CliRunner

from auditbot.cli import main
from auditbot.models import Finding, FindingCategory, ScanResult, Severity
from auditbot.plugins.hardening import audit_sshd_config
from auditbot.reporting import to_html, to_json, to_markdown, to_sarif


def test_reporting_formats() -> None:
    res = ScanResult(
        scan_type="codebase",
        target="/repo",
        scanned_items=3,
        findings=[
            Finding(
                rule_id="SEC-AWS-001",
                title="AWS Access Key ID",
                severity=Severity.CRITICAL,
                category=FindingCategory.SECRET,
                target="app.py",
                line=10,
                snippet="AKIA...MPLE",
                remediation="Revoke key",
            )
        ],
    )
    sarif = json.loads(to_sarif(res))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"][0]["ruleId"] == "SEC-AWS-001"
    assert json.loads(to_json(res))["findings"][0]["rule_id"] == "SEC-AWS-001"
    assert "AuditBot Security Report" in to_markdown(res)
    assert "<title>AuditBot Security Report</title>" in to_html(res)


def test_ssh_hardening_plugin_against_repo_configs() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    default_ssh = repo_root / "configs" / "sshd_config" / "sshd_config"
    prod_ssh = repo_root / "configs" / "prod_ready_sshd" / "ssh_config"
    if default_ssh.exists():
        assert len(audit_sshd_config(default_ssh).findings) > 0
    if prod_ssh.exists():
        prod_res = audit_sshd_config(prod_ssh)
        assert prod_res.scanned_items == 1


def test_cli_scan_and_guard(tmp_path: Path) -> None:
    (tmp_path / "clean.py").write_text("print('hello')\n", encoding="utf-8")
    runner = CliRunner()
    res = runner.invoke(main, ["scan", str(tmp_path), "--format", "json"])
    assert res.exit_code == 0
    assert json.loads(res.output)["findings"] == []

    (tmp_path / ".env").write_text("SECRET=1\n", encoding="utf-8")
    fail_res = runner.invoke(main, ["scan", str(tmp_path), "--fail-on", "high"])
    assert fail_res.exit_code == 1
