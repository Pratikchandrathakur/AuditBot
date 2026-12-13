"""Optional server/SSH hardening & AWS audit plugin (integrates configs/ & boto3)."""

from __future__ import annotations

import time
from pathlib import Path

from auditbot.models import Finding, FindingCategory, ScanResult, Severity

SSH_HARDENING_CHECKS: tuple[tuple[str, str, str, Severity, str], ...] = (
    ("PermitRootLogin", "no", "SSH-001", Severity.HIGH, "Disable direct root login (`PermitRootLogin no`)."),
    ("PasswordAuthentication", "no", "SSH-002", Severity.HIGH, "Require SSH keys (`PasswordAuthentication no`)."),
    ("PermitEmptyPasswords", "no", "SSH-003", Severity.CRITICAL, "Forbid empty passwords (`PermitEmptyPasswords no`)."),
    ("X11Forwarding", "no", "SSH-004", Severity.LOW, "Disable X11 forwarding (`X11Forwarding no`)."),
)


def audit_sshd_config(path: Path) -> ScanResult:
    """Audit an OpenSSH sshd_config file against AuditBot's hardening baseline."""
    start = time.perf_counter()
    findings: list[Finding] = []
    if not path.is_file():
        return ScanResult(
            scan_type="sshd_config",
            target=str(path),
            metadata={"error": f"File not found: {path}"},
        )

    settings: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) == 2:
            settings[parts[0].lower()] = parts[1].strip().lower()

    for key, expected, rule_id, severity, remediation in SSH_HARDENING_CHECKS:
        actual = settings.get(key.lower())
        if actual != expected.lower():
            findings.append(
                Finding(
                    rule_id=rule_id,
                    title=f"SSH Hardening Gap: {key}",
                    severity=severity,
                    category=FindingCategory.HARDENING,
                    target=str(path),
                    snippet=f"{key} = {actual or 'unset (default)'}",
                    description=f"Expected `{key} {expected}`, found `{actual or 'unset'}`.",
                    remediation=remediation,
                )
            )

    return ScanResult(
        scan_type="sshd_config",
        target=str(path),
        duration_ms=round((time.perf_counter() - start) * 1000, 2),
        findings=findings,
        scanned_items=1,
    )
