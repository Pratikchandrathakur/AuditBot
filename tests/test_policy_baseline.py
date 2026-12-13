"""Tests for AuditPolicy, protected_paths, and baseline suppression."""

from pathlib import Path

from auditbot.models import Severity
from auditbot.policy import AuditPolicy, is_protected_path, save_baseline
from auditbot.scanner.codebase import scan_directory


def test_protected_paths_with_negation() -> None:
    policy = AuditPolicy()
    assert is_protected_path(".env", policy) is True
    assert is_protected_path(".env.production", policy) is True
    assert is_protected_path(".env.example", policy) is False
    assert is_protected_path("certs/prod.pem", policy) is True
    assert is_protected_path("src/main.py", policy) is False


def test_policy_loads_from_yaml(tmp_path: Path) -> None:
    (tmp_path / ".auditbot.yaml").write_text(
        "version: 1\nfail_on: critical\nprotected_paths:\n  - 'secrets/*.txt'\n",
        encoding="utf-8",
    )
    policy = AuditPolicy.load(tmp_path)
    assert policy.fail_on == Severity.CRITICAL
    assert is_protected_path("secrets/prod.txt", policy, tmp_path) is True


def test_baseline_suppresses_known_findings(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text("DEBUG=false\n", encoding="utf-8")
    policy = AuditPolicy()
    first = scan_directory(tmp_path, policy, use_baseline=False)
    assert len(first.findings) == 1

    save_baseline(tmp_path, policy, first.findings)
    second = scan_directory(tmp_path, policy, use_baseline=True)
    assert len(second.findings) == 0
    assert second.suppressed_count == 1
