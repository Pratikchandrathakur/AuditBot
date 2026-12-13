"""Tests for AI-agent and Git guardrail installation and evaluation."""

from pathlib import Path

from auditbot.guardrails.hooks import (
    evaluate_content,
    evaluate_file_access,
    install_guardrails,
    redact_secrets,
)
from auditbot.policy import AuditPolicy


def test_install_guardrails_creates_hooks_ai_ignores_and_ci(tmp_path: Path) -> None:
    (tmp_path / ".git" / "hooks").mkdir(parents=True)
    created = install_guardrails(tmp_path)
    names = {p.name for p in created}
    assert ".auditbot.yaml" in names
    assert "pre-commit" in names
    assert "pre-push" in names
    assert ".cursorignore" in names
    assert ".aiignore" in names
    assert "auditbot.yml" in names


def test_evaluate_file_access_and_content_redaction(tmp_path: Path) -> None:
    policy = AuditPolicy()
    assert evaluate_file_access(".env", tmp_path, policy).allowed is False
    assert evaluate_file_access("src/app.py", tmp_path, policy).allowed is True

    fake_key = "AKIA" + "Z9X8C7V6B5N4M3K2"
    decision = evaluate_content(f'KEY = "{fake_key}"', "src/app.py", policy)
    assert decision.allowed is False
    assert decision.redacted_content is not None
    assert fake_key not in decision.redacted_content
    assert "[REDACTED:SEC-AWS-001]" in decision.redacted_content
    assert fake_key not in redact_secrets(f"token={fake_key}")
