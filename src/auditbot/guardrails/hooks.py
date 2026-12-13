"""Pluggable Git hooks, CI/CD workflows, and AI-agent guardrail installers."""

from __future__ import annotations

import os
import stat
from pathlib import Path

from auditbot.models import GuardrailDecision
from auditbot.policy import AuditPolicy, is_protected_path
from auditbot.scanner.codebase import scan_text
from auditbot.scanner.patterns import SECRET_RULES

PRE_COMMIT_SCRIPT = """#!/usr/bin/env sh
# Installed by AuditBot - blocks commits containing secrets or protected files
set -e
if command -v auditbot >/dev/null 2>&1; then
  auditbot scan --staged --fail-on high
else
  python -m auditbot scan --staged --fail-on high
fi
"""

PRE_PUSH_SCRIPT = """#!/usr/bin/env sh
# Installed by AuditBot - verifies codebase before push
set -e
if command -v auditbot >/dev/null 2>&1; then
  auditbot scan . --fail-on critical
else
  python -m auditbot scan . --fail-on critical
fi
"""

GITHUB_WORKFLOW_YAML = """name: AuditBot Security Gate

on:
  push:
    branches: [main, master]
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  auditbot:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Install AuditBot
        run: pip install -e . || pip install auditbot
      - name: Run AuditBot Codebase Gate
        run: auditbot scan . --format sarif --output auditbot.sarif --fail-on high
      - name: Upload SARIF to GitHub Security
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: auditbot.sarif
"""

AI_IGNORE_TEMPLATE = """# Managed by AuditBot - Do not expose sensitive files to AI agents
.env
.env.*
!.env.example
*.pem
*.key
*.p12
*.pfx
*id_rsa*
*id_ed25519*
*credentials*.json
*service-account*.json
.aws/credentials
.npmrc
.pypirc
"""


def evaluate_file_access(path: str | Path, root: Path, policy: AuditPolicy) -> GuardrailDecision:
    """Block read/edit/upload access to any file matching protected_paths."""
    if is_protected_path(path, policy, root):
        return GuardrailDecision(
            allowed=False,
            reason=f"Access denied: '{path}' matches AuditBot protected_paths policy.",
        )
    return GuardrailDecision(allowed=True, reason="Path allowed by policy.")


def redact_secrets(text: str) -> str:
    """Replace detected secrets in text with safe [REDACTED:RULE_ID] markers."""
    redacted = text
    for rule in SECRET_RULES:
        def _repl(match, rid=rule.rule_id):
            if match.groups():
                full = match.group(0)
                secret = match.group(1)
                return full.replace(secret, f"[REDACTED:{rid}]")
            return f"[REDACTED:{rid}]"

        redacted = rule.pattern.sub(_repl, redacted)
    return redacted


def evaluate_content(
    text: str,
    target: str,
    policy: AuditPolicy,
    *,
    block_on_secret: bool = True,
) -> GuardrailDecision:
    """Inspect text/patch/upload payload for secrets and produce a redacted copy."""
    findings = scan_text(text, target, policy)
    redacted = redact_secrets(text)
    if findings and block_on_secret:
        return GuardrailDecision(
            allowed=False,
            reason=f"Blocked: detected {len(findings)} potential secret(s) in {target}.",
            findings=findings,
            redacted_content=redacted,
        )
    return GuardrailDecision(
        allowed=True,
        reason="No blocking secrets detected.",
        findings=findings,
        redacted_content=redacted,
    )


def _make_executable(path: Path) -> None:
    if os.name != "nt":
        mode = path.stat().st_mode
        path.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def install_guardrails(
    root: Path,
    *,
    install_git: bool = True,
    install_ai: bool = True,
    install_ci: bool = True,
) -> list[Path]:
    """Plug AuditBot into any repository in one command."""
    root = root.resolve()
    created: list[Path] = []

    policy_file = root / ".auditbot.yaml"
    if not policy_file.exists():
        default_yaml = (
            "version: 1\nfail_on: high\n"
            "protected_paths:\n  - '.env'\n  - '.env.*'\n  - '!.env.example'\n"
            "  - '*.pem'\n  - '*.key'\n  - '*credentials*.json'\n"
        )
        policy_file.write_text(default_yaml, encoding="utf-8")
        created.append(policy_file)

    if install_git:
        git_dir = root / ".git"
        hooks_dir = git_dir / "hooks" if git_dir.is_dir() else root / ".githooks"
        hooks_dir.mkdir(parents=True, exist_ok=True)
        for name, script in (("pre-commit", PRE_COMMIT_SCRIPT), ("pre-push", PRE_PUSH_SCRIPT)):
            hook_path = hooks_dir / name
            hook_path.write_text(script, encoding="utf-8")
            _make_executable(hook_path)
            created.append(hook_path)

    if install_ai:
        for ignore_name in (".cursorignore", ".aiignore"):
            ignore_path = root / ignore_name
            ignore_path.write_text(AI_IGNORE_TEMPLATE, encoding="utf-8")
            created.append(ignore_path)

    if install_ci:
        wf_path = root / ".github" / "workflows" / "auditbot.yml"
        wf_path.parent.mkdir(parents=True, exist_ok=True)
        wf_path.write_text(GITHUB_WORKFLOW_YAML, encoding="utf-8")
        created.append(wf_path)

    return created
