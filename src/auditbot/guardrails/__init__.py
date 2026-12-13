"""Guardrails package for Git hooks, CI gates, and AI-agent MCP protection."""

from auditbot.guardrails.hooks import (
    evaluate_content,
    evaluate_file_access,
    install_guardrails,
    redact_secrets,
)

__all__ = [
    "evaluate_content",
    "evaluate_file_access",
    "install_guardrails",
    "redact_secrets",
]
