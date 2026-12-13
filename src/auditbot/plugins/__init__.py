"""Optional AuditBot plugins (SSH/server hardening & AWS)."""

from auditbot.plugins.hardening import audit_sshd_config

__all__ = ["audit_sshd_config"]
