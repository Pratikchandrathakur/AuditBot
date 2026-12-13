"""High-precision secret detection signatures and safe masking utilities."""

from __future__ import annotations

import re
from dataclasses import dataclass

from auditbot.models import Severity


@dataclass(frozen=True)
class SecretRule:
    """Compiled regex signature for a specific credential or secret type."""

    rule_id: str
    title: str
    severity: Severity
    pattern: re.Pattern[str]
    description: str
    remediation: str
    confidence: float = 0.95


SECRET_RULES: tuple[SecretRule, ...] = (
    SecretRule(
        rule_id="SEC-AWS-001",
        title="AWS Access Key ID",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b((?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16})\b"),
        description="Exposed AWS IAM Access Key ID.",
        remediation="Revoke the key in AWS IAM immediately and use IAM roles or OIDC.",
    ),
    SecretRule(
        rule_id="SEC-AWS-002",
        title="AWS Secret Access Key",
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"(?i)(?:aws_secret_access_key|aws_secret_key|secret_access_key)\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?"
        ),
        description="Hardcoded AWS Secret Access Key assignment.",
        remediation="Rotate the AWS credential and load it from AWS Secrets Manager or env vars.",
    ),
    SecretRule(
        rule_id="SEC-GH-001",
        title="GitHub Personal Access Token",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b"),
        description="Exposed GitHub token.",
        remediation="Revoke the token in GitHub Developer Settings and use short-lived OIDC/GitHub App tokens.",
    ),
    SecretRule(
        rule_id="SEC-STRIPE-001",
        title="Stripe Live API Key",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b([sr]k_live_[0-9a-zA-Z]{24,99})\b"),
        description="Exposed Stripe live secret or restricted key.",
        remediation="Roll the key in the Stripe Dashboard immediately.",
    ),
    SecretRule(
        rule_id="SEC-OPENAI-001",
        title="OpenAI API Key",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b(sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,})\b"),
        description="Exposed OpenAI API key.",
        remediation="Revoke the key in the OpenAI dashboard and inject via environment variables.",
    ),
    SecretRule(
        rule_id="SEC-ANTHROPIC-001",
        title="Anthropic API Key",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b(sk-ant-[A-Za-z0-9_-]{20,})\b"),
        description="Exposed Anthropic API key.",
        remediation="Rotate the key in the Anthropic Console immediately.",
    ),
    SecretRule(
        rule_id="SEC-GCP-001",
        title="Google / Firebase API Key",
        severity=Severity.HIGH,
        pattern=re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b"),
        description="Exposed Google Cloud or Firebase API key.",
        remediation="Restrict key by referrer/IP or rotate in Google Cloud Console.",
    ),
    SecretRule(
        rule_id="SEC-SLACK-001",
        title="Slack Bot / User Token",
        severity=Severity.HIGH,
        pattern=re.compile(r"\b(xox[baprs]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*)\b"),
        description="Exposed Slack API token.",
        remediation="Revoke the token in your Slack App settings.",
    ),
    SecretRule(
        rule_id="SEC-PRIVKEY-001",
        title="Private Cryptographic Key",
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)"
        ),
        description="Private key material committed or exposed in plaintext.",
        remediation="Remove the private key, rotate the keypair, and store in a secrets vault.",
        confidence=1.0,
    ),
    SecretRule(
        rule_id="SEC-DB-001",
        title="Database Connection String with Password",
        severity=Severity.HIGH,
        pattern=re.compile(
            r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/]+:[^@\s]{3,}@[^\s/]+)"
        ),
        description="Database URI containing embedded username and password.",
        remediation="Move connection strings to environment variables or a secret manager.",
    ),
    SecretRule(
        rule_id="SEC-JWT-001",
        title="Hardcoded JSON Web Token (JWT)",
        severity=Severity.MEDIUM,
        pattern=re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"),
        description="Hardcoded JWT bearer token.",
        remediation="Generate tokens dynamically at runtime and never commit them.",
        confidence=0.85,
    ),
    SecretRule(
        rule_id="SEC-GENERIC-001",
        title="Hardcoded Secret / Password Assignment",
        severity=Severity.HIGH,
        pattern=re.compile(
            r"(?i)\b(?:api_?key|secret_?key|auth_?token|access_?token|client_?secret|private_?key|db_?password|password)\b\s*[:=]\s*['\"]([^'\"\s]{8,})['\"]"
        ),
        description="Potential hardcoded secret or password in variable assignment.",
        remediation="Replace hardcoded credential with a secret manager lookup or environment variable.",
        confidence=0.8,
    ),
    SecretRule(
        rule_id="SEC-GENERIC-002",
        title="Unquoted Secret / Password Assignment",
        severity=Severity.HIGH,
        pattern=re.compile(
            r"(?im)^[ \t]*(?:[A-Z0-9_]*(?:API_KEY|SECRET_KEY|AUTH_TOKEN|ACCESS_TOKEN|CLIENT_SECRET|PRIVATE_KEY|DB_PASSWORD|PASSWORD))\s*[:=]\s*([A-Za-z0-9+/=_!@#$%^&*.-]{10,})[ \t]*(?:#.*)?$"
        ),
        description="Unquoted secret or password assignment (common in .env, YAML, or config files).",
        remediation="Use secret references or environment injection instead of plaintext values.",
        confidence=0.75,
    ),
    SecretRule(
        rule_id="SEC-SENDGRID-001",
        title="SendGrid API Key",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b"),
        description="Exposed SendGrid API key.",
        remediation="Revoke the key in SendGrid Settings > API Keys.",
    ),
    SecretRule(
        rule_id="SEC-TWILIO-001",
        title="Twilio API Key",
        severity=Severity.HIGH,
        pattern=re.compile(r"\b(SK[0-9a-fA-F]{32})\b"),
        description="Exposed Twilio API Key SID.",
        remediation="Revoke the key in the Twilio Console.",
        confidence=0.85,
    ),
    SecretRule(
        rule_id="SEC-NPM-001",
        title="npm Access Token",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b(npm_[A-Za-z0-9]{36})\b"),
        description="Exposed npm automation or publish token.",
        remediation="Revoke the token at npmjs.com/settings/tokens.",
    ),
    SecretRule(
        rule_id="SEC-PYPI-001",
        title="PyPI API Token",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,})\b"),
        description="Exposed PyPI upload token.",
        remediation="Revoke the token in PyPI Account Settings.",
    ),
    SecretRule(
        rule_id="SEC-GITLAB-001",
        title="GitLab Personal Access Token",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b(glpat-[A-Za-z0-9_-]{20,})\b"),
        description="Exposed GitLab Personal Access Token.",
        remediation="Revoke the token in GitLab User Settings > Access Tokens.",
    ),
    SecretRule(
        rule_id="SEC-HF-001",
        title="Hugging Face Access Token",
        severity=Severity.HIGH,
        pattern=re.compile(r"\b(hf_[A-Za-z0-9]{34,})\b"),
        description="Exposed Hugging Face API token.",
        remediation="Revoke the token in Hugging Face Settings > Access Tokens.",
    ),
    SecretRule(
        rule_id="SEC-SUPABASE-001",
        title="Supabase Access Token",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b(sbp_[0-9a-fA-F]{40})\b"),
        description="Exposed Supabase personal/service token.",
        remediation="Rotate the token in Supabase Account > Access Tokens.",
    ),
    SecretRule(
        rule_id="SEC-SHOPIFY-001",
        title="Shopify Access / Shared Secret",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b(shp(?:at|ss|pa|ca)_[0-9a-fA-F]{32})\b"),
        description="Exposed Shopify app or admin token.",
        remediation="Rotate the app credentials in the Shopify Partner Dashboard.",
    ),
    SecretRule(
        rule_id="SEC-DO-001",
        title="DigitalOcean Personal Access Token",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b(dop_v1_[0-9a-f]{64})\b"),
        description="Exposed DigitalOcean personal access token.",
        remediation="Revoke the token in DigitalOcean Control Panel > API.",
    ),
    SecretRule(
        rule_id="SEC-LINEAR-001",
        title="Linear API Key",
        severity=Severity.HIGH,
        pattern=re.compile(r"\b(lin_api_[A-Za-z0-9]{40})\b"),
        description="Exposed Linear API key.",
        remediation="Revoke the key in Linear Settings > API.",
    ),
    SecretRule(
        rule_id="SEC-TELEGRAM-001",
        title="Telegram Bot Token",
        severity=Severity.HIGH,
        pattern=re.compile(r"\b([0-9]{8,10}:AA[A-Za-z0-9_-]{33})\b"),
        description="Exposed Telegram Bot API token.",
        remediation="Revoke the token via @BotFather (/revoke).",
    ),
    SecretRule(
        rule_id="SEC-DISCORD-001",
        title="Discord Webhook URL",
        severity=Severity.MEDIUM,
        pattern=re.compile(r"(https://discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+)"),
        description="Exposed Discord Webhook URL allowing unauthorized channel posts.",
        remediation="Delete and regenerate the webhook in Discord Server Settings.",
    ),
    SecretRule(
        rule_id="SEC-AZURE-001",
        title="Azure Storage Connection String",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"(DefaultEndpointsProtocol=https?;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{40,})"),
        description="Exposed Azure Storage Account connection string.",
        remediation="Rotate storage account keys in Azure Portal and use Managed Identities.",
    ),
    SecretRule(
        rule_id="SEC-MAILGUN-001",
        title="Mailgun API Key",
        severity=Severity.HIGH,
        pattern=re.compile(r"\b(key-[0-9a-fA-F]{32})\b"),
        description="Exposed Mailgun private API key.",
        remediation="Regenerate the API key in the Mailgun Control Panel.",
    ),
)


def mask_secret(value: str, visible: int = 4) -> str:
    """Redact a secret value so raw credentials never appear in logs or reports."""
    if len(value) <= visible * 2:
        return "*" * len(value)
    return f"{value[:visible]}...{value[-visible:]}"
