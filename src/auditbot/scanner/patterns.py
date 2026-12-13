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
        pattern=re.compile(r"\b(eyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,})\b"),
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
    SecretRule(
        rule_id="SEC-DOCKER-001",
        title="Docker Hub Personal Access Token",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b(dckr_pat_[A-Za-z0-9_-]{27,})\b"),
        description="Exposed Docker Hub Personal Access Token.",
        remediation="Revoke the token in Docker Hub > Account Settings > Security.",
    ),
    SecretRule(
        rule_id="SEC-DOPPLER-001",
        title="Doppler Service / Personal Token",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b(dp\.(?:st|pt|sa|scim)\.[A-Za-z0-9_-]{40,})\b"),
        description="Exposed Doppler secrets manager token.",
        remediation="Revoke the token in the Doppler Dashboard immediately.",
    ),
    SecretRule(
        rule_id="SEC-PSCALE-001",
        title="PlanetScale Service / OAuth Token",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b(pscale_(?:tkn|oauth|pw)_[A-Za-z0-9_.-]{32,})\b"),
        description="Exposed PlanetScale database token or password.",
        remediation="Revoke the token in PlanetScale Settings.",
    ),
    SecretRule(
        rule_id="SEC-RESEND-001",
        title="Resend API Key",
        severity=Severity.HIGH,
        pattern=re.compile(r"\b(re_[A-Za-z0-9_]{24,})\b"),
        description="Exposed Resend email API key.",
        remediation="Roll the key in the Resend Dashboard.",
    ),
    SecretRule(
        rule_id="SEC-SENTRY-001",
        title="Sentry Auth Token",
        severity=Severity.HIGH,
        pattern=re.compile(r"\b(sntrys_[A-Za-z0-9+/=_-]{40,})\b"),
        description="Exposed Sentry organization or user auth token.",
        remediation="Revoke the token in Sentry Settings > Auth Tokens.",
    ),
    SecretRule(
        rule_id="SEC-FIGMA-001",
        title="Figma Personal Access Token",
        severity=Severity.HIGH,
        pattern=re.compile(r"\b(figd_[A-Za-z0-9_-]{30,})\b"),
        description="Exposed Figma Personal Access Token.",
        remediation="Revoke the token in Figma Account Settings.",
    ),
    SecretRule(
        rule_id="SEC-NOTION-001",
        title="Notion Integration Token",
        severity=Severity.HIGH,
        pattern=re.compile(r"\b(ntn_[0-9]{11}[A-Za-z0-9]{30,})\b"),
        description="Exposed Notion internal integration secret.",
        remediation="Regenerate the secret in Notion My Integrations.",
    ),
    SecretRule(
        rule_id="SEC-POSTMAN-001",
        title="Postman API Key",
        severity=Severity.HIGH,
        pattern=re.compile(r"\b(PMAK-[0-9a-fA-F]{24}-[0-9a-fA-F]{34})\b"),
        description="Exposed Postman API key.",
        remediation="Revoke the key in Postman Account > API Keys.",
    ),
    SecretRule(
        rule_id="SEC-VAULT-001",
        title="HashiCorp Vault Token",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b(hvs\.[A-Za-z0-9_-]{24,})\b"),
        description="Exposed HashiCorp Vault service token.",
        remediation="Revoke the token via `vault token revoke` immediately.",
    ),
    SecretRule(
        rule_id="SEC-AGE-001",
        title="Age Encryption Private Key",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b(AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58})\b"),
        description="Exposed Age private encryption key.",
        remediation="Rotate encrypted secrets and remove the key from version control.",
    ),
    SecretRule(
        rule_id="SEC-SQUARE-001",
        title="Square Access / OAuth Secret",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b(sq0(?:atp|csp)-[A-Za-z0-9_-]{22,})\b"),
        description="Exposed Square payment API credential.",
        remediation="Rotate credentials in the Square Developer Dashboard.",
    ),
    SecretRule(
        rule_id="SEC-PAYSTACK-001",
        title="Paystack Live Secret Key",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b(sk_live_[0-9a-f]{40})\b"),
        description="Exposed Paystack live secret key.",
        remediation="Roll the key in Paystack Settings > API Keys.",
    ),
    SecretRule(
        rule_id="SEC-DATABRICKS-001",
        title="Databricks Personal Access Token",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b(dapi[0-9a-f]{32}(?:-\d)?)\b"),
        description="Exposed Databricks API token.",
        remediation="Revoke the token in Databricks User Settings.",
    ),
    SecretRule(
        rule_id="SEC-ALIBABA-001",
        title="Alibaba Cloud AccessKey ID",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b(LTAI[A-Za-z0-9]{12,20})\b"),
        description="Exposed Alibaba Cloud AccessKey ID.",
        remediation="Disable and rotate the AccessKey in Alibaba Cloud RAM.",
    ),
    SecretRule(
        rule_id="SEC-CF-001",
        title="Cloudflare API Token Assignment",
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"(?i)(?:cloudflare_api_token|cf_api_token)\s*[:=]\s*['\"]?([A-Za-z0-9_-]{40})['\"]?"
        ),
        description="Hardcoded Cloudflare API token.",
        remediation="Revoke the token in Cloudflare Profile > API Tokens.",
    ),
    SecretRule(
        rule_id="SEC-VERCEL-001",
        title="Vercel Token Assignment",
        severity=Severity.HIGH,
        pattern=re.compile(
            r"(?i)(?:vercel_token|vercel_api_token)\s*[:=]\s*['\"]?([A-Za-z0-9]{24})['\"]?"
        ),
        description="Hardcoded Vercel deployment token.",
        remediation="Revoke the token in Vercel Account Settings > Tokens.",
    ),
)


def mask_secret(value: str, visible: int = 4) -> str:
    """Redact a secret value so raw credentials never appear in logs or reports."""
    if len(value) <= visible * 2:
        return "*" * len(value)
    return f"{value[:visible]}...{value[-visible:]}"
