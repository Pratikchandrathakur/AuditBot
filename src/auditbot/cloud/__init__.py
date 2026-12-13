"""Cloud security auditing modules (AWS S3, IAM, EC2)."""

from auditbot.cloud.aws import audit_aws

__all__ = ["audit_aws"]
