"""AWS Cloud Security Auditor (S3, IAM, and EC2 Security Groups) aligned with CIS Benchmarks."""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from typing import Any

from auditbot.models import Finding, FindingCategory, ScanResult, Severity

SENSITIVE_SG_PORTS: dict[int, str] = {
    22: "SSH",
    3389: "RDP",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    27017: "MongoDB",
}


def _client_error_code(exc: Exception) -> str:
    resp = getattr(exc, "response", None)
    if isinstance(resp, dict):
        return str(resp.get("Error", {}).get("Code", ""))
    return ""


def audit_s3(s3_client: Any) -> list[Finding]:
    """Audit S3 buckets for public access block, default encryption, and public ACLs."""
    findings: list[Finding] = []
    buckets = s3_client.list_buckets().get("Buckets", [])
    for bucket in buckets:
        name = bucket["Name"]

        # 1. Public Access Block
        try:
            pab = s3_client.get_public_access_block(Bucket=name).get("PublicAccessBlockConfiguration", {})
            if not all(
                pab.get(k, False)
                for k in (
                    "BlockPublicAcls",
                    "IgnorePublicAcls",
                    "BlockPublicPolicy",
                    "RestrictPublicBuckets",
                )
            ):
                findings.append(
                    Finding(
                        rule_id="AWS-S3-001",
                        title="S3 Bucket Public Access Block Incomplete",
                        severity=Severity.HIGH,
                        category=FindingCategory.CLOUD_AWS,
                        target=f"s3://{name}",
                        description=f"Bucket '{name}' does not have all 4 Public Access Block settings enabled.",
                        remediation="Enable all S3 Block Public Access settings at the bucket or account level.",
                    )
                )
        except Exception as exc:
            if _client_error_code(exc) == "NoSuchPublicAccessBlockConfiguration":
                findings.append(
                    Finding(
                        rule_id="AWS-S3-001",
                        title="S3 Bucket Missing Public Access Block",
                        severity=Severity.HIGH,
                        category=FindingCategory.CLOUD_AWS,
                        target=f"s3://{name}",
                        description=f"Bucket '{name}' has no Public Access Block configured.",
                        remediation="Enable S3 Block Public Access for this bucket.",
                    )
                )

        # 2. Default Encryption
        try:
            s3_client.get_bucket_encryption(Bucket=name)
        except Exception as exc:
            if _client_error_code(exc) == "ServerSideEncryptionConfigurationNotFoundError":
                findings.append(
                    Finding(
                        rule_id="AWS-S3-002",
                        title="S3 Bucket Default Encryption Disabled",
                        severity=Severity.MEDIUM,
                        category=FindingCategory.CLOUD_AWS,
                        target=f"s3://{name}",
                        description=f"Bucket '{name}' does not enforce server-side encryption.",
                        remediation="Enable default SSE-S3 or SSE-KMS encryption on the bucket.",
                    )
                )

        # 3. Public ACL Grants
        try:
            grants = s3_client.get_bucket_acl(Bucket=name).get("Grants", [])
            for grant in grants:
                uri = grant.get("Grantee", {}).get("URI", "")
                if uri.endswith("AllUsers") or uri.endswith("AuthenticatedUsers"):
                    findings.append(
                        Finding(
                            rule_id="AWS-S3-003",
                            title="S3 Bucket Has Public ACL Grant",
                            severity=Severity.CRITICAL,
                            category=FindingCategory.CLOUD_AWS,
                            target=f"s3://{name}",
                            snippet=uri.rsplit("/", 1)[-1],
                            description=f"Bucket '{name}' grants ACL access to {uri}.",
                            remediation="Remove public ACL grants and disable ACLs using BucketOwnerEnforced.",
                        )
                    )
        except Exception:
            pass

    return findings


def audit_iam(iam_client: Any, *, max_key_age_days: int = 90) -> list[Finding]:
    """Audit IAM root MFA, user MFA, access key age, and wildcard admin policies."""
    findings: list[Finding] = []
    now = datetime.now(timezone.utc)

    # 1. Root account MFA
    summary = iam_client.get_account_summary().get("SummaryMap", {})
    if summary.get("AccountMFAEnabled", 1) == 0:
        findings.append(
            Finding(
                rule_id="AWS-IAM-001",
                title="AWS Root Account MFA Disabled",
                severity=Severity.CRITICAL,
                category=FindingCategory.CLOUD_AWS,
                target="iam://root",
                description="The AWS root account does not have Multi-Factor Authentication enabled.",
                remediation="Enable hardware or virtual MFA on the AWS root user immediately.",
            )
        )

    # 2. IAM Users: MFA & Access Key Age
    users = iam_client.list_users().get("Users", [])
    for user in users:
        uname = user["UserName"]
        mfa_devices = iam_client.list_mfa_devices(UserName=uname).get("MFADevices", [])
        if not mfa_devices:
            findings.append(
                Finding(
                    rule_id="AWS-IAM-002",
                    title="IAM User Missing MFA",
                    severity=Severity.HIGH,
                    category=FindingCategory.CLOUD_AWS,
                    target=f"iam://user/{uname}",
                    description=f"IAM user '{uname}' has no MFA device configured.",
                    remediation="Enforce MFA for all IAM users or migrate to AWS IAM Identity Center (SSO).",
                )
            )

        keys = iam_client.list_access_keys(UserName=uname).get("AccessKeyMetadata", [])
        for key in keys:
            if key.get("Status") != "Active":
                continue
            created = key.get("CreateDate")
            if isinstance(created, datetime):
                if created.tzinfo is None:
                    created = created.replace(tzinfo=timezone.utc)
                age = (now - created).days
                if age > max_key_age_days:
                    findings.append(
                        Finding(
                            rule_id="AWS-IAM-003",
                            title="Stale Active IAM Access Key (>90 Days)",
                            severity=Severity.MEDIUM,
                            category=FindingCategory.CLOUD_AWS,
                            target=f"iam://user/{uname}",
                            snippet=f"{key.get('AccessKeyId', '')[:8]}... ({age}d)",
                            description=f"Active access key for '{uname}' is {age} days old.",
                            remediation="Rotate IAM access keys every 90 days or use temporary IAM role credentials.",
                        )
                    )

    # 3. Over-permissive Customer-Managed Policies (*:*)
    policies = iam_client.list_policies(Scope="Local").get("Policies", [])
    for pol in policies:
        arn = pol["Arn"]
        ver_id = pol.get("DefaultVersionId", "v1")
        doc = iam_client.get_policy_version(PolicyArn=arn, VersionId=ver_id).get("PolicyVersion", {}).get("Document", {})
        statements = doc.get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]
        for stmt in statements:
            if stmt.get("Effect") != "Allow":
                continue
            actions = stmt.get("Action", [])
            resources = stmt.get("Resource", [])
            if isinstance(actions, str):
                actions = [actions]
            if isinstance(resources, str):
                resources = [resources]
            if "*" in actions and "*" in resources:
                findings.append(
                    Finding(
                        rule_id="AWS-IAM-004",
                        title="Over-Privileged IAM Policy (*:*)",
                        severity=Severity.HIGH,
                        category=FindingCategory.CLOUD_AWS,
                        target=arn,
                        description=f"Policy '{pol.get('PolicyName', arn)}' grants full `Action: *` on `Resource: *`.",
                        remediation="Scope IAM permissions to specific services, actions, and resource ARNs (Least Privilege).",
                    )
                )
                break

    return findings


def audit_security_groups(ec2_client: Any) -> list[Finding]:
    """Audit EC2 Security Groups for sensitive ports exposed to the internet."""
    findings: list[Finding] = []
    sgs = ec2_client.describe_security_groups().get("SecurityGroups", [])
    for sg in sgs:
        sg_id = sg["GroupId"]
        sg_name = sg.get("GroupName", sg_id)
        for perm in sg.get("IpPermissions", []):
            from_p = perm.get("FromPort")
            to_p = perm.get("ToPort")
            if from_p is None or to_p is None:
                continue
            cidrs = [r.get("CidrIp", "") for r in perm.get("IpRanges", [])] + [
                r.get("CidrIpv6", "") for r in perm.get("Ipv6Ranges", [])
            ]
            is_open = any(c in ("0.0.0.0/0", "::/0") for c in cidrs)
            if not is_open:
                continue
            for port, svc in SENSITIVE_SG_PORTS.items():
                if from_p <= port <= to_p:
                    findings.append(
                        Finding(
                            rule_id="AWS-EC2-001",
                            title=f"Security Group Exposes {svc} (Port {port}) to Internet",
                            severity=Severity.CRITICAL if port in (3306, 5432, 6379, 27017) else Severity.HIGH,
                            category=FindingCategory.CLOUD_AWS,
                            target=f"ec2://{sg_id} ({sg_name})",
                            snippet=f"port {port} -> 0.0.0.0/0",
                            description=f"Security group '{sg_name}' allows public ingress on port {port} ({svc}).",
                            remediation="Restrict ingress CIDR ranges to trusted VPN/bastion IPs or use AWS SSM Session Manager.",
                        )
                    )
    return findings


def audit_aws(
    *,
    profile: str | None = None,
    region: str | None = None,
    session: Any | None = None,
) -> ScanResult:
    """Run S3, IAM, and EC2 Security Group CIS checks against an AWS account."""
    start = time.perf_counter()
    if session is None:
        try:
            import boto3  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError(
                "boto3 is required for `auditbot aws`. Install with: pip install boto3"
            ) from exc
        session = boto3.Session(profile_name=profile, region_name=region)

    s3 = session.client("s3")
    iam = session.client("iam")
    ec2 = session.client("ec2")

    findings: list[Finding] = []
    findings.extend(audit_s3(s3))
    findings.extend(audit_iam(iam))
    findings.extend(audit_security_groups(ec2))

    return ScanResult(
        scan_type="aws",
        target=f"aws://{region or session.region_name or 'default'}",
        duration_ms=round((time.perf_counter() - start) * 1000, 2),
        findings=findings,
        scanned_items=3,
    )
