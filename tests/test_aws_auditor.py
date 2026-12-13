"""Tests for the built-in AWS Cloud Auditor (S3, IAM, EC2 Security Groups)."""

from datetime import datetime, timedelta, timezone

from auditbot.cloud.aws import audit_aws


class _FakeClientError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


class _FakeS3:
    def list_buckets(self):
        return {"Buckets": [{"Name": "prod-public-bucket"}]}

    def get_public_access_block(self, Bucket: str):
        raise _FakeClientError("NoSuchPublicAccessBlockConfiguration")

    def get_bucket_encryption(self, Bucket: str):
        raise _FakeClientError("ServerSideEncryptionConfigurationNotFoundError")

    def get_bucket_acl(self, Bucket: str):
        return {
            "Grants": [
                {"Grantee": {"URI": "http://acs.amazonaws.com/groups/global/AllUsers"}}
            ]
        }


class _FakeIAM:
    def get_account_summary(self):
        return {"SummaryMap": {"AccountMFAEnabled": 0}}

    def list_users(self):
        return {"Users": [{"UserName": "deploy-bot"}]}

    def list_mfa_devices(self, UserName: str):
        return {"MFADevices": []}

    def list_access_keys(self, UserName: str):
        old_date = datetime.now(timezone.utc) - timedelta(days=120)
        return {
            "AccessKeyMetadata": [
                {"AccessKeyId": "AKIA12345678", "Status": "Active", "CreateDate": old_date}
            ]
        }

    def list_policies(self, Scope: str):
        return {
            "Policies": [
                {
                    "PolicyName": "WildcardAdmin",
                    "Arn": "arn:aws:iam::123456789012:policy/WildcardAdmin",
                    "DefaultVersionId": "v1",
                }
            ]
        }

    def get_policy_version(self, PolicyArn: str, VersionId: str):
        return {
            "PolicyVersion": {
                "Document": {
                    "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
                }
            }
        }


class _FakeEC2:
    def describe_security_groups(self):
        return {
            "SecurityGroups": [
                {
                    "GroupId": "sg-012345",
                    "GroupName": "open-db-sg",
                    "IpPermissions": [
                        {
                            "FromPort": 5432,
                            "ToPort": 5432,
                            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                            "Ipv6Ranges": [],
                        }
                    ],
                }
            ]
        }


class _FakeSession:
    region_name = "us-east-1"

    def client(self, service_name: str):
        return {"s3": _FakeS3(), "iam": _FakeIAM(), "ec2": _FakeEC2()}[service_name]


def test_audit_aws_detects_s3_iam_and_ec2_findings() -> None:
    result = audit_aws(session=_FakeSession())
    rule_ids = {f.rule_id for f in result.findings}
    assert "AWS-S3-001" in rule_ids
    assert "AWS-S3-002" in rule_ids
    assert "AWS-S3-003" in rule_ids
    assert "AWS-IAM-001" in rule_ids
    assert "AWS-IAM-002" in rule_ids
    assert "AWS-IAM-003" in rule_ids
    assert "AWS-IAM-004" in rule_ids
    assert "AWS-EC2-001" in rule_ids
