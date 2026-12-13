"""Tests for 3-stage secret detection engine."""

from pathlib import Path

from auditbot.policy import AuditPolicy
from auditbot.scanner.codebase import scan_directory, scan_text
from auditbot.scanner.entropy import shannon_entropy
from auditbot.scanner.patterns import mask_secret


def _fake_aws_key() -> str:
    return "AKIA" + "Z9X8C7V6B5N4M3K2"


def _fake_gh_token() -> str:
    return "ghp_" + ("aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV3wX4")


def test_detects_provider_signatures_and_masks_raw_secret() -> None:
    policy = AuditPolicy()
    aws = _fake_aws_key()
    gh = _fake_gh_token()
    text = f'AWS_KEY = "{aws}"\nGH_TOKEN = "{gh}"\n'
    findings = scan_text(text, "app.py", policy)
    rule_ids = {f.rule_id for f in findings}
    assert "SEC-AWS-001" in rule_ids
    assert "SEC-GH-001" in rule_ids
    for f in findings:
        assert aws not in f.snippet
        assert gh not in f.snippet
        assert "..." in f.snippet


def test_entropy_and_context_detection() -> None:
    policy = AuditPolicy()
    high_ent = "q9X!mK2pL7vR4zW8nB5tY1cF6jH3dS0a"
    assert shannon_entropy(high_ent) > 4.3
    line = f'custom_service_token = "{high_ent}"'
    findings = scan_text(line, "config.py", policy)
    assert any(f.rule_id in ("SEC-GENERIC-001", "SEC-ENTROPY-001") for f in findings)


def test_allowlist_and_inline_ignore_suppress_findings() -> None:
    policy = AuditPolicy()
    gh = _fake_gh_token()
    text = (
        f'token = "{gh}"  # auditbot:ignore\n'
        'api_key = "EXAMPLE_NOT_A_REAL_KEY_1234567890"\n'
        'request_id = "550e8400-e29b-41d4-a716-446655440000"\n'
    )
    findings = scan_text(text, "safe.py", policy)
    assert findings == []


def test_mask_secret_short_and_long() -> None:
    assert mask_secret("short") == "*****"
    assert mask_secret("abcdefghijkl") == "abcd...ijkl"


def test_scan_directory_flags_protected_file_and_ignores_node_modules(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text("PORT=8000\n", encoding="utf-8")
    (tmp_path / ".env.example").write_text("PORT=8000\n", encoding="utf-8")
    nm = tmp_path / "node_modules" / "pkg"
    nm.mkdir(parents=True)
    (nm / "index.js").write_text(f'const k = "{_fake_aws_key()}";\n', encoding="utf-8")

    result = scan_directory(tmp_path)
    targets = {f.target for f in result.findings}
    assert ".env" in targets
    assert ".env.example" not in targets
    assert "node_modules/pkg/index.js" not in targets


def test_expanded_provider_signatures() -> None:
    policy = AuditPolicy()
    npm_tok = "npm_" + ("A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8")
    gl_tok = "glpat-" + ("xYz1234567890AbCdEfGhI")
    hf_tok = "hf_" + ("aBcDeFgHiJkLmNoPqRsTuVwXyZ1234567890")
    findings = scan_text(f"{npm_tok}\n{gl_tok}\n{hf_tok}\n", "tokens.txt", policy)
    rule_ids = {f.rule_id for f in findings}
    assert {"SEC-NPM-001", "SEC-GITLAB-001", "SEC-HF-001"} <= rule_ids


def test_unquoted_config_secret_and_placeholder_suppression() -> None:
    policy = AuditPolicy()
    text = (
        "DB_PASSWORD=MyRealUnquotedPass99\n"
        'password = "Password"\n'
        'secret_key = "SecretKey"\n'
    )
    findings = scan_text(text, "docker-compose.yml", policy)
    assert len(findings) == 1
    assert findings[0].rule_id == "SEC-GENERIC-002"


def test_v1_1_provider_signatures() -> None:
    policy = AuditPolicy()
    docker_tok = "dckr_pat_" + ("A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6")
    vault_tok = "hvs." + ("A1b2C3d4E5f6G7h8I9j0K1l2M3n4")
    figma_tok = "figd_" + ("A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6")
    findings = scan_text(f"{docker_tok}\n{vault_tok}\n{figma_tok}\n", "ci.yml", policy)
    rule_ids = {f.rule_id for f in findings}
    assert {"SEC-DOCKER-001", "SEC-VAULT-001", "SEC-FIGMA-001"} <= rule_ids
