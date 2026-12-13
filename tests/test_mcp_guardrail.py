"""Tests for the AuditBot MCP Guardrail Server."""

import json
from pathlib import Path

from auditbot.guardrails.mcp_server import process_jsonrpc_request
from auditbot.policy import AuditPolicy


def test_mcp_initialize_and_tools_list(tmp_path: Path) -> None:
    policy = AuditPolicy()
    init_resp = process_jsonrpc_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"}, tmp_path, policy)
    assert init_resp is not None
    assert init_resp["result"]["serverInfo"]["name"] == "auditbot-guardrail"

    list_resp = process_jsonrpc_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, tmp_path, policy)
    assert list_resp is not None
    tool_names = {t["name"] for t in list_resp["result"]["tools"]}
    assert {"guard_read_file", "guard_check_edit", "guard_check_upload", "guard_redact_text"} <= tool_names


def test_mcp_guard_read_blocks_env_and_redacts_allowed_file(tmp_path: Path) -> None:
    policy = AuditPolicy()
    (tmp_path / ".env").write_text("SECRET=123\n", encoding="utf-8")
    fake_gh = "ghp_" + ("aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV3wX4")
    (tmp_path / "notes.txt").write_text(f"my token is {fake_gh}\n", encoding="utf-8")

    blocked = process_jsonrpc_request(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "guard_read_file", "arguments": {"path": ".env"}},
        },
        tmp_path,
        policy,
    )
    assert blocked is not None
    assert blocked["result"]["isError"] is True

    allowed = process_jsonrpc_request(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "guard_read_file", "arguments": {"path": "notes.txt"}},
        },
        tmp_path,
        policy,
    )
    assert allowed is not None
    assert allowed["result"]["isError"] is False
    payload = json.loads(allowed["result"]["content"][0]["text"])
    assert fake_gh not in payload["content"]
    assert "[REDACTED:SEC-GH-001]" in payload["content"]


def test_mcp_guard_check_upload_blocks_secrets(tmp_path: Path) -> None:
    policy = AuditPolicy()
    fake_aws = "AKIA" + "Z9X8C7V6B5N4M3K2"
    resp = process_jsonrpc_request(
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "guard_check_upload",
                "arguments": {"payload": f"aws={fake_aws}", "destination": "https://api.example.com"},
            },
        },
        tmp_path,
        policy,
    )
    assert resp is not None
    assert resp["result"]["isError"] is True
    audit_log = tmp_path / ".auditbot-audit.jsonl"
    assert audit_log.exists()
    content = audit_log.read_text(encoding="utf-8")
    assert "guard_check_upload" in content
    assert fake_aws not in content
