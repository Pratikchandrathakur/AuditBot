"""MCP (Model Context Protocol) stdio guardrail server for AI coding agents."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from auditbot.guardrails.audit_log import record_guardrail_event
from auditbot.guardrails.hooks import evaluate_content, evaluate_file_access, redact_secrets
from auditbot.policy import AuditPolicy


TOOLS_MANIFEST: list[dict[str, Any]] = [
    {
        "name": "guard_read_file",
        "description": "Safely read a workspace file; blocks protected secret files and redacts any inline secrets.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string", "description": "Relative or absolute file path."}},
            "required": ["path"],
        },
    },
    {
        "name": "guard_check_edit",
        "description": "Validate proposed file content before an AI agent writes or edits it.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "content": {"type": "string"},
            },
            "required": ["path", "content"],
        },
    },
    {
        "name": "guard_check_upload",
        "description": "Inspect an outbound payload before an AI agent uploads or posts it externally.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "payload": {"type": "string"},
                "destination": {"type": "string"},
            },
            "required": ["payload"],
        },
    },
    {
        "name": "guard_redact_text",
        "description": "Redact any API keys, tokens, or private keys from text before LLM/external use.",
        "inputSchema": {
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "required": ["text"],
        },
    },
]


def handle_tool_call(
    name: str,
    arguments: dict[str, Any],
    root: Path,
    policy: AuditPolicy,
) -> dict[str, Any]:
    """Execute a single MCP guardrail tool and return structured JSON result."""
    if name == "guard_read_file":
        raw_path = arguments.get("path", "")
        target = Path(raw_path)
        if not target.is_absolute():
            target = (root / target).resolve()
        decision = evaluate_file_access(target, root, policy)
        if not decision.allowed:
            record_guardrail_event(
                root, action="guard_read_file", target=raw_path, allowed=False, reason=decision.reason
            )
            return {"allowed": False, "error": decision.reason}
        if not target.is_file():
            return {"allowed": False, "error": f"File not found: {raw_path}"}
        content = target.read_text(encoding="utf-8", errors="replace")
        record_guardrail_event(
            root, action="guard_read_file", target=raw_path, allowed=True, reason="Allowed (redacted)"
        )
        return {"allowed": True, "content": redact_secrets(content)}

    if name == "guard_check_edit":
        raw_path = arguments.get("path", "")
        content = arguments.get("content", "")
        path_dec = evaluate_file_access(raw_path, root, policy)
        if not path_dec.allowed:
            record_guardrail_event(
                root, action="guard_check_edit", target=raw_path, allowed=False, reason=path_dec.reason
            )
            return {"allowed": False, "reason": path_dec.reason}
        content_dec = evaluate_content(content, raw_path, policy)
        record_guardrail_event(
            root,
            action="guard_check_edit",
            target=raw_path,
            allowed=content_dec.allowed,
            reason=content_dec.reason,
            rule_ids=[f.rule_id for f in content_dec.findings],
        )
        return content_dec.model_dump(mode="json")

    if name == "guard_check_upload":
        payload = arguments.get("payload", "")
        dest = arguments.get("destination", "external")
        dec = evaluate_content(payload, f"upload:{dest}", policy)
        record_guardrail_event(
            root,
            action="guard_check_upload",
            target=dest,
            allowed=dec.allowed,
            reason=dec.reason,
            rule_ids=[f.rule_id for f in dec.findings],
        )
        return dec.model_dump(mode="json")

    if name == "guard_redact_text":
        text = arguments.get("text", "")
        return {"redacted_text": redact_secrets(text)}

    return {"error": f"Unknown tool: {name}"}


def process_jsonrpc_request(
    request: dict[str, Any], root: Path, policy: AuditPolicy
) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 MCP message."""
    req_id = request.get("id")
    method = request.get("method", "")
    params = request.get("params") or {}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "auditbot-guardrail", "version": "1.0.0"},
            },
        }
    if method == "notifications/initialized":
        return None
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS_MANIFEST}}
    if method == "tools/call":
        tool_name = params.get("name", "")
        arguments = params.get("arguments") or {}
        outcome = handle_tool_call(tool_name, arguments, root, policy)
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(outcome, indent=2)}],
                "isError": bool(outcome.get("allowed") is False or "error" in outcome),
            },
        }
    if req_id is None:
        return None
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio(root: Path | None = None) -> None:
    """Run the AuditBot MCP Guardrail Server over stdin/stdout."""
    workspace = (root or Path.cwd()).resolve()
    policy = AuditPolicy.load(workspace)
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = process_jsonrpc_request(req, workspace, policy)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
