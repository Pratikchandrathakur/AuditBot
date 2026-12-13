"""Structured JSONL audit trail for guardrail decisions (never stores raw secrets)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def record_guardrail_event(
    root: Path,
    *,
    action: str,
    target: str,
    allowed: bool,
    reason: str,
    rule_ids: list[str] | None = None,
    log_filename: str = ".auditbot-audit.jsonl",
) -> Path:
    """Append a structured guardrail event to `.auditbot-audit.jsonl`."""
    log_path = root / log_filename
    entry: dict[str, Any] = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "action": action,
        "target": target,
        "allowed": allowed,
        "reason": reason,
        "rule_ids": rule_ids or [],
    }
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")
    return log_path
