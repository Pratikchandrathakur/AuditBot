"""Core data models for AuditBot findings, scans, and guardrail decisions."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class Severity(str, Enum):
    """Normalized severity levels ordered from lowest to highest."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        order = {
            Severity.INFO: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }
        return order[self]

    def meets_threshold(self, threshold: "Severity") -> bool:
        return self.rank >= threshold.rank


class FindingCategory(str, Enum):
    """High-level finding category."""

    SECRET = "secret"
    PROTECTED_FILE = "protected_file"
    URL_EXPOSURE = "url_exposure"
    TLS_HEADER = "tls_header"
    OPEN_PORT = "open_port"
    HARDENING = "hardening"
    CLOUD_AWS = "cloud_aws"


class Finding(BaseModel):
    """Single security finding produced by any AuditBot scanner."""

    rule_id: str
    title: str
    severity: Severity
    category: FindingCategory
    target: str
    line: int | None = None
    column: int | None = None
    snippet: str = ""
    description: str = ""
    remediation: str = ""
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @property
    def fingerprint(self) -> str:
        """Stable deterministic hash for baseline deduplication (never stores raw secret)."""
        raw = f"{self.rule_id}|{self.target}|{self.line or 0}|{self.snippet}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


class ScanResult(BaseModel):
    """Aggregated output from a codebase, URL, or server audit run."""

    scan_type: str
    target: str
    started_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    duration_ms: float = 0.0
    findings: list[Finding] = Field(default_factory=list)
    suppressed_count: int = 0
    scanned_items: int = 0
    metadata: dict[str, Any] = Field(default_factory=dict)

    def has_failures(self, fail_on: Severity) -> bool:
        return any(f.severity.meets_threshold(fail_on) for f in self.findings)

    def counts_by_severity(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts


class GuardrailDecision(BaseModel):
    """Result of evaluating an AI-agent or human action against policy."""

    allowed: bool
    reason: str
    findings: list[Finding] = Field(default_factory=list)
    redacted_content: str | None = None
