"""Policy loader, path protection matcher, and baseline management."""

from __future__ import annotations

import fnmatch
import json
from pathlib import Path, PurePosixPath
from typing import Any

import yaml
from pydantic import BaseModel, Field

from auditbot.models import Finding, Severity

DEFAULT_PROTECTED_PATHS = [
    ".env",
    ".env.*",
    "!.env.example",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*id_rsa*",
    "*id_ed25519*",
    "*credentials*.json",
    "*service-account*.json",
    ".aws/credentials",
    ".npmrc",
    ".pypirc",
]

DEFAULT_IGNORE_PATHS = [
    ".git/**",
    "node_modules/**",
    ".venv/**",
    "venv/**",
    "__pycache__/**",
    "dist/**",
    "build/**",
    "*.lock",
    "package-lock.json",
]


class ScannerConfig(BaseModel):
    entropy_threshold: float = 4.3
    min_token_length: int = 20
    max_file_size_kb: int = 1024
    baseline_file: str = ".auditbot-baseline.json"
    allowlist_patterns: list[str] = Field(
        default_factory=lambda: ["EXAMPLE", "DUMMY", "REDACTED", "your-api-key"]
    )


class UrlScannerConfig(BaseModel):
    timeout_seconds: float = 6.0
    scan_ports: bool = True
    ports: list[int] = Field(
        default_factory=lambda: [
            21, 22, 25, 80, 110, 143, 443, 993, 995, 3306, 5432, 6379, 8080, 8443, 9000, 9200, 27017
        ]
    )
    max_js_files: int = 12
    request_delay_ms: int = 50


class AuditPolicy(BaseModel):
    """Resolved AuditBot security policy."""

    version: int = 1
    fail_on: Severity = Severity.HIGH
    protected_paths: list[str] = Field(default_factory=lambda: list(DEFAULT_PROTECTED_PATHS))
    ignore_paths: list[str] = Field(default_factory=lambda: list(DEFAULT_IGNORE_PATHS))
    scanner: ScannerConfig = Field(default_factory=ScannerConfig)
    url_scanner: UrlScannerConfig = Field(default_factory=UrlScannerConfig)

    @classmethod
    def load(cls, root: Path | None = None, config_path: Path | None = None) -> "AuditPolicy":
        """Load `.auditbot.yaml` from config_path or root, falling back to defaults."""
        target = config_path or ((root or Path.cwd()) / ".auditbot.yaml")
        if not target.exists():
            return cls()
        data: dict[str, Any] = yaml.safe_load(target.read_text(encoding="utf-8")) or {}
        return cls.model_validate(data)


def _normalize_rel(path: str | Path, root: Path | None = None) -> str:
    p = Path(path)
    if root is not None:
        try:
            p = p.resolve().relative_to(root.resolve())
        except ValueError:
            pass
    return PurePosixPath(p.as_posix()).as_posix().removeprefix("./")


def match_glob_rules(rel_path: str, rules: list[str]) -> bool:
    """Evaluate ordered glob rules with `!negation` support (last match wins)."""
    posix = rel_path.removeprefix("./")
    name = PurePosixPath(posix).name
    matched = False
    for rule in rules:
        negated = rule.startswith("!")
        pattern = rule[1:] if negated else rule
        is_hit = (
            fnmatch.fnmatch(posix, pattern)
            or fnmatch.fnmatch(name, pattern)
            or (pattern.endswith("/**") and posix.startswith(pattern[:-3].rstrip("/") + "/"))
        )
        if is_hit:
            matched = not negated
    return matched


def is_protected_path(path: str | Path, policy: AuditPolicy, root: Path | None = None) -> bool:
    """Return True if path matches policy.protected_paths (sensitive files)."""
    rel = _normalize_rel(path, root)
    return match_glob_rules(rel, policy.protected_paths)


def is_ignored_path(path: str | Path, policy: AuditPolicy, root: Path | None = None) -> bool:
    """Return True if path should be skipped during codebase scans."""
    rel = _normalize_rel(path, root)
    return match_glob_rules(rel, policy.ignore_paths)


def load_baseline(root: Path, policy: AuditPolicy) -> set[str]:
    """Load known-accepted finding fingerprints from `.auditbot-baseline.json`."""
    baseline_path = root / policy.scanner.baseline_file
    if not baseline_path.exists():
        return set()
    try:
        data = json.loads(baseline_path.read_text(encoding="utf-8"))
        return set(data.get("fingerprints", []))
    except (json.JSONDecodeError, OSError):
        return set()


def save_baseline(root: Path, policy: AuditPolicy, findings: list[Finding]) -> Path:
    """Write finding fingerprints to `.auditbot-baseline.json`."""
    baseline_path = root / policy.scanner.baseline_file
    payload = {
        "version": 1,
        "fingerprints": sorted({f.fingerprint for f in findings}),
    }
    baseline_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return baseline_path
