"""Codebase, git-staged, and text secret scanner combining all 3 detection stages."""

from __future__ import annotations

import os
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from auditbot.models import Finding, FindingCategory, ScanResult, Severity
from auditbot.policy import (
    AuditPolicy,
    is_ignored_path,
    is_protected_path,
    load_baseline,
)
from auditbot.scanner.entropy import find_high_entropy_tokens, is_allowlisted
from auditbot.scanner.patterns import SECRET_RULES, mask_secret


def _is_binary_bytes(sample: bytes) -> bool:
    return b"\x00" in sample[:4096]


def scan_text(
    text: str,
    target: str,
    policy: AuditPolicy,
    *,
    line_offset: int = 0,
) -> list[Finding]:
    """Run Stage 1 (signatures) and Stage 2 (entropy + context) over text."""
    findings: list[Finding] = []
    seen_spans: set[tuple[int, str]] = set()

    for idx, line in enumerate(text.splitlines(), start=1 + line_offset):
        if "auditbot:ignore" in line:
            continue

        # Stage 1: Provider & structural signatures
        for rule in SECRET_RULES:
            for match in rule.pattern.finditer(line):
                secret_val = match.group(1) if match.groups() else match.group(0)
                if is_allowlisted(secret_val, line, policy):
                    continue
                masked = mask_secret(secret_val)
                key = (idx, masked)
                if key in seen_spans:
                    continue
                seen_spans.add(key)
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        category=FindingCategory.SECRET,
                        target=target,
                        line=idx,
                        column=match.start() + 1,
                        snippet=masked,
                        description=rule.description,
                        remediation=rule.remediation,
                        confidence=rule.confidence,
                    )
                )

        # Stage 2: High-entropy token in secret assignment context
        for token, entropy in find_high_entropy_tokens(line, policy):
            masked = mask_secret(token)
            key = (idx, masked)
            if key in seen_spans:
                continue
            seen_spans.add(key)
            findings.append(
                Finding(
                    rule_id="SEC-ENTROPY-001",
                    title="High-Entropy Secret Token",
                    severity=Severity.HIGH,
                    category=FindingCategory.SECRET,
                    target=target,
                    line=idx,
                    snippet=masked,
                    description=f"High-entropy string (Shannon={entropy}) in secret context.",
                    remediation="Verify this is not a real credential; move to env/vault or add to baseline.",
                    confidence=0.75,
                    metadata={"entropy": entropy},
                )
            )

    return findings


def scan_file(path: Path, root: Path, policy: AuditPolicy) -> list[Finding]:
    """Check if a file is protected by policy or contains secrets."""
    rel = path.resolve().relative_to(root.resolve()).as_posix()
    findings: list[Finding] = []

    if is_protected_path(rel, policy, root):
        findings.append(
            Finding(
                rule_id="POL-FILE-001",
                title="Protected Sensitive File Present",
                severity=Severity.CRITICAL,
                category=FindingCategory.PROTECTED_FILE,
                target=rel,
                snippet=path.name,
                description=f"Sensitive file '{rel}' matches protected_paths policy.",
                remediation="Ensure this file is gitignored, never committed, and blocked from AI access.",
                confidence=1.0,
            )
        )

    if not path.is_file():
        return findings
    max_bytes = policy.scanner.max_file_size_kb * 1024
    if path.stat().st_size > max_bytes:
        return findings

    raw = path.read_bytes()
    if _is_binary_bytes(raw):
        return findings

    text = raw.decode("utf-8", errors="replace")
    findings.extend(scan_text(text, rel, policy))
    return findings


def _apply_baseline(
    findings: list[Finding], root: Path, policy: AuditPolicy, use_baseline: bool
) -> tuple[list[Finding], int]:
    if not use_baseline:
        return findings, 0
    baseline = load_baseline(root, policy)
    if not baseline:
        return findings, 0
    kept = [f for f in findings if f.fingerprint not in baseline]
    return kept, len(findings) - len(kept)


def scan_directory(
    root: Path,
    policy: AuditPolicy | None = None,
    *,
    use_baseline: bool = True,
    max_workers: int | None = None,
) -> ScanResult:
    """Scan all non-ignored files in a repository or directory in parallel."""
    start = time.perf_counter()
    root = root.resolve()
    policy = policy or AuditPolicy.load(root)

    candidate_paths: list[Path] = []
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        if rel == policy.scanner.baseline_file:
            continue
        if is_ignored_path(rel, policy, root):
            continue
        candidate_paths.append(path)

    all_findings: list[Finding] = []
    workers = max_workers or min(16, (os.cpu_count() or 4) * 2)
    if len(candidate_paths) <= 8 or workers <= 1:
        for path in candidate_paths:
            all_findings.extend(scan_file(path, root, policy))
    else:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for file_findings in pool.map(lambda p: scan_file(p, root, policy), candidate_paths):
                all_findings.extend(file_findings)

    kept, suppressed = _apply_baseline(all_findings, root, policy, use_baseline)
    elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
    return ScanResult(
        scan_type="codebase",
        target=str(root),
        duration_ms=elapsed_ms,
        findings=kept,
        suppressed_count=suppressed,
        scanned_items=len(candidate_paths),
    )


def scan_staged_git(root: Path, policy: AuditPolicy | None = None) -> ScanResult:
    """Scan only staged git files & added diff lines (fast pre-commit check)."""
    start = time.perf_counter()
    root = root.resolve()
    policy = policy or AuditPolicy.load(root)

    proc = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACM"],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return ScanResult(
            scan_type="git_staged",
            target=str(root),
            duration_ms=round((time.perf_counter() - start) * 1000, 2),
            metadata={"error": proc.stderr.strip() or "Not a git repository"},
        )

    files = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    findings: list[Finding] = []
    for rel in files:
        if is_ignored_path(rel, policy, root):
            continue
        full_path = root / rel
        if is_protected_path(rel, policy, root):
            findings.append(
                Finding(
                    rule_id="POL-GIT-001",
                    title="Attempt to Commit Protected File",
                    severity=Severity.CRITICAL,
                    category=FindingCategory.PROTECTED_FILE,
                    target=rel,
                    snippet=Path(rel).name,
                    description=f"Staged file '{rel}' is blocked by protected_paths policy.",
                    remediation=f"Unstage with `git reset HEAD {rel}` and add to .gitignore.",
                    confidence=1.0,
                )
            )
        elif full_path.is_file():
            findings.extend(scan_file(full_path, root, policy))

    kept, suppressed = _apply_baseline(findings, root, policy, use_baseline=True)
    return ScanResult(
        scan_type="git_staged",
        target=str(root),
        duration_ms=round((time.perf_counter() - start) * 1000, 2),
        findings=kept,
        suppressed_count=suppressed,
        scanned_items=len(files),
    )


def scan_git_history(
    root: Path,
    policy: AuditPolicy | None = None,
    *,
    max_commits: int = 200,
    use_baseline: bool = True,
) -> ScanResult:
    """Scan past git commit diffs (`git log -p`) so deleted secrets are still caught."""
    start = time.perf_counter()
    root = root.resolve()
    policy = policy or AuditPolicy.load(root)

    proc = subprocess.run(
        ["git", "log", f"-n{max_commits}", "-p", "--unified=0", "--no-color"],
        cwd=root,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if proc.returncode != 0:
        return ScanResult(
            scan_type="git_history",
            target=str(root),
            duration_ms=round((time.perf_counter() - start) * 1000, 2),
            metadata={"error": proc.stderr.strip() or "Failed to read git history"},
        )

    findings: list[Finding] = []
    current_commit = ""
    current_file = ""
    commits_seen = 0

    for raw_line in proc.stdout.splitlines():
        if raw_line.startswith("commit "):
            current_commit = raw_line.split()[1][:12]
            commits_seen += 1
            continue
        if raw_line.startswith("+++ b/"):
            current_file = raw_line[6:].strip()
            continue
        if raw_line.startswith("+") and not raw_line.startswith("+++"):
            if not current_file or is_ignored_path(current_file, policy, root):
                continue
            added_line = raw_line[1:]
            line_findings = scan_text(added_line, f"{current_file}@{current_commit}", policy)
            for f in line_findings:
                f.metadata["commit"] = current_commit
            findings.extend(line_findings)

    kept, suppressed = _apply_baseline(findings, root, policy, use_baseline)
    return ScanResult(
        scan_type="git_history",
        target=str(root),
        duration_ms=round((time.perf_counter() - start) * 1000, 2),
        findings=kept,
        suppressed_count=suppressed,
        scanned_items=commits_seen,
    )
