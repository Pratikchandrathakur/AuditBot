"""Stage 2 & 3: Shannon entropy analysis, context scoring, and false-positive filtering."""

from __future__ import annotations

import math
import re
from collections import Counter

from auditbot.policy import AuditPolicy

_ASSIGNMENT_CONTEXT_RE = re.compile(
    r"(?i)(?:token|secret|key|auth|pass|pwd|bearer|credential|api)"
)
_NEAR_CONTEXT_RE = re.compile(
    r"(?i)(?:token|secret|key|auth|pass|pwd|bearer|credential|api)[\w.-]{0,20}\s*[:=]\s*['\"]$"
)
_QUOTED_OR_TOKEN_RE = re.compile(r"['\"]([A-Za-z0-9+/=_!@-]{20,256})['\"]")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_HEX_ONLY_RE = re.compile(r"^[0-9a-fA-F]{32,128}$")
_URL_OR_PATH_RE = re.compile(r"^(?:https?://|/|\\|[A-Za-z]:\\)")
_PLACEHOLDER_WORDS = frozenset({"PASSWORD", "PASSWORDS", "SECRET", "SECRETKEY", "APIKEY", "CHANGEME", "CHANGE_ME", "YOUR_KEY_HERE"})


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy (bits per character) of a string."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def is_allowlisted(value: str, line: str, policy: AuditPolicy) -> bool:
    """Return True if the candidate is an explicit allowlist/placeholder or inline-ignored."""
    if "auditbot:ignore" in line:
        return True
    upper_val = value.upper()
    if upper_val in _PLACEHOLDER_WORDS:
        return True
    for pattern in policy.scanner.allowlist_patterns:
        if pattern.upper() in upper_val:
            return True
    if _UUID_RE.match(value) or _URL_OR_PATH_RE.match(value):
        return True
    # Pure hex strings (e.g., git SHAs, sha256 digests) are only suspicious with secret context
    if _HEX_ONLY_RE.match(value) and not _ASSIGNMENT_CONTEXT_RE.search(line):
        return True
    return False


def find_high_entropy_tokens(line: str, policy: AuditPolicy) -> list[tuple[str, float]]:
    """Extract quoted high-entropy tokens that appear in a secret-like context."""
    if not _ASSIGNMENT_CONTEXT_RE.search(line):
        return []
    hits: list[tuple[str, float]] = []
    min_len = policy.scanner.min_token_length
    threshold = policy.scanner.entropy_threshold
    for match in _QUOTED_OR_TOKEN_RE.finditer(line):
        token = match.group(1)
        if len(token) < min_len:
            continue
        # Require secret-like assignment context immediately preceding the quoted token
        prefix = line[max(0, match.start() - 60) : match.start() + 1]
        if not _NEAR_CONTEXT_RE.search(prefix):
            continue
        if is_allowlisted(token, line, policy):
            continue
        entropy = shannon_entropy(token)
        if entropy >= threshold:
            hits.append((token, round(entropy, 2)))
    return hits
