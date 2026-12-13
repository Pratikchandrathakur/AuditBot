"""JSON and SARIF 2.1.0 report serializers."""

from __future__ import annotations

import json
from typing import Any

from auditbot.models import ScanResult, Severity

SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def to_json(result: ScanResult) -> str:
    """Serialize ScanResult to formatted JSON."""
    return result.model_dump_json(indent=2)


def to_sarif(result: ScanResult) -> str:
    """Serialize ScanResult to SARIF 2.1.0 for GitHub/GitLab Code Scanning."""
    rules_map: dict[str, dict[str, Any]] = {}
    sarif_results: list[dict[str, Any]] = []

    for f in result.findings:
        if f.rule_id not in rules_map:
            rules_map[f.rule_id] = {
                "id": f.rule_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.description or f.title},
                "help": {"text": f.remediation or "Review and remediate finding."},
            }

        region: dict[str, int] = {}
        if f.line:
            region["startLine"] = f.line
        if f.column:
            region["startColumn"] = f.column

        location: dict[str, Any] = {
            "physicalLocation": {
                "artifactLocation": {"uri": f.target},
            }
        }
        if region:
            location["physicalLocation"]["region"] = region

        sarif_results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL[f.severity],
                "message": {"text": f"{f.title}: {f.description}".strip(": ")},
                "locations": [location],
                "partialFingerprints": {"auditbot/v1": f.fingerprint},
            }
        )

    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AuditBot",
                        "version": "1.0.0",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2)
