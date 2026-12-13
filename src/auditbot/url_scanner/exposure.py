"""Passive sensitive-path probing and JS/HTML secret extraction for live URLs."""

from __future__ import annotations

import asyncio
import json
import re
from urllib.parse import urljoin

import httpx

from auditbot.models import Finding, FindingCategory, Severity
from auditbot.policy import AuditPolicy
from auditbot.scanner.codebase import scan_text

# (path, rule_id, title, severity, body_markers)
SENSITIVE_ENDPOINTS: tuple[tuple[str, str, str, Severity, tuple[str, ...]], ...] = (
    ("/.env", "URL-EXP-001", "Exposed .env File", Severity.CRITICAL, ("=", "DB_", "API_", "SECRET", "KEY")),
    ("/.git/HEAD", "URL-EXP-002", "Exposed .git Repository", Severity.CRITICAL, ("ref: refs/",)),
    ("/.git/config", "URL-EXP-003", "Exposed .git/config", Severity.CRITICAL, ("[core]", "[remote")),
    ("/swagger.json", "URL-EXP-004", "Public Swagger/OpenAPI Spec", Severity.LOW, ("swagger", "openapi", "paths")),
    ("/openapi.json", "URL-EXP-005", "Public OpenAPI Spec", Severity.LOW, ("openapi", "paths")),
    ("/actuator/env", "URL-EXP-006", "Exposed Spring Actuator /env", Severity.CRITICAL, ("propertySources", "activeProfiles")),
    ("/phpinfo.php", "URL-EXP-007", "Exposed phpinfo() Diagnostics", Severity.HIGH, ("PHP Version", "phpinfo()")),
    ("/server-status", "URL-EXP-008", "Exposed Apache Server Status", Severity.MEDIUM, ("Apache Server Status", "Total accesses")),
)

_SCRIPT_SRC_RE = re.compile(r"<script[^>]+src=['\"]([^'\"]+)['\"]", re.IGNORECASE)
_SOURCEMAP_COMMENT_RE = re.compile(r"//[#@]\s*sourceMappingURL=([^\s]+)")


async def probe_sensitive_paths(
    client: httpx.AsyncClient,
    base_url: str,
) -> list[Finding]:
    """Safely check common accidentally exposed files/endpoints."""
    findings: list[Finding] = []
    for path, rule_id, title, severity, markers in SENSITIVE_ENDPOINTS:
        target = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
        try:
            resp = await client.get(target, follow_redirects=False)
        except httpx.HTTPError:
            continue
        if resp.status_code != 200:
            continue
        body = resp.text[:4096]
        # Avoid false positives from custom 200 HTML error/SPA fallback pages
        if "<html" in body.lower() and path not in ("/phpinfo.php", "/server-status"):
            continue
        if any(m in body for m in markers):
            findings.append(
                Finding(
                    rule_id=rule_id,
                    title=title,
                    severity=severity,
                    category=FindingCategory.URL_EXPOSURE,
                    target=target,
                    description=f"Sensitive endpoint `{path}` returned HTTP 200 with expected markers.",
                    remediation=f"Block public access to `{path}` at the web server/CDN and rotate any exposed secrets.",
                    confidence=0.95,
                )
            )
    return findings


async def extract_and_scan_js(
    client: httpx.AsyncClient,
    base_url: str,
    html: str,
    policy: AuditPolicy,
) -> list[Finding]:
    """Scan inline HTML and referenced JavaScript bundles for hardcoded secrets."""
    findings = scan_text(html, base_url, policy)
    for f in findings:
        f.category = FindingCategory.URL_EXPOSURE

    script_urls: list[str] = []
    for match in _SCRIPT_SRC_RE.finditer(html):
        src = match.group(1).strip()
        if not src or src.startswith("data:"):
            continue
        full = urljoin(base_url, src)
        if full not in script_urls:
            script_urls.append(full)
        if len(script_urls) >= policy.url_scanner.max_js_files:
            break

    for js_url in script_urls:
        if policy.url_scanner.request_delay_ms > 0:
            await asyncio.sleep(policy.url_scanner.request_delay_ms / 1000.0)
        try:
            resp = await client.get(js_url, follow_redirects=True)
        except httpx.HTTPError:
            continue
        if resp.status_code == 200 and resp.text:
            js_findings = scan_text(resp.text, js_url, policy)
            for f in js_findings:
                f.category = FindingCategory.URL_EXPOSURE
            findings.extend(js_findings)

            # Check for exposed production JavaScript source maps (.js.map)
            map_match = _SOURCEMAP_COMMENT_RE.search(resp.text)
            map_url = urljoin(js_url, map_match.group(1)) if map_match else f"{js_url}.map"
            if not map_url.startswith("data:"):
                try:
                    map_resp = await client.get(map_url, follow_redirects=False)
                    if map_resp.status_code == 200 and '"mappings"' in map_resp.text[:2048]:
                        findings.append(
                            Finding(
                                rule_id="URL-MAP-001",
                                title="Exposed Production JavaScript Source Map",
                                severity=Severity.MEDIUM,
                                category=FindingCategory.URL_EXPOSURE,
                                target=map_url,
                                description="Publicly accessible `.js.map` exposes original frontend source code.",
                                remediation="Disable source map publishing on public production servers or restrict access.",
                            )
                        )
                        try:
                            map_data = json.loads(map_resp.text)
                            for src_content in map_data.get("sourcesContent", []) or []:
                                if isinstance(src_content, str):
                                    map_findings = scan_text(src_content, map_url, policy)
                                    for mf in map_findings:
                                        mf.category = FindingCategory.URL_EXPOSURE
                                    findings.extend(map_findings)
                        except json.JSONDecodeError:
                            pass
                except httpx.HTTPError:
                    pass

    return findings
