"""Orchestrator for URL-first security scanning."""

from __future__ import annotations

import asyncio
import time
from urllib.parse import urlparse

import httpx

from auditbot.models import Finding, ScanResult
from auditbot.policy import AuditPolicy
from auditbot.url_scanner.dns_checks import check_dns_email_security
from auditbot.url_scanner.exposure import extract_and_scan_js, probe_sensitive_paths
from auditbot.url_scanner.ports import scan_ports_async
from auditbot.url_scanner.tls_headers import analyze_security_headers, check_tls_certificate


def normalize_url(raw_url: str) -> str:
    url = raw_url.strip()
    if not url.startswith(("http://", "https://")):
        url = f"https://{url}"
    return url


async def scan_url_async(
    raw_url: str,
    policy: AuditPolicy | None = None,
    *,
    client: httpx.AsyncClient | None = None,
    check_tls_socket: bool = True,
    scan_ports: bool | None = None,
    check_dns: bool = True,
) -> ScanResult:
    """Run full passive + safe-exposure URL audit on a target domain or URL."""
    start = time.perf_counter()
    policy = policy or AuditPolicy.load()
    url = normalize_url(raw_url)
    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    do_ports = policy.url_scanner.scan_ports if scan_ports is None else scan_ports

    findings: list[Finding] = []
    owns_client = client is None
    if client is None:
        client = httpx.AsyncClient(
            timeout=policy.url_scanner.timeout_seconds,
            headers={"User-Agent": "AuditBot/1.0 (Security Auditor)"},
            follow_redirects=True,
        )

    try:
        try:
            resp = await client.get(url)
            findings.extend(analyze_security_headers(str(resp.url), resp.headers))
            findings.extend(await extract_and_scan_js(client, str(resp.url), resp.text, policy))
        except httpx.HTTPError as exc:
            return ScanResult(
                scan_type="url",
                target=url,
                duration_ms=round((time.perf_counter() - start) * 1000, 2),
                metadata={"error": str(exc)},
            )

        findings.extend(await probe_sensitive_paths(client, url))
        if check_dns and hostname:
            findings.extend(await check_dns_email_security(client, hostname))
    finally:
        if owns_client:
            await client.aclose()

    if check_tls_socket and parsed.scheme == "https" and hostname:
        port = parsed.port or 443
        findings.extend(check_tls_certificate(hostname, port=port, timeout=policy.url_scanner.timeout_seconds))

    if do_ports and hostname:
        findings.extend(await scan_ports_async(hostname, policy.url_scanner.ports))

    return ScanResult(
        scan_type="url",
        target=url,
        duration_ms=round((time.perf_counter() - start) * 1000, 2),
        findings=findings,
        scanned_items=1,
    )


def scan_url(
    raw_url: str,
    policy: AuditPolicy | None = None,
    *,
    scan_ports: bool | None = None,
) -> ScanResult:
    """Synchronous wrapper around `scan_url_async`."""
    return asyncio.run(scan_url_async(raw_url, policy, scan_ports=scan_ports))
