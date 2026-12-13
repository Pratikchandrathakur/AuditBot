"""Async DNS & email authentication checks (SPF and DMARC) via DNS-over-HTTPS."""

from __future__ import annotations

import httpx

from auditbot.models import Finding, FindingCategory, Severity

DOH_ENDPOINT = "https://cloudflare-dns.com/dns-query"


async def _query_txt(client: httpx.AsyncClient, name: str) -> list[str] | None:
    try:
        resp = await client.get(
            DOH_ENDPOINT,
            params={"name": name, "type": "TXT"},
            headers={"Accept": "application/dns-json"},
        )
    except httpx.HTTPError:
        return None
    if resp.status_code != 200:
        return None
    try:
        data = resp.json()
    except ValueError:
        return None
    answers = data.get("Answer") or []
    return [str(ans.get("data", "")).strip('"') for ans in answers if ans.get("type") == 16]


async def check_dns_email_security(
    client: httpx.AsyncClient, hostname: str
) -> list[Finding]:
    """Check domain TXT records for SPF and DMARC protections."""
    if not hostname or hostname in ("localhost", "127.0.0.1"):
        return []

    findings: list[Finding] = []
    txt_records = await _query_txt(client, hostname)
    if txt_records is not None:
        has_spf = any("v=spf1" in r.lower() for r in txt_records)
        if not has_spf:
            findings.append(
                Finding(
                    rule_id="DNS-SPF-001",
                    title="Missing SPF Record",
                    severity=Severity.LOW,
                    category=FindingCategory.TLS_HEADER,
                    target=hostname,
                    description=f"No `v=spf1` TXT record found for {hostname}.",
                    remediation="Publish an SPF TXT record to restrict authorized mail senders.",
                )
            )

    dmarc_records = await _query_txt(client, f"_dmarc.{hostname}")
    if dmarc_records is not None:
        dmarc = next((r for r in dmarc_records if "v=dmarc1" in r.lower()), None)
        if dmarc is None:
            findings.append(
                Finding(
                    rule_id="DNS-DMARC-001",
                    title="Missing DMARC Record",
                    severity=Severity.MEDIUM,
                    category=FindingCategory.TLS_HEADER,
                    target=f"_dmarc.{hostname}",
                    description=f"No DMARC policy found at `_dmarc.{hostname}`, increasing email spoofing risk.",
                    remediation="Publish a DMARC TXT record (`v=DMARC1; p=quarantine; ...`).",
                )
            )
        elif "p=none" in dmarc.lower():
            findings.append(
                Finding(
                    rule_id="DNS-DMARC-002",
                    title="Permissive DMARC Policy (`p=none`)",
                    severity=Severity.LOW,
                    category=FindingCategory.TLS_HEADER,
                    target=f"_dmarc.{hostname}",
                    snippet=dmarc[:60],
                    description="DMARC is in monitor-only mode (`p=none`) and does not reject spoofed mail.",
                    remediation="Upgrade DMARC policy to `p=quarantine` or `p=reject`.",
                )
            )

    return findings
