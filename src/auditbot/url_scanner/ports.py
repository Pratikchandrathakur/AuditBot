"""Async TCP port scanner (production upgrade of legacy scanners/port_scanner.py)."""

from __future__ import annotations

import asyncio
import socket

from auditbot.models import Finding, FindingCategory, Severity

RISKY_PORTS: dict[int, tuple[str, Severity]] = {
    21: ("FTP (Cleartext)", Severity.MEDIUM),
    22: ("SSH", Severity.INFO),
    23: ("Telnet (Cleartext)", Severity.HIGH),
    3306: ("MySQL Database", Severity.HIGH),
    5432: ("PostgreSQL Database", Severity.HIGH),
    6379: ("Redis Cache", Severity.HIGH),
    9200: ("Elasticsearch", Severity.HIGH),
    27017: ("MongoDB Database", Severity.HIGH),
}


async def _check_port(
    host: str, port: int, timeout: float, sem: asyncio.Semaphore
) -> int | None:
    async with sem:
        try:
            conn = asyncio.open_connection(host, port)
            _, writer = await asyncio.wait_for(conn, timeout=timeout)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return port
        except (OSError, asyncio.TimeoutError):
            return None


async def scan_ports_async(
    hostname: str,
    ports: list[int],
    *,
    timeout: float = 1.5,
    concurrency: int = 32,
) -> list[Finding]:
    """Scan TCP ports concurrently and flag exposed services."""
    try:
        ip = socket.gethostbyname(hostname)
    except OSError:
        return []

    sem = asyncio.Semaphore(concurrency)
    results = await asyncio.gather(*(_check_port(ip, p, timeout, sem) for p in ports))
    findings: list[Finding] = []
    for port in sorted(p for p in results if p is not None):
        label, severity = RISKY_PORTS.get(port, (f"TCP Port {port}", Severity.LOW))
        findings.append(
            Finding(
                rule_id=f"PORT-{port}",
                title=f"Open Port Detected: {port} ({label})",
                severity=severity,
                category=FindingCategory.OPEN_PORT,
                target=f"{hostname}:{port}",
                description=f"Port {port} ({label}) is reachable on {ip}.",
                remediation="Close unnecessary ports at the firewall/security group and restrict DB/admin ports to private networks.",
            )
        )
    return findings
