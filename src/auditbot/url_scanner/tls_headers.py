"""TLS certificate inspection and HTTP security header analysis."""

from __future__ import annotations

import ssl
import socket
from datetime import datetime, timezone
from urllib.parse import urlparse

import httpx

from auditbot.models import Finding, FindingCategory, Severity

REQUIRED_HEADERS: dict[str, tuple[str, Severity, str]] = {
    "strict-transport-security": (
        "HDR-HSTS-001",
        Severity.MEDIUM,
        "Add `Strict-Transport-Security: max-age=31536000; includeSubDomains`.",
    ),
    "content-security-policy": (
        "HDR-CSP-001",
        Severity.MEDIUM,
        "Define a restrictive `Content-Security-Policy` header to mitigate XSS.",
    ),
    "x-content-type-options": (
        "HDR-XCTO-001",
        Severity.LOW,
        "Set `X-Content-Type-Options: nosniff`.",
    ),
    "x-frame-options": (
        "HDR-XFO-001",
        Severity.LOW,
        "Set `X-Frame-Options: DENY` or `SAMEORIGIN` (or use CSP `frame-ancestors`).",
    ),
    "referrer-policy": (
        "HDR-REFPOL-001",
        Severity.LOW,
        "Set `Referrer-Policy: strict-origin-when-cross-origin` or `no-referrer`.",
    ),
}


def check_tls_certificate(hostname: str, port: int = 443, timeout: float = 5.0) -> list[Finding]:
    """Inspect TLS protocol version and certificate expiration for an HTTPS host."""
    findings: list[Finding] = []
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                proto = ssock.version() or "unknown"
                if proto in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
                    findings.append(
                        Finding(
                            rule_id="TLS-PROTO-001",
                            title=f"Deprecated TLS Protocol ({proto})",
                            severity=Severity.HIGH,
                            category=FindingCategory.TLS_HEADER,
                            target=f"{hostname}:{port}",
                            description=f"Server negotiated {proto}, which is deprecated and insecure.",
                            remediation="Disable TLS < 1.2 and prefer TLS 1.3.",
                        )
                    )
                cert = ssock.getpeercert()
                if cert and "notAfter" in cert:
                    expires = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(
                        tzinfo=timezone.utc
                    )
                    days_left = (expires - datetime.now(timezone.utc)).days
                    if days_left < 0:
                        findings.append(
                            Finding(
                                rule_id="TLS-CERT-001",
                                title="Expired TLS Certificate",
                                severity=Severity.CRITICAL,
                                category=FindingCategory.TLS_HEADER,
                                target=f"{hostname}:{port}",
                                description=f"Certificate expired {-days_left} day(s) ago.",
                                remediation="Renew and deploy a valid TLS certificate immediately.",
                            )
                        )
                    elif days_left <= 14:
                        findings.append(
                            Finding(
                                rule_id="TLS-CERT-002",
                                title="TLS Certificate Expiring Soon",
                                severity=Severity.MEDIUM,
                                category=FindingCategory.TLS_HEADER,
                                target=f"{hostname}:{port}",
                                description=f"Certificate expires in {days_left} day(s).",
                                remediation="Automate certificate renewal (e.g., ACME/Let's Encrypt).",
                            )
                        )
    except ssl.SSLCertVerificationError as exc:
        findings.append(
            Finding(
                rule_id="TLS-CERT-003",
                title="Invalid or Untrusted TLS Certificate",
                severity=Severity.HIGH,
                category=FindingCategory.TLS_HEADER,
                target=f"{hostname}:{port}",
                description=f"TLS verification failed: {exc.verify_message}",
                remediation="Install a valid certificate chain signed by a trusted CA.",
            )
        )
    except OSError:
        # Host may not have 443 open; handled by port/HTTP checks
        pass
    return findings


def analyze_security_headers(url: str, headers: httpx.Headers) -> list[Finding]:
    """Check HTTP response headers for missing protections or risky disclosures."""
    findings: list[Finding] = []
    parsed = urlparse(url)
    lower_headers = {k.lower(): v for k, v in headers.items()}

    if parsed.scheme == "http":
        findings.append(
            Finding(
                rule_id="TLS-HTTP-001",
                title="Cleartext HTTP Endpoint",
                severity=Severity.HIGH,
                category=FindingCategory.TLS_HEADER,
                target=url,
                description="Target served over unencrypted HTTP.",
                remediation="Enforce HTTPS and redirect all HTTP traffic to HTTPS.",
            )
        )

    for header_name, (rule_id, severity, remediation) in REQUIRED_HEADERS.items():
        if header_name not in lower_headers:
            findings.append(
                Finding(
                    rule_id=rule_id,
                    title=f"Missing Security Header: {header_name}",
                    severity=severity,
                    category=FindingCategory.TLS_HEADER,
                    target=url,
                    description=f"Response is missing `{header_name}`.",
                    remediation=remediation,
                )
            )

    acao = lower_headers.get("access-control-allow-origin", "")
    acac = lower_headers.get("access-control-allow-credentials", "").lower()
    if acao.strip() == "*" and acac == "true":
        findings.append(
            Finding(
                rule_id="HDR-CORS-001",
                title="Dangerous CORS Wildcard with Credentials",
                severity=Severity.HIGH,
                category=FindingCategory.TLS_HEADER,
                target=url,
                description="CORS allows any origin (`*`) with `Access-Control-Allow-Credentials: true`.",
                remediation="Restrict `Access-Control-Allow-Origin` to explicit trusted origins.",
            )
        )

    for leak_hdr in ("server", "x-powered-by"):
        if leak_hdr in lower_headers:
            findings.append(
                Finding(
                    rule_id="HDR-INFO-001",
                    title=f"Technology Disclosure via `{leak_hdr}` Header",
                    severity=Severity.INFO,
                    category=FindingCategory.TLS_HEADER,
                    target=url,
                    snippet=f"{leak_hdr}: {lower_headers[leak_hdr]}",
                    description="Server banner reveals backend stack/version.",
                    remediation=f"Strip or obfuscate the `{leak_hdr}` response header.",
                )
            )

    # Cookie security flags
    set_cookies = headers.get_list("set-cookie") if hasattr(headers, "get_list") else []
    for raw_cookie in set_cookies:
        cookie_name = raw_cookie.split("=", 1)[0].strip()
        lower_cookie = raw_cookie.lower()
        if "httponly" not in lower_cookie:
            findings.append(
                Finding(
                    rule_id="HDR-COOKIE-001",
                    title=f"Cookie Missing `HttpOnly` Flag: {cookie_name}",
                    severity=Severity.MEDIUM,
                    category=FindingCategory.TLS_HEADER,
                    target=url,
                    snippet=cookie_name,
                    description=f"Cookie '{cookie_name}' is accessible to client-side JavaScript.",
                    remediation="Add the `HttpOnly` attribute to sensitive/session cookies.",
                )
            )
        if parsed.scheme == "https" and "secure" not in lower_cookie:
            findings.append(
                Finding(
                    rule_id="HDR-COOKIE-002",
                    title=f"Cookie Missing `Secure` Flag: {cookie_name}",
                    severity=Severity.MEDIUM,
                    category=FindingCategory.TLS_HEADER,
                    target=url,
                    snippet=cookie_name,
                    description=f"Cookie '{cookie_name}' may be transmitted over unencrypted HTTP.",
                    remediation="Add the `Secure` attribute to all cookies on HTTPS sites.",
                )
            )
        if "samesite" not in lower_cookie:
            findings.append(
                Finding(
                    rule_id="HDR-COOKIE-003",
                    title=f"Cookie Missing `SameSite` Attribute: {cookie_name}",
                    severity=Severity.LOW,
                    category=FindingCategory.TLS_HEADER,
                    target=url,
                    snippet=cookie_name,
                    description=f"Cookie '{cookie_name}' lacks `SameSite=Lax` or `Strict` CSRF protection.",
                    remediation="Set `SameSite=Lax` or `SameSite=Strict` on cookies.",
                )
            )

    return findings
