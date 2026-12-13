"""Tests for URL exposure, TLS/headers, and JS bundle secret detection."""

import asyncio
import httpx

from auditbot.policy import AuditPolicy
from auditbot.url_scanner.runner import scan_url_async


def test_url_scanner_detects_env_git_headers_and_js_secret() -> None:
    fake_gcp = "AIza" + "SyDaGmWKa4JsXZ-HjGw7ISLn_3namBGew1x"

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/":
            return httpx.Response(
                200,
                headers={
                    "Server": "nginx/1.24",
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Credentials": "true",
                    "Set-Cookie": "session_id=abc123",
                },
                text='<html><script src="/static/app.js"></script></html>',
            )
        if path == "/static/app.js":
            return httpx.Response(
                200,
                text=f'window.FIREBASE_KEY = "{fake_gcp}";\n//# sourceMappingURL=app.js.map',
            )
        if path == "/static/app.js.map":
            fake_gl = "glpat-" + "AbCdEf12345678901234"
            return httpx.Response(
                200,
                json={"version": 3, "mappings": "AAAA", "sourcesContent": [f'const s = "{fake_gl}";']},
            )
        if path == "/.env":
            return httpx.Response(200, text="DB_PASSWORD=supersecret\nAPI_KEY=12345\n")
        if path == "/.git/HEAD":
            return httpx.Response(200, text="ref: refs/heads/main\n")
        if request.url.host == "cloudflare-dns.com":
            qname = request.url.params.get("name", "")
            if qname.startswith("_dmarc."):
                return httpx.Response(200, json={"Answer": [{"type": 16, "data": '"v=DMARC1; p=none;"'}]})
            return httpx.Response(200, json={"Answer": []})
        return httpx.Response(404, text="Not Found")

    transport = httpx.MockTransport(handler)

    async def _run():
        async with httpx.AsyncClient(transport=transport) as client:
            return await scan_url_async(
                "https://example.test",
                AuditPolicy(),
                client=client,
                check_tls_socket=False,
                scan_ports=False,
            )

    result = asyncio.run(_run())
    rule_ids = {f.rule_id for f in result.findings}
    assert "URL-EXP-001" in rule_ids  # /.env
    assert "URL-EXP-002" in rule_ids  # /.git/HEAD
    assert "HDR-CORS-001" in rule_ids
    assert "HDR-CSP-001" in rule_ids
    assert "HDR-REFPOL-001" in rule_ids
    assert "HDR-COOKIE-001" in rule_ids
    assert "HDR-COOKIE-002" in rule_ids
    assert "HDR-COOKIE-003" in rule_ids
    assert "URL-MAP-001" in rule_ids
    assert "DNS-SPF-001" in rule_ids
    assert "DNS-DMARC-002" in rule_ids
    assert "SEC-GITLAB-001" in rule_ids
    assert "SEC-GCP-001" in rule_ids  # leaked key in /static/app.js
