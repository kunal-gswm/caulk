"""Comprehensive tests for Caulk Web Security Inspector (Phases 1-3, 5-8)."""

from __future__ import annotations

import http.server
import json
import socket
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from caulk.cli import EXIT_FINDINGS_BREACH_THRESHOLD, EXIT_SUCCESS_CLEAN, EXIT_USAGE_ERROR, app
from caulk.models import FindingCategory, Severity
from caulk.web.browser_checks import inspect_cookies, inspect_mixed_content
from caulk.web.http_tls import TLSInspectionResult, evaluate_tls_findings
from caulk.web.safety import (
    HttpFetchResult,
    ParsedTarget,
    SafeHttpClient,
    UnsafeTargetError,
    authorize_target_url,
    resolve_and_validate_host,
)
from caulk.web.scanner import WebScanConfig, WebSecurityScanner

runner = CliRunner()


class _FixtureWebHandler(http.server.BaseHTTPRequestHandler):
    """Configurable local HTTP test server for vulnerable and safe fixtures."""

    mode: str = "vulnerable"

    def log_message(self, format: str, *args: Any) -> None:
        return

    def version_string(self) -> str:
        if self.mode == "safe":
            return "web"
        return super().version_string()

    def do_HEAD(self) -> None:
        self._handle(send_body=False)

    def do_GET(self) -> None:
        self._handle(send_body=True)

    def _handle(self, *, send_body: bool) -> None:
        if self.mode == "safe":
            self._serve_safe(send_body=send_body)
        else:
            self._serve_vulnerable(send_body=send_body)

    def _serve_safe(self, *, send_body: bool) -> None:
        if self.path == "/.well-known/security.txt":
            body = b"Contact: mailto:security@example.com\nExpires: 2028-01-01T00:00:00Z\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            if send_body:
                self.wfile.write(body)
            return

        if self.path in ("/", "/about"):
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; object-src 'none'; frame-ancestors 'none'",
            )
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Permissions-Policy", "geolocation=()")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.send_header(
                "Set-Cookie", "sid=safe_secret_value_123; Secure; HttpOnly; SameSite=Strict"
            )
            self.end_headers()
            if send_body:
                self.wfile.write(b"<html><body><a href='/about'>About</a></body></html>")
            return

        self.send_response(404)
        self.send_header("Content-Type", "text/plain")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()

    def _serve_vulnerable(self, *, send_body: bool) -> None:
        if self.path == "/redirect-to-meta":
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()
            return

        if self.path == "/.env":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            if send_body:
                self.wfile.write(
                    b"DB_PASSWORD=SuperSecretEnvPassword99!\nAPI_KEY=ghp_1234567890abcdef\n"
                )
            return

        if self.path == "/.git/HEAD":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            if send_body:
                self.wfile.write(b"ref: refs/heads/main\n")
            return

        if self.path == "/robots.txt":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            if send_body:
                self.wfile.write(b"User-agent: *\nDisallow: /admin\nDisallow: /backup\n")
            return

        if self.path == "/dir/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            if send_body:
                self.wfile.write(
                    b"<html><head><title>Index of /dir/</title></head><body><h1>Index of /dir/</h1></body></html>"
                )
            return

        if self.path == "/app.js.map":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            if send_body:
                self.wfile.write(b'{"version": 3, "sources": ["src/app.ts"], "mappings": "AAAA"}')
            return

        if self.path == "/page2":
            self.send_response(500)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            if send_body:
                self.wfile.write(b"Traceback (most recent call last): internal error")
            return

        # Default "/"
        origin = self.headers.get("Origin")
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Server", "Apache/2.4.49 (Ubuntu)")
        self.send_header("X-Powered-By", "PHP/8.1.2")
        self.send_header("Set-Cookie", "session_id=SecretCookieTokenXYZ999; Path=/")
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.end_headers()
        if send_body:
            self.wfile.write(
                b"<html><body>"
                b"<script src='/app.js'></script>"
                b"<a href='/dir/'>Dir</a>"
                b"<a href='/page2'>Page 2</a>"
                b"<a href='https://external.example.org/out'>External</a>"
                b"</body></html>"
            )


@pytest.fixture()
def local_web_server():
    class _Handler(_FixtureWebHandler):
        mode = "vulnerable"

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, _Handler
    finally:
        server.shutdown()
        server.server_close()


def test_ssrf_and_target_authorization_blocks() -> None:
    blocked_urls = [
        "http://127.0.0.1:8080/",
        "http://10.0.0.5/admin",
        "http://192.168.1.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://localhost/admin",
        "http://metadata.google.internal/computeMetadata/v1/",
        "file:///etc/passwd",
        "http://user:pass@example.com/",
    ]
    for url in blocked_urls:
        with pytest.raises(UnsafeTargetError):
            authorize_target_url(url, allow_private_targets=False)

    # Metadata IP remains blocked even when private targets are enabled for local testing
    with pytest.raises(UnsafeTargetError):
        authorize_target_url("http://169.254.169.254/latest/meta-data/", allow_private_targets=True)


def test_dns_rebinding_mixed_ip_answer_blocked() -> None:
    def mixed_resolver(host: str, port: int) -> list[tuple[Any, Any, Any, Any, tuple[Any, ...]]]:
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port)),
        ]

    with pytest.raises(UnsafeTargetError, match="non-public IP"):
        resolve_and_validate_host("rebind.example", 80, resolver=mixed_resolver)


def test_redirect_to_private_metadata_ip_blocked(local_web_server: Any) -> None:
    server, handler_cls = local_web_server
    handler_cls.mode = "vulnerable"
    port = server.server_address[1]

    # Simulate a public domain that resolves to 127.0.0.1 for local test server,
    # while checking that redirect to 169.254.169.254 is blocked even with allow_private_targets=True.
    client = SafeHttpClient(allow_private_targets=True, rate_limit=0.0)
    with pytest.raises(UnsafeTargetError, match="metadata"):
        client.fetch(f"http://127.0.0.1:{port}/redirect-to-meta")


def test_vulnerable_local_website_detections_and_redaction(local_web_server: Any) -> None:
    server, handler_cls = local_web_server
    handler_cls.mode = "vulnerable"
    port = server.server_address[1]

    scanner = WebSecurityScanner(
        config=WebScanConfig(max_pages=10, max_depth=2, rate_limit=0.0, allow_private_targets=True)
    )
    result = scanner.scan(f"http://127.0.0.1:{port}/")

    rule_ids = {f.rule_id for f in result.findings}
    assert "WEB001" in rule_ids  # HTTP instead of HTTPS
    assert "WEB007" in rule_ids  # Missing CSP
    assert "WEB008" in rule_ids  # Missing XFO
    assert "WEB009" in rule_ids  # Missing X-Content-Type-Options
    assert "WEB010" in rule_ids  # Missing Referrer-Policy
    assert "WEB013" in rule_ids  # Server / X-Powered-By disclosure
    assert "WEB014" in rule_ids  # 500 error with traceback on /page2
    assert "WEB015" in rule_ids  # Insecure cookie
    assert "WEB017" in rule_ids  # Reflected Origin + Credentials CORS
    assert "WEB018" in rule_ids  # Directory listing /dir/
    assert "WEB019" in rule_ids  # Exposed /.env and /.git/HEAD
    assert "WEB020" in rule_ids  # Missing security.txt
    assert "WEB021" in rule_ids  # Sensitive robots.txt
    assert "WEB022" in rule_ids  # Public /app.js.map

    # Ensure raw secrets & cookie values never leak into reports
    json_output = result.to_json()
    assert "SecretCookieTokenXYZ999" not in json_output
    assert "SuperSecretEnvPassword99!" not in json_output
    assert "ghp_1234567890abcdef" not in json_output
    assert all(f.category == FindingCategory.WEB for f in result.findings)


def test_safe_local_website_minimal_findings(local_web_server: Any) -> None:
    server, handler_cls = local_web_server
    handler_cls.mode = "safe"
    port = server.server_address[1]

    scanner = WebSecurityScanner(
        config=WebScanConfig(max_pages=10, max_depth=2, rate_limit=0.0, allow_private_targets=True)
    )
    result = scanner.scan(f"http://127.0.0.1:{port}/")

    rule_ids = {f.rule_id for f in result.findings}
    # On local plain HTTP server, only WEB001 (HTTP) and WEB015 (Secure cookie on HTTP) may appear,
    # while all security header, CORS, dir listing, exposed file, and security.txt checks pass.
    assert "WEB007" not in rule_ids
    assert "WEB008" not in rule_ids
    assert "WEB009" not in rule_ids
    assert "WEB010" not in rule_ids
    assert "WEB011" not in rule_ids
    assert "WEB012" not in rule_ids
    assert "WEB013" not in rule_ids
    assert "WEB017" not in rule_ids
    assert "WEB018" not in rule_ids
    assert "WEB019" not in rule_ids
    assert "WEB020" not in rule_ids
    assert "WEB022" not in rule_ids
    assert result.summary.scan_mode == "web"
    assert result.summary.is_complete is True


def test_crawl_limits_and_rate_limiting(local_web_server: Any) -> None:
    server, handler_cls = local_web_server
    handler_cls.mode = "vulnerable"
    port = server.server_address[1]

    t0 = time.monotonic()
    scanner = WebSecurityScanner(
        config=WebScanConfig(max_pages=1, max_depth=0, rate_limit=10.0, allow_private_targets=True)
    )
    result = scanner.scan(f"http://127.0.0.1:{port}/")
    elapsed = time.monotonic() - t0

    assert result.summary.scan_scope["pages_inspected"] == 1
    assert result.summary.scan_scope["max_pages"] == 1
    assert result.summary.scan_scope["max_depth"] == 0
    assert elapsed >= 0.3  # multiple auxiliary probes obey 10 req/s (0.1s/req)


def test_tls_evaluation_and_mixed_content_and_cookies() -> None:
    target = ParsedTarget(
        url="https://example.com/",
        scheme="https",
        hostname="example.com",
        port=443,
        path_and_query="/",
    )
    tls_res = TLSInspectionResult(
        protocol_version="TLSv1.1",
        cert_verified=False,
        verification_error="certificate has expired",
        not_after=datetime.now(UTC) - timedelta(days=5),
        legacy_protocols_accepted=["TLSv1", "TLSv1.1"],
    )
    tls_findings = evaluate_tls_findings(target, tls_res)
    assert any(f.rule_id == "WEB004" and f.severity == Severity.CRITICAL for f in tls_findings)
    assert any(f.rule_id == "WEB005" and f.severity == Severity.HIGH for f in tls_findings)

    https_resp = HttpFetchResult(
        requested_url="https://example.com/",
        final_url="https://example.com/",
        status_code=200,
        headers=[
            ("Content-Type", "text/html"),
            ("Set-Cookie", "auth=TopSecretAuth999; SameSite=None"),
        ],
        body=b"<html><script src='http://cdn.example.com/a.js'></script><img src='http://cdn.example.com/a.png'></html>",
        content_type="text/html",
    )
    cookie_findings = inspect_cookies(https_resp)
    assert len(cookie_findings) == 1
    assert "TopSecretAuth999" not in cookie_findings[0].evidence
    assert "auth=[REDACTED]" in cookie_findings[0].evidence

    mixed_findings = inspect_mixed_content(https_resp)
    assert len(mixed_findings) == 2
    assert {f.severity for f in mixed_findings} == {Severity.HIGH, Severity.MEDIUM}


def test_cli_web_scan_blocks_ssrf_and_supports_sarif(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    # SSRF CLI test
    res_ssrf = runner.invoke(app, ["web", "scan", "http://169.254.169.254/latest/meta-data/"])
    assert res_ssrf.exit_code == EXIT_USAGE_ERROR
    assert "Blocked Unsafe Target" in res_ssrf.output

    # Mock WebSecurityScanner.scan for CLI JSON & SARIF output formatting test
    def _fake_scan(self: WebSecurityScanner, target_url: str) -> Any:
        from caulk.models import Confidence, Finding, FindingStatus, ScanResult, ScanSummary

        return ScanResult(
            caulk_version="0.5.0",
            target_path=target_url,
            findings=[
                Finding(
                    rule_id="WEB006",
                    title="Missing HSTS",
                    description="Missing HSTS header.",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    category=FindingCategory.WEB,
                    file_path=target_url,
                    line_number=None,
                    evidence="Missing Strict-Transport-Security",
                    impact="SSL stripping risk.",
                    remediation="Enable HSTS.",
                    status=FindingStatus.VERIFIED,
                    classification="configuration_weakness",
                )
            ],
            summary=ScanSummary(scan_mode="web", total_findings=1, is_complete=True),
        )

    monkeypatch.setattr(WebSecurityScanner, "scan", _fake_scan)
    sarif_out = tmp_path / "web.sarif"
    res_sarif = runner.invoke(
        app,
        [
            "web",
            "scan",
            "https://example.com",
            "--format",
            "sarif",
            "--output",
            str(sarif_out),
            "--severity-threshold",
            "HIGH",
        ],
    )
    assert res_sarif.exit_code == EXIT_SUCCESS_CLEAN
    sarif_data = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif_data["version"] == "2.1.0"
    assert sarif_data["runs"][0]["results"][0]["ruleId"] == "WEB006"

    res_fail = runner.invoke(
        app,
        ["web", "scan", "https://example.com", "--severity-threshold", "MEDIUM"],
    )
    assert res_fail.exit_code == EXIT_FINDINGS_BREACH_THRESHOLD
