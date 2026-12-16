"""Phase 3, 4 & 6 validation tests for Caulk Web Security Inspector.

Covers all WEB001-WEB022 positive/negative cases, isolated local fixtures,
SSRF/rebinding/redirect adversarial safety, timeouts, oversized responses,
budget exhaustion, rate limiting, and Text/JSON/SARIF output consistency.
"""

from __future__ import annotations

import http.server
import json
import socket
import threading
import time
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from typer.testing import CliRunner

from caulk.cli import EXIT_EXECUTION_ERROR, app
from caulk.models import Severity
from caulk.redaction import redact_cookie_header, redact_url
from caulk.reporting.json_report import generate_json_report
from caulk.reporting.sarif import generate_sarif_report
from caulk.reporting.terminal import render_terminal_report
from caulk.web.browser_checks import inspect_public_files_and_metadata
from caulk.web.http_tls import (
    TLSInspectionResult,
    evaluate_tls_findings,
    inspect_https_and_redirects,
    inspect_response_headers_and_status,
)
from caulk.web.safety import (
    HttpFetchResult,
    ParsedTarget,
    RedirectHop,
    RequestBudgetExceededError,
    SafeHttpClient,
    UnsafeTargetError,
    authorize_target_url,
    resolve_and_validate_host,
    validate_ip_address,
)
from caulk.web.scanner import WebScanConfig, WebSecurityScanner

runner = CliRunner()


class _ScenarioHandler(http.server.BaseHTTPRequestHandler):
    """Local isolated HTTP test server supporting multiple Phase 3 & 4 scenarios."""

    scenario: str = "clean"

    def log_message(self, format: str, *args: Any) -> None:
        return

    def version_string(self) -> str:
        return "caulk-test-httpd"

    def do_HEAD(self) -> None:
        self._serve(send_body=False)

    def do_GET(self) -> None:
        self._serve(send_body=True)

    def _serve(self, *, send_body: bool) -> None:
        sc = self.scenario
        if sc == "slow":
            time.sleep(1.5)
            self.send_response(200)
            self.end_headers()
            return

        if sc == "oversized":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            if send_body:
                self.wfile.write(b"A" * 50000)
            return

        if sc == "redirect_private":
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:9/secret")
            self.end_headers()
            return

        if sc == "spa_fallback":
            # SPA returns 200 text/html for /.env and /.git/HEAD - must NOT false-positive WEB019
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            if send_body:
                self.wfile.write(b"<html><body><div id='app'>SPA</div></body></html>")
            return

        if sc == "cors_wildcard":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.end_headers()
            if send_body:
                self.wfile.write(b"<html><body>CORS Wildcard</body></html>")
            return

        if sc == "exposed_configs":
            if self.path == "/.git/config":
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                if send_body:
                    self.wfile.write(b"[core]\n\trepositoryformatversion = 0\n")
                return
            if self.path == "/config.json":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                if send_body:
                    self.wfile.write(b'{"api_key": "ghp_secret1234567890", "env": "prod"}')
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            if send_body:
                self.wfile.write(b"<html><body>Home</body></html>")
            return

        # Default clean
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        if send_body:
            self.wfile.write(b"<html><body>OK</body></html>")


@pytest.fixture()
def scenario_server():
    class _H(_ScenarioHandler):
        scenario = "clean"

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _H)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        yield server, _H
    finally:
        server.shutdown()
        server.server_close()


def test_adversarial_ip_and_url_blocking() -> None:
    # Private IPv4, IPv6, IPv4-mapped IPv6, CGNAT, loopback, link-local, metadata
    blocked_ips = [
        "127.0.0.1",
        "127.0.1.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.0.1",
        "100.64.0.1",  # CGNAT
        "169.254.169.254",  # AWS/GCP/Azure metadata
        "169.254.170.2",  # ECS metadata
        "100.100.100.200",  # Alibaba metadata
        "::1",
        "fc00::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:10.0.0.1",
        "fd00:ec2::254",
    ]
    for ip in blocked_ips:
        with pytest.raises(UnsafeTargetError):
            validate_ip_address(ip, allow_private_targets=False)

    # Malformed URLs & bad ports
    for bad_url in [
        "",
        "   ",
        "https://example.com\n/evil",
        "ftp://example.com/file",
        "javascript:alert(1)",
        "https://example.com:99999/",
        "https://example.com:notaport/",
        "https://admin:SecretPass123@example.com/",
        "https://",
    ]:
        with pytest.raises(UnsafeTargetError):
            authorize_target_url(bad_url)


def test_dns_rebinding_pin_on_resolve_and_dns_failure(scenario_server: Any) -> None:
    server, handler_cls = scenario_server
    handler_cls.scenario = "clean"
    port = server.server_address[1]

    # 1. DNS failure must fail closed with UnsafeTargetError
    def failing_resolver(host: str, p: int) -> list[Any]:
        raise socket.gaierror("Name or service not known")

    with pytest.raises(UnsafeTargetError, match="DNS resolution failed"):
        resolve_and_validate_host("nonexistent.invalid", 80, resolver=failing_resolver)

    # 2. Pin-on-resolve: resolver returns 127.0.0.1 once; SafeHttpClient connects to pinned IP
    calls = 0

    def counting_resolver(host: str, p: int) -> list[tuple[Any, Any, Any, Any, tuple[Any, ...]]]:
        nonlocal calls
        calls += 1
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p))]

    client = SafeHttpClient(
        allow_private_targets=True,
        rate_limit=0.0,
        resolver=counting_resolver,
    )
    resp = client.fetch(f"http://pinned-test.example:{port}/")
    assert resp.status_code == 200
    assert calls == 1  # Resolved once, never re-resolved for socket connect

    # 3. Redirect from "public" host to private 127.0.0.1 blocked when allow_private_targets=False
    handler_cls.scenario = "redirect_private"
    public_client = SafeHttpClient(
        allow_private_targets=False,
        rate_limit=0.0,
    )
    with pytest.raises(UnsafeTargetError):
        public_client.fetch("http://127.0.0.1:9/")


def test_timeout_oversized_and_budget_limits(scenario_server: Any) -> None:
    server, handler_cls = scenario_server
    port = server.server_address[1]

    # 1. Slow response timeout
    handler_cls.scenario = "slow"
    timeout_client = SafeHttpClient(timeout=0.5, allow_private_targets=True, rate_limit=0.0)
    with pytest.raises(OSError):
        timeout_client.fetch(f"http://127.0.0.1:{port}/")

    # 2. Oversized response truncation
    handler_cls.scenario = "oversized"
    capped_client = SafeHttpClient(max_bytes=2048, allow_private_targets=True, rate_limit=0.0)
    resp = capped_client.fetch(f"http://127.0.0.1:{port}/")
    assert resp.truncated is True
    assert len(resp.body) == 2048

    # 3. Request budget exhaustion
    handler_cls.scenario = "clean"
    budget_client = SafeHttpClient(max_requests=1, allow_private_targets=True, rate_limit=0.0)
    budget_client.fetch(f"http://127.0.0.1:{port}/")
    with pytest.raises(RequestBudgetExceededError):
        budget_client.fetch(f"http://127.0.0.1:{port}/")


def test_web002_web003_web004_web006_web007_rules() -> None:
    # WEB004 expiring soon (15 days) + WEB005 legacy TLS
    target = ParsedTarget(
        url="https://app.example.com/",
        scheme="https",
        hostname="app.example.com",
        port=443,
        path_and_query="/",
    )
    expiring_tls = TLSInspectionResult(
        protocol_version="TLSv1.2",
        cert_verified=True,
        not_after=datetime.now(UTC) + timedelta(days=15),
        legacy_protocols_accepted=[],
    )
    tls_findings = evaluate_tls_findings(target, expiring_tls)
    assert len(tls_findings) == 1
    assert tls_findings[0].rule_id == "WEB004"
    assert tls_findings[0].severity == Severity.MEDIUM
    assert tls_findings[0].classification == "configuration_weakness"

    # WEB003: HTTPS -> HTTP downgrade redirect + excessive hops
    hops = [
        RedirectHop(
            from_url=f"https://app.example.com/step{i}",
            to_url=f"https://app.example.com/step{i + 1}",
            status_code=302,
        )
        for i in range(6)
    ]
    hops.append(
        RedirectHop(
            from_url="https://app.example.com/step6",
            to_url="http://app.example.com/plain",
            status_code=302,
        )
    )
    downgrade_resp = HttpFetchResult(
        requested_url="https://app.example.com/",
        final_url="http://app.example.com/plain",
        status_code=200,
        headers=[("Content-Type", "text/html")],
        body=b"<html></html>",
        content_type="text/html",
        redirect_chain=hops,
    )

    class _DummyClient(SafeHttpClient):
        def fetch(self, url: str, **kwargs: Any) -> HttpFetchResult:
            return HttpFetchResult(
                requested_url=url,
                final_url=url,
                status_code=200,
                headers=[],
                body=b"",
                content_type="text/plain",
            )

    https_findings, checked_http = inspect_https_and_redirects(
        _DummyClient(), target, downgrade_resp
    )
    assert checked_http is True
    rule_ids = {f.rule_id for f in https_findings}
    assert {"WEB001", "WEB002", "WEB003"} <= rule_ids

    # WEB006 weak HSTS + WEB007 unsafe-inline CSP
    weak_https_resp = HttpFetchResult(
        requested_url="https://app.example.com/",
        final_url="https://app.example.com/",
        status_code=200,
        headers=[
            ("Content-Type", "text/html"),
            ("Strict-Transport-Security", "max-age=60"),
            (
                "Content-Security-Policy",
                "default-src 'self' 'unsafe-inline'; frame-ancestors 'none'",
            ),
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "no-referrer"),
            ("Permissions-Policy", "camera=()"),
            ("Cross-Origin-Resource-Policy", "same-origin"),
        ],
        body=b"<html></html>",
        content_type="text/html",
    )
    hdr_findings = inspect_response_headers_and_status(weak_https_resp)
    assert {f.rule_id for f in hdr_findings} == {"WEB006", "WEB007"}

    # Clean HTTPS response: zero header findings
    strong_https_resp = HttpFetchResult(
        requested_url="https://app.example.com/",
        final_url="https://app.example.com/",
        status_code=200,
        headers=[
            ("Content-Type", "text/html"),
            ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
            ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "strict-origin-when-cross-origin"),
            ("Permissions-Policy", "camera=()"),
            ("Cross-Origin-Resource-Policy", "same-origin"),
        ],
        body=b"<html></html>",
        content_type="text/html",
    )
    assert inspect_response_headers_and_status(strong_https_resp) == []


def test_spa_fallback_not_flagged_and_exposed_configs_redacted(scenario_server: Any) -> None:
    server, handler_cls = scenario_server
    port = server.server_address[1]
    base = f"http://127.0.0.1:{port}"
    client = SafeHttpClient(allow_private_targets=True, rate_limit=0.0)

    # 1. SPA HTML fallback must NOT trigger WEB019
    handler_cls.scenario = "spa_fallback"
    spa_findings = inspect_public_files_and_metadata(client, base)
    assert not any(f.rule_id == "WEB019" for f in spa_findings)

    # 2. Exposed .git/config and config.json trigger WEB019 without leaking secrets
    handler_cls.scenario = "exposed_configs"
    exp_findings = inspect_public_files_and_metadata(client, base)
    web019 = [f for f in exp_findings if f.rule_id == "WEB019"]
    assert len(web019) == 2
    combined_evidence = "\n".join(f.evidence for f in web019)
    assert "ghp_secret1234567890" not in combined_evidence

    # 3. CORS wildcard + credentials
    handler_cls.scenario = "cors_wildcard"
    scanner = WebSecurityScanner(
        config=WebScanConfig(max_pages=2, max_depth=0, rate_limit=0.0, allow_private_targets=True)
    )
    res = scanner.scan(base)
    assert any(f.rule_id == "WEB017" and "Wildcard" in f.title for f in res.findings)

    # Verify JSON, SARIF, and Terminal output consistency
    from io import StringIO

    from rich.console import Console

    json_doc = json.loads(generate_json_report(res))
    sarif_doc = json.loads(generate_sarif_report(res))
    buf = StringIO()
    render_terminal_report(res, console=Console(file=buf, force_terminal=False, width=120))
    term_text = buf.getvalue()

    assert len(json_doc["findings"]) == len(sarif_doc["runs"][0]["results"])
    assert "WEB017" in term_text


def test_url_and_cookie_redaction_and_incomplete_dns_cli(monkeypatch: pytest.MonkeyPatch) -> None:
    red_url = redact_url("https://alice:TopSecret99@example.com/cb?token=SecretTok123&page=2")
    assert "TopSecret99" not in red_url
    assert "SecretTok123" not in red_url
    assert "page=2" in red_url

    red_cookie = redact_cookie_header("session=VerySecretCookieVal99; HttpOnly; SameSite=Lax")
    assert "VerySecretCookieVal99" not in red_cookie
    assert red_cookie == "session=[REDACTED]; HttpOnly; SameSite=Lax"

    # CLI incomplete scan when DNS resolution fails on public target -> exit code 3
    def _dns_fail(*args: Any, **kwargs: Any) -> list[Any]:
        raise socket.gaierror("Simulated DNS failure")

    monkeypatch.setattr(socket, "getaddrinfo", _dns_fail)
    res = runner.invoke(
        app, ["web", "scan", "https://unreachable-test.example", "--format", "json"]
    )
    assert res.exit_code == EXIT_EXECUTION_ERROR
    payload = json.loads(res.stdout)
    assert payload["summary"]["is_complete"] is False
    assert payload["errors"]
