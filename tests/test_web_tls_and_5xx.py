"""Real local TLS integration tests and HTTP 5xx / reporting consistency tests."""

from __future__ import annotations

import contextlib
import http.server
import json
import shutil
import socket
import ssl
import subprocess
import threading
import time
from io import StringIO
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console

from caulk.models import Severity
from caulk.reporting.json_report import generate_json_report
from caulk.reporting.sarif import generate_sarif_report
from caulk.reporting.terminal import render_terminal_report
from caulk.web.http_tls import evaluate_tls_findings, inspect_tls_endpoint
from caulk.web.safety import ParsedTarget
from caulk.web.scanner import WebScanConfig, WebSecurityScanner


def _find_openssl() -> str:
    found = shutil.which("openssl")
    if found:
        return found
    git_openssl = Path(r"C:\Program Files\Git\usr\bin\openssl.exe")
    if git_openssl.exists():
        return str(git_openssl)
    pytest.skip("OpenSSL CLI not available for generating ephemeral test certificates")
    return ""


def _generate_cert_pair(
    tmp_dir: Path,
    *,
    name: str,
    cn: str,
    san: str,
    expired: bool = False,
) -> tuple[Path, Path]:
    """Generate an ephemeral self-signed X.509 cert & key using OpenSSL CLI."""
    openssl = _find_openssl()
    key_path = tmp_dir / f"{name}.key"
    cert_path = tmp_dir / f"{name}.crt"
    cnf_path = tmp_dir / f"{name}.cnf"

    cnf_path.write_text(
        "[req]\n"
        "distinguished_name = req_distinguished_name\n"
        "x509_extensions = v3_req\n"
        "prompt = no\n"
        "[req_distinguished_name]\n"
        f"CN = {cn}\n"
        "[v3_req]\n"
        f"subjectAltName = {san}\n"
        "basicConstraints = CA:TRUE\n",
        encoding="utf-8",
    )

    if expired:
        csr_path = tmp_dir / f"{name}.csr"
        subprocess.run(
            [
                openssl,
                "req",
                "-new",
                "-nodes",
                "-newkey",
                "rsa:2048",
                "-keyout",
                str(key_path),
                "-out",
                str(csr_path),
                "-config",
                str(cnf_path),
            ],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            [
                openssl,
                "x509",
                "-req",
                "-in",
                str(csr_path),
                "-signkey",
                str(key_path),
                "-out",
                str(cert_path),
                "-not_before",
                "20200101000000Z",
                "-not_after",
                "20210101000000Z",
                "-extensions",
                "v3_req",
                "-extfile",
                str(cnf_path),
            ],
            check=True,
            capture_output=True,
        )
    else:
        subprocess.run(
            [
                openssl,
                "req",
                "-x509",
                "-nodes",
                "-newkey",
                "rsa:2048",
                "-keyout",
                str(key_path),
                "-out",
                str(cert_path),
                "-days",
                "365",
                "-config",
                str(cnf_path),
            ],
            check=True,
            capture_output=True,
        )
    return cert_path, key_path


def _start_tls_socket_server(
    cert_path: Path | None,
    key_path: Path | None,
    *,
    max_tls: ssl.TLSVersion | None = None,
    mode: str = "tls",
) -> tuple[socket.socket, int, threading.Thread, threading.Event]:
    """Start a local single-purpose TLS/TCP socket server on 127.0.0.1:0."""
    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.bind(("127.0.0.1", 0))
    srv_sock.listen(8)
    srv_sock.settimeout(0.2)
    port = int(srv_sock.getsockname()[1])
    stop_event = threading.Event()

    server_ctx: ssl.SSLContext | None = None
    if cert_path and key_path:
        server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        if max_tls is not None:
            server_ctx.maximum_version = max_tls

    def _serve() -> None:
        while not stop_event.is_set():
            try:
                conn, _ = srv_sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break

            if mode == "timeout":
                time.sleep(0.8)
                conn.close()
                continue
            if mode == "garbage":
                with contextlib.suppress(OSError):
                    conn.sendall(b"HTTP/1.1 200 OK\r\n\r\nplain-not-tls")
                conn.close()
                continue

            assert server_ctx is not None
            try:
                with server_ctx.wrap_socket(conn, server_side=True) as ssock:
                    ssock.settimeout(0.5)
                    with contextlib.suppress(OSError):
                        ssock.recv(1024)
            except (ssl.SSLError, OSError):
                pass

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    return srv_sock, port, t, stop_event


def _local_resolver(host: str, port: int) -> list[tuple[Any, Any, Any, Any, tuple[Any, ...]]]:
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]


def test_real_tls_valid_trusted_and_untrusted_self_signed(tmp_path: Path) -> None:
    cert_path, key_path = _generate_cert_pair(
        tmp_path,
        name="valid_local",
        cn="localhost",
        san="DNS:localhost,IP:127.0.0.1",
    )
    srv_sock, port, thread, stop = _start_tls_socket_server(cert_path, key_path)
    try:
        target = ParsedTarget(
            url=f"https://localhost:{port}/",
            scheme="https",
            hostname="localhost",
            port=port,
            path_and_query="/",
        )
        # 1. Valid trusted configuration (explicit test CA trust store)
        trusted_ctx = ssl.create_default_context(cafile=str(cert_path))
        res_ok = inspect_tls_endpoint(
            "localhost",
            port,
            allow_private_targets=True,
            resolver=_local_resolver,
            ssl_context=trusted_ctx,
        )
        assert res_ok.cert_verified is True
        assert res_ok.protocol_version in {"TLSv1.2", "TLSv1.3"}
        assert res_ok.subject_cn == "localhost"
        assert res_ok.not_after is not None
        assert evaluate_tls_findings(target, res_ok) == []

        # 2. Untrusted self-signed cert with system default trust store
        res_untrusted = inspect_tls_endpoint(
            "localhost",
            port,
            allow_private_targets=True,
            resolver=_local_resolver,
        )
        assert res_untrusted.cert_verified is False
        assert res_untrusted.verification_error is not None
        findings = evaluate_tls_findings(target, res_untrusted)
        assert any(f.rule_id == "WEB004" and f.severity == Severity.CRITICAL for f in findings)
    finally:
        stop.set()
        srv_sock.close()
        thread.join(timeout=2.0)


def test_real_tls_expired_and_hostname_mismatch(tmp_path: Path) -> None:
    # 3. Expired certificate
    exp_cert, exp_key = _generate_cert_pair(
        tmp_path,
        name="expired_local",
        cn="localhost",
        san="DNS:localhost",
        expired=True,
    )
    srv1, port1, t1, stop1 = _start_tls_socket_server(exp_cert, exp_key)
    try:
        ctx = ssl.create_default_context(cafile=str(exp_cert))
        res_exp = inspect_tls_endpoint(
            "localhost",
            port1,
            allow_private_targets=True,
            resolver=_local_resolver,
            ssl_context=ctx,
        )
        assert res_exp.cert_verified is False
        assert res_exp.verification_error is not None
        target1 = ParsedTarget(
            url=f"https://localhost:{port1}/",
            scheme="https",
            hostname="localhost",
            port=port1,
            path_and_query="/",
        )
        assert any(f.rule_id == "WEB004" for f in evaluate_tls_findings(target1, res_exp))
    finally:
        stop1.set()
        srv1.close()
        t1.join(timeout=2.0)

    # 4. Hostname mismatch
    mismatch_cert, mismatch_key = _generate_cert_pair(
        tmp_path,
        name="mismatch",
        cn="other.example",
        san="DNS:other.example",
    )
    srv2, port2, t2, stop2 = _start_tls_socket_server(mismatch_cert, mismatch_key)
    try:
        ctx2 = ssl.create_default_context(cafile=str(mismatch_cert))
        res_mis = inspect_tls_endpoint(
            "localhost",
            port2,
            allow_private_targets=True,
            resolver=_local_resolver,
            ssl_context=ctx2,
        )
        assert res_mis.cert_verified is False
        assert res_mis.verification_error is not None
        assert (
            "mismatch" in res_mis.verification_error.lower()
            or "hostname" in res_mis.verification_error.lower()
        )
    finally:
        stop2.set()
        srv2.close()
        t2.join(timeout=2.0)


def test_real_tls_unsupported_protocol_handshake_failure_and_timeout(tmp_path: Path) -> None:
    cert_path, key_path = _generate_cert_pair(
        tmp_path,
        name="proto_local",
        cn="localhost",
        san="DNS:localhost",
    )
    # 5. Unsupported protocol (server caps at TLS 1.2, client requires TLS 1.3)
    srv1, port1, t1, stop1 = _start_tls_socket_server(
        cert_path,
        key_path,
        max_tls=ssl.TLSVersion.TLSv1_2,
    )
    try:
        tls13_only = ssl.create_default_context(cafile=str(cert_path))
        tls13_only.minimum_version = ssl.TLSVersion.TLSv1_3
        res_proto = inspect_tls_endpoint(
            "localhost",
            port1,
            allow_private_targets=True,
            resolver=_local_resolver,
            ssl_context=tls13_only,
        )
        assert res_proto.cert_verified is False
        assert res_proto.verification_error is not None
        assert "TLS handshake failed" in res_proto.verification_error
    finally:
        stop1.set()
        srv1.close()
        t1.join(timeout=2.0)

    # 6. Non-TLS / garbage handshake failure (either recorded as TLS error or raises OSError)
    srv2, port2, t2, stop2 = _start_tls_socket_server(None, None, mode="garbage")
    try:
        try:
            res_bad = inspect_tls_endpoint(
                "localhost",
                port2,
                allow_private_targets=True,
                resolver=_local_resolver,
            )
            assert res_bad.cert_verified is False
            assert res_bad.verification_error is not None
        except OSError:
            pass
    finally:
        stop2.set()
        srv2.close()
        t2.join(timeout=2.0)

    # 7. Connection / handshake timeout raises OSError rather than silently succeeding
    srv3, port3, t3, stop3 = _start_tls_socket_server(None, None, mode="timeout")
    try:
        with pytest.raises(OSError):
            inspect_tls_endpoint(
                "localhost",
                port3,
                timeout=0.25,
                allow_private_targets=True,
                resolver=_local_resolver,
            )
    finally:
        stop3.set()
        srv3.close()
        t3.join(timeout=2.0)


class _Status5xxHandler(http.server.BaseHTTPRequestHandler):
    """Local HTTP server for 503, 500, and mixed 200+503 scenarios."""

    mode: str = "root_503"

    def log_message(self, format: str, *args: Any) -> None:
        return

    def version_string(self) -> str:
        return "caulk-5xx-test"

    def do_HEAD(self) -> None:
        self._handle(send_body=False)

    def do_GET(self) -> None:
        self._handle(send_body=True)

    def _handle(self, *, send_body: bool) -> None:
        if self.mode == "root_503":
            self.send_response(503)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            if send_body:
                self.wfile.write(b"<html><body>Service Unavailable</body></html>")
            return

        if self.mode == "root_500":
            self.send_response(500)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            if send_body:
                self.wfile.write(b"Traceback (most recent call last): internal boom")
            return

        if self.mode == "mixed":
            if self.path == "/broken":
                self.send_response(503)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                if send_body:
                    self.wfile.write(b"<html><body>Downstream 503</body></html>")
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            if send_body:
                self.wfile.write(b"<html><body><a href='/broken'>Broken</a></body></html>")
            return

        # normal_200
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        if send_body:
            self.wfile.write(b"<html><body>OK</body></html>")


@pytest.fixture()
def status_server():
    class _H(_Status5xxHandler):
        mode = "root_503"

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _H)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    thread_ref = t
    thread_ref.start()
    try:
        yield server, _H
    finally:
        server.shutdown()
        server.server_close()


def test_http_503_and_500_inconclusive_behavior_and_reporting_consistency(
    status_server: Any,
) -> None:
    server, handler_cls = status_server
    port = server.server_address[1]
    base = f"http://127.0.0.1:{port}/"
    scanner = WebSecurityScanner(
        config=WebScanConfig(max_pages=5, max_depth=1, rate_limit=0.0, allow_private_targets=True)
    )

    # 1. Root page 503: WEB014 reported, no false missing header or security.txt findings, incomplete=True
    handler_cls.mode = "root_503"
    res503 = scanner.scan(base)
    rule_ids_503 = {f.rule_id for f in res503.findings}
    assert "WEB014" in rule_ids_503
    for false_rule in ("WEB007", "WEB008", "WEB009", "WEB010", "WEB011", "WEB012", "WEB020"):
        assert false_rule not in rule_ids_503
    assert res503.summary.is_complete is False
    assert any("503" in note for note in res503.summary.checks_not_performed)

    # Verify JSON, SARIF 2.1.0, and Terminal agree on completeness & skipped checks
    json_doc = json.loads(generate_json_report(res503))
    sarif_doc = json.loads(generate_sarif_report(res503))
    buf = StringIO()
    render_terminal_report(res503, console=Console(file=buf, force_terminal=False, width=120))
    term_out = buf.getvalue()

    assert json_doc["summary"]["is_complete"] is False
    assert sarif_doc["runs"][0]["invocations"][0]["executionSuccessful"] is False
    notif_texts = [
        n["message"]["text"]
        for n in sarif_doc["runs"][0]["invocations"][0]["toolExecutionNotifications"]
    ]
    assert any("503" in txt for txt in notif_texts)
    assert "Scan Incomplete" in term_out
    assert "503" in term_out

    # 2. Root page 500 with traceback: HIGH WEB014, incomplete, no false headers
    handler_cls.mode = "root_500"
    res500 = scanner.scan(base)
    web014 = [f for f in res500.findings if f.rule_id == "WEB014"]
    assert len(web014) == 1
    assert web014[0].severity == Severity.HIGH
    assert "WEB007" not in {f.rule_id for f in res500.findings}
    assert "WEB020" not in {f.rule_id for f in res500.findings}
    assert res500.summary.is_complete is False

    # 3. Mixed: / returns 200 (missing headers), /broken returns 503
    handler_cls.mode = "mixed"
    res_mixed = scanner.scan(base)
    mixed_rules = {f.rule_id for f in res_mixed.findings}
    assert "WEB007" in mixed_rules  # Missing CSP on 200 root
    assert "WEB014" in mixed_rules  # 503 on /broken
    assert not any(f.rule_id == "WEB007" and "/broken" in f.file_path for f in res_mixed.findings)
    assert res_mixed.summary.is_complete is False

    # 4. Normal 200: complete=True (for HTTP), missing headers + security.txt checked
    handler_cls.mode = "normal_200"
    res200 = scanner.scan(base)
    rules200 = {f.rule_id for f in res200.findings}
    assert {"WEB001", "WEB007", "WEB008", "WEB009", "WEB020"} <= rules200
    assert res200.summary.is_complete is True
