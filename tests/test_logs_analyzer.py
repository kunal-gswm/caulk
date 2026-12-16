"""Tests for Caulk Phase 4 offline Nginx and Apache log analyzer (Phase 5 validation)."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from caulk.cli import (
    EXIT_EXECUTION_ERROR,
    EXIT_FINDINGS_BREACH_THRESHOLD,
    EXIT_SUCCESS_CLEAN,
    EXIT_USAGE_ERROR,
    app,
)
from caulk.logs.analyzer import LogAnalyzer
from caulk.models import FindingCategory

runner = CliRunner()


def test_nginx_and_apache_log_analysis_and_redaction(tmp_path: Path) -> None:
    log_file = tmp_path / "access_and_error.log"
    lines = [
        # Repeated traversal + sqli + scanner UA + auth failures from 203.0.113.50
        '203.0.113.50 - - [16/Dec/2026:10:00:01 +0000] "GET /../../etc/passwd?token=SuperSecretLogToken99 HTTP/1.1" 404 128 "-" "sqlmap/1.7"',
        '203.0.113.50 - - [16/Dec/2026:10:00:02 +0000] "GET /items?id=1%27%20OR%201=1 HTTP/1.1" 403 128 "-" "nikto"',
        '203.0.113.50 - - [16/Dec/2026:10:00:03 +0000] "TRACE / HTTP/1.1" 405 64 "-" "Mozilla/5.0"',
        '203.0.113.50 - - [16/Dec/2026:10:00:04 +0000] "POST /login HTTP/1.1" 401 64 "-" "Mozilla/5.0"',
        '203.0.113.50 - - [16/Dec/2026:10:00:05 +0000] "POST /login HTTP/1.1" 401 64 "-" "Mozilla/5.0"',
        '203.0.113.50 - - [16/Dec/2026:10:00:06 +0000] "POST /login HTTP/1.1" 401 64 "-" "Mozilla/5.0"',
        '203.0.113.50 - - [16/Dec/2026:10:00:07 +0000] "POST /login HTTP/1.1" 401 64 "-" "Mozilla/5.0"',
        '203.0.113.50 - - [16/Dec/2026:10:00:08 +0000] "POST /login HTTP/1.1" 401 64 "-" "Mozilla/5.0"',
        '198.51.100.10 - - [16/Dec/2026:10:00:09 +0000] "GET /crash1 HTTP/1.1" 500 32 "-" "Mozilla/5.0"',
        '198.51.100.10 - - [16/Dec/2026:10:00:10 +0000] "GET /crash2 HTTP/1.1" 502 32 "-" "Mozilla/5.0"',
        '198.51.100.10 - - [16/Dec/2026:10:00:11 +0000] "GET /crash3 HTTP/1.1" 503 32 "-" "Mozilla/5.0"',
        '198.51.100.10 - - [16/Dec/2026:10:00:12 +0000] "GET /crash4 HTTP/1.1" 500 32 "-" "Mozilla/5.0"',
        '198.51.100.10 - - [16/Dec/2026:10:00:13 +0000] "GET /crash5 HTTP/1.1" 500 32 "-" "Mozilla/5.0"',
        # Nginx & Apache error log auth lines
        '2026/12/16 10:00:14 [error] 100#0: *1 user "admin": password mismatch, client: 203.0.113.50, server: example.com',
        "[Wed Dec 16 10:00:15.123456 2026] [auth_basic:error] [pid 200] [client 192.0.2.99:51234] AH01617: user bob: authentication failure",
    ]
    log_file.write_text("\n".join(lines), encoding="utf-8")

    result = LogAnalyzer().analyze_file(log_file)
    assert result.summary.is_complete is True
    assert result.summary.scan_mode == "logs"
    rule_ids = {f.rule_id for f in result.findings}

    assert {"LOG001", "LOG002", "LOG003", "LOG004", "LOG005", "LOG006", "LOG007"} <= rule_ids
    assert all(f.category == FindingCategory.LOGS for f in result.findings)
    assert all(f.classification == "suspicious_indicator" for f in result.findings)

    # Query token must be redacted
    serialized = result.to_json()
    assert "SuperSecretLogToken99" not in serialized


def test_log_rules_positive_and_negative_matrix(tmp_path: Path) -> None:
    # Positive: 3+ distinct patterns for LOG003, LOG004, LOG005, LOG006, plus embedded secrets
    pos_log = tmp_path / "positive.log"
    pos_lines = [
        # 3 traversal positives (LOG003)
        '203.0.113.1 - - [16/Dec/2026:11:00:01 +0000] "GET /assets/%2e%2e/%2e%2e/etc/shadow?api_key=AKIAIOSFODNN7EXAMPLE HTTP/1.1" 404 100 "-" "curl/8.0"',
        '203.0.113.1 - - [16/Dec/2026:11:00:02 +0000] "GET /download?file=..\\..\\win.ini HTTP/1.1" 400 100 "-" "curl/8.0"',
        '203.0.113.1 - - [16/Dec/2026:11:00:03 +0000] "GET /static/../../../boot.ini HTTP/1.1" 403 100 "-" "curl/8.0"',
        # 3 SQLi positives (LOG004)
        '203.0.113.2 - - [16/Dec/2026:11:00:04 +0000] "GET /search?q=1+UNION+SELECT+username,password+FROM+users HTTP/1.1" 200 100 "-" "Mozilla/5.0"',
        '203.0.113.2 - - [16/Dec/2026:11:00:05 +0000] "GET /user?id=1%27+or+1%3D1 HTTP/1.1" 200 100 "-" "Mozilla/5.0"',
        '203.0.113.2 - - [16/Dec/2026:11:00:06 +0000] "GET /check?t=SLEEP(5) HTTP/1.1" 200 100 "-" "Mozilla/5.0"',
        # 3 unusual method positives (LOG005)
        '203.0.113.3 - - [16/Dec/2026:11:00:07 +0000] "TRACE / HTTP/1.1" 405 100 "-" "Mozilla/5.0"',
        '203.0.113.3 - - [16/Dec/2026:11:00:08 +0000] "CONNECT evil.example:443 HTTP/1.1" 400 100 "-" "Mozilla/5.0"',
        '203.0.113.3 - - [16/Dec/2026:11:00:09 +0000] "PROPFIND /webdav HTTP/1.1" 405 100 "-" "Mozilla/5.0"',
        # 3 scanner UA positives (LOG006)
        '203.0.113.4 - - [16/Dec/2026:11:00:10 +0000] "GET / HTTP/1.1" 200 100 "-" "Nuclei - Open-source project"',
        '203.0.113.4 - - [16/Dec/2026:11:00:11 +0000] "GET / HTTP/1.1" 200 100 "-" "gobuster/3.6"',
        '203.0.113.4 - - [16/Dec/2026:11:00:12 +0000] "GET / HTTP/1.1" 200 100 "-" "WPScan v3.8"',
        # Malformed garbage lines mixed in
        "THIS IS NOT A VALID LOG LINE",
        "12345 broken line",
    ]
    pos_log.write_text("\n".join(pos_lines), encoding="utf-8")
    pos_res = LogAnalyzer().analyze_file(pos_log)

    by_rule = {
        rid: [f for f in pos_res.findings if f.rule_id == rid]
        for rid in ("LOG003", "LOG004", "LOG005", "LOG006")
    }
    assert len(by_rule["LOG003"]) == 3
    assert len(by_rule["LOG004"]) == 3
    assert len(by_rule["LOG005"]) == 3
    assert len(by_rule["LOG006"]) == 3
    assert pos_res.summary.scan_scope["unparsed_lines"] == 2
    assert "AKIAIOSFODNN7EXAMPLE" not in pos_res.to_json()

    # Negative: benign normal traffic with >= 3 benign examples (zero findings)
    neg_log = tmp_path / "benign.log"
    neg_lines = [
        '198.51.100.1 - alice [16/Dec/2026:12:00:01 +0000] "GET /index.html HTTP/1.1" 200 2048 "-" "Mozilla/5.0"',
        '198.51.100.2 - - [16/Dec/2026:12:00:02 +0000] "POST /api/v1/orders HTTP/1.1" 201 512 "-" "Mozilla/5.0"',
        '198.51.100.3 - - [16/Dec/2026:12:00:03 +0000] "GET /docs/union-representation HTTP/1.1" 200 1024 "-" "Mozilla/5.0"',
        '198.51.100.4 - - [16/Dec/2026:12:00:04 +0000] "HEAD /healthz HTTP/1.1" 200 0 "-" "kube-probe/1.28"',
        "2026/12/16 12:00:05 [notice] 100#0: signal process started",
    ]
    neg_log.write_text("\n".join(neg_lines), encoding="utf-8")
    neg_res = LogAnalyzer().analyze_file(neg_log)
    assert neg_res.summary.is_complete is True
    assert neg_res.findings == []


def test_large_log_file_performance_and_unrecognized_format(tmp_path: Path) -> None:
    # 5,000-line benign log file
    large_log = tmp_path / "large.log"
    line = '198.51.100.5 - - [16/Dec/2026:13:00:00 +0000] "GET /static/app.js HTTP/1.1" 200 4096 "-" "Mozilla/5.0"\n'
    large_log.write_text(line * 5000, encoding="utf-8")
    res = LogAnalyzer().analyze_file(large_log)
    assert res.summary.is_complete is True
    assert res.summary.scan_scope["parsed_entries"] == 5000
    assert res.findings == []

    # Completely unrecognized log format -> incomplete (exit code 3 in CLI)
    bad_log = tmp_path / "garbage.log"
    bad_log.write_text("completely unknown format line 1\nanother unknown line\n", encoding="utf-8")
    cli_bad = runner.invoke(app, ["logs", "analyze", str(bad_log), "--format", "json"])
    assert cli_bad.exit_code == EXIT_EXECUTION_ERROR
    assert json.loads(cli_bad.stdout)["summary"]["is_complete"] is False


def test_cli_logs_analyze_json_and_missing_file(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist.log"
    res_missing = runner.invoke(app, ["logs", "analyze", str(missing)])
    assert res_missing.exit_code == EXIT_USAGE_ERROR

    log_file = tmp_path / "app.log"
    log_file.write_text(
        "\n".join(
            f'203.0.113.77 - - [16/Dec/2026:10:00:0{i} +0000] "POST /login HTTP/1.1" 401 64 "-" "Mozilla/5.0"'
            for i in range(6)
        ),
        encoding="utf-8",
    )
    res = runner.invoke(
        app,
        ["logs", "analyze", str(log_file), "--format", "json", "--severity-threshold", "HIGH"],
    )
    assert res.exit_code == EXIT_FINDINGS_BREACH_THRESHOLD
    payload = json.loads(res.stdout)
    assert payload["summary"]["scan_mode"] == "logs"
    assert any(f["rule_id"] == "LOG007" for f in payload["findings"])

    res_clean = runner.invoke(
        app,
        ["logs", "analyze", str(log_file), "--severity-threshold", "CRITICAL"],
    )
    assert res_clean.exit_code == EXIT_SUCCESS_CLEAN
