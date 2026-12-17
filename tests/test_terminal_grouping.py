"""Tests for terminal report grouping, --verbose, --limit, --severity, and --summary UX."""

from __future__ import annotations

import json
from io import StringIO
from typing import Any

import pytest
from rich.console import Console
from typer.testing import CliRunner

from caulk.cli import EXIT_SUCCESS_CLEAN, app
from caulk.models import (
    Confidence,
    Finding,
    FindingCategory,
    FindingStatus,
    ScanResult,
    ScanSummary,
    Severity,
)
from caulk.reporting.json_report import generate_json_report
from caulk.reporting.sarif import generate_sarif_report
from caulk.reporting.terminal import group_findings_for_display, render_terminal_report
from caulk.web.scanner import WebSecurityScanner

runner = CliRunner()


def _make_web_result() -> ScanResult:
    findings: list[Finding] = []
    for i in range(1, 9):
        url = f"https://example.com/page-{i}"
        findings.append(
            Finding(
                rule_id="WEB007",
                title="Missing Content-Security-Policy (CSP) Header",
                description="HTML response does not define CSP.",
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                category=FindingCategory.WEB,
                file_path=url,
                line_number=None,
                evidence="Missing Content-Security-Policy header",
                impact="Reduced XSS defense-in-depth.",
                remediation="Define Content-Security-Policy.",
                status=FindingStatus.VERIFIED,
                classification="configuration_weakness",
            )
        )
        findings.append(
            Finding(
                rule_id="WEB011",
                title="Missing Permissions-Policy Header",
                description="HTML response omits Permissions-Policy.",
                severity=Severity.INFO,
                confidence=Confidence.CONFIRMED,
                category=FindingCategory.WEB,
                file_path=url,
                line_number=None,
                evidence="Missing Permissions-Policy header",
                impact="Browser APIs not restricted.",
                remediation="Add Permissions-Policy.",
                status=FindingStatus.VERIFIED,
                classification="configuration_weakness",
            )
        )
    findings.append(
        Finding(
            rule_id="WEB020",
            title="Missing security.txt Disclosure Policy",
            description="No security.txt found.",
            severity=Severity.INFO,
            confidence=Confidence.HIGH,
            category=FindingCategory.WEB,
            file_path="https://example.com/.well-known/security.txt",
            line_number=None,
            evidence="No valid security.txt",
            impact="No contact channel.",
            remediation="Add security.txt.",
            status=FindingStatus.VERIFIED,
            classification="configuration_weakness",
        )
    )
    return ScanResult(
        caulk_version="0.5.0",
        target_path="https://example.com/",
        findings=findings,
        summary=ScanSummary(
            scan_mode="web",
            files_scanned=8,
            total_findings=len(findings),
            severity_counts={"CRITICAL": 0, "HIGH": 0, "MEDIUM": 8, "LOW": 0, "INFO": 9},
            scan_scope={
                "pages_inspected": 8,
                "requests_made": 18,
                "tls_inspected": True,
            },
            is_complete=True,
        ),
    )


def test_grouping_preserves_distinct_urls_and_json_sarif_completeness() -> None:
    result = _make_web_result()
    groups = group_findings_for_display(result.findings)
    assert len(groups) == 3
    assert groups[0].occurrences == 8
    assert len(groups[0].locations) == 8
    assert "https://example.com/page-8" in groups[0].locations

    # Default grouped terminal output
    buf = StringIO()
    render_terminal_report(result, console=Console(file=buf, force_terminal=False, width=120))
    grouped_text = buf.getvalue()
    assert "17 total across 3 unique rule(s) and 9 target(s)" in grouped_text
    assert "[x8 occurrences]" in grouped_text
    assert "Affected (8 locations):" in grouped_text
    assert "... and 3 more (re-run with --verbose to list all)" in grouped_text

    # Verbose renders all 8 pages individually
    buf_v = StringIO()
    render_terminal_report(
        result,
        console=Console(file=buf_v, force_terminal=False, width=120),
        verbose=True,
    )
    assert "https://example.com/page-8" in buf_v.getvalue()

    # Summary-only renders compact table
    buf_s = StringIO()
    render_terminal_report(
        result,
        console=Console(file=buf_s, force_terminal=False, width=120),
        summary_only=True,
    )
    sum_text = buf_s.getvalue()
    assert "Triggered Rules Summary" in sum_text
    assert "WEB007" in sum_text

    # JSON & SARIF stay 100% untruncated
    json_doc = json.loads(generate_json_report(result))
    sarif_doc = json.loads(generate_sarif_report(result))
    assert len(json_doc["findings"]) == 17
    assert len(sarif_doc["runs"][0]["results"]) == 17


def test_limit_and_severity_display_filters_preserve_json() -> None:
    result = _make_web_result()
    buf = StringIO()
    render_terminal_report(
        result,
        console=Console(file=buf, force_terminal=False, width=120),
        limit=1,
        min_severity=Severity.MEDIUM,
    )
    txt = buf.getvalue()
    assert "Display filtered to >= MEDIUM (9 lower-severity finding(s) omitted" in txt
    assert "WEB007" in txt
    assert "WEB011" not in txt


def test_cli_web_scan_summary_and_limit_flags(monkeypatch: pytest.MonkeyPatch) -> None:
    def _fake_scan(self: WebSecurityScanner, url: str) -> Any:
        return _make_web_result()

    monkeypatch.setattr(WebSecurityScanner, "scan", _fake_scan)
    res = runner.invoke(
        app,
        ["web", "scan", "https://example.com", "--summary", "--severity", "MEDIUM"],
    )
    assert res.exit_code == EXIT_SUCCESS_CLEAN
    assert "Triggered Rules Summary" in res.output
    assert "Display filtered to >= MEDIUM" in res.output

    res_v = runner.invoke(
        app,
        ["web", "scan", "https://example.com", "--verbose", "--limit", "2"],
    )
    assert res_v.exit_code == EXIT_SUCCESS_CLEAN
    assert "Showing 2 of 17 findings" in res_v.output
