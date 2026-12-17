"""Tests for automatic & explicit PDF reporting (Phase 3 & 4)."""

from __future__ import annotations

import builtins
import os
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from caulk.cli import EXIT_EXECUTION_ERROR, EXIT_SUCCESS_CLEAN, EXIT_USAGE_ERROR, app
from caulk.models import (
    Confidence,
    Finding,
    FindingCategory,
    FindingStatus,
    ScanResult,
    ScanSummary,
    Severity,
)
from caulk.reporting.pdf_report import (
    PdfDependencyError,
    estimate_terminal_lines,
    should_auto_generate_pdf,
    write_pdf_report,
)
from caulk.web.scanner import WebSecurityScanner

runner = CliRunner()


def _build_scan_result(count: int, *, long_unicode: bool = False) -> ScanResult:
    findings: list[Finding] = []
    for i in range(1, count + 1):
        ev = "Unicode — • ✅ " + ("A" * 350) if long_unicode else f"Missing Security Header #{i}"
        findings.append(
            Finding(
                rule_id=f"WEB{100 + (i % 15)}",
                title=f"Sample Web Finding {i}" + (" — Check" if long_unicode else ""),
                description="HTML response omits recommended security header.",
                severity=Severity.MEDIUM if i % 2 == 0 else Severity.LOW,
                confidence=Confidence.CONFIRMED,
                category=FindingCategory.WEB,
                file_path=f"https://example.com/page-{i}",
                line_number=None,
                evidence=ev,
                impact="Weakens browser defense-in-depth.",
                remediation="Configure the header at the reverse proxy or web server.",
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
            files_scanned=count,
            total_findings=count,
            severity_counts={
                "CRITICAL": 0,
                "HIGH": 0,
                "MEDIUM": sum(1 for f in findings if f.severity == Severity.MEDIUM),
                "LOW": sum(1 for f in findings if f.severity == Severity.LOW),
                "INFO": 0,
            },
            checks_not_performed=["Authenticated flows not tested."],
            scan_scope={
                "pages_inspected": count,
                "requests_made": count * 2,
                "tls_inspected": True,
            },
            is_complete=True,
        ),
    )


def test_auto_pdf_trigger_logic_and_terminal_height() -> None:
    short_res = _build_scan_result(1)
    long_res = _build_scan_result(12)

    assert estimate_terminal_lines(short_res) < 48
    assert estimate_terminal_lines(long_res) > 48

    # Short output does NOT trigger auto PDF
    assert (
        should_auto_generate_pdf(
            short_res,
            output_format="text",
            is_tty=True,
            terminal_height=24,
        )
        is False
    )

    # Long output in interactive TTY DOES trigger auto PDF (> 2 * 24)
    assert (
        should_auto_generate_pdf(
            long_res,
            output_format="text",
            is_tty=True,
            terminal_height=24,
        )
        is True
    )

    # Very tall terminal (e.g. 200 lines) does NOT trigger auto PDF for 12 findings
    assert (
        should_auto_generate_pdf(
            long_res,
            output_format="text",
            is_tty=True,
            terminal_height=200,
        )
        is False
    )

    # Non-interactive pipe/redirect does NOT trigger auto PDF
    assert (
        should_auto_generate_pdf(
            long_res,
            output_format="text",
            is_tty=False,
            terminal_height=24,
        )
        is False
    )

    # --no-pdf and JSON/SARIF/--summary never trigger auto PDF
    assert (
        should_auto_generate_pdf(
            long_res,
            output_format="text",
            no_pdf=True,
            is_tty=True,
            terminal_height=24,
        )
        is False
    )
    assert (
        should_auto_generate_pdf(
            long_res,
            output_format="json",
            is_tty=True,
            terminal_height=24,
        )
        is False
    )
    assert (
        should_auto_generate_pdf(
            long_res,
            output_format="text",
            summary_only=True,
            is_tty=True,
            terminal_height=24,
        )
        is False
    )


def test_pdf_generation_unicode_wrapping_and_error_paths(tmp_path: Path) -> None:
    res = _build_scan_result(25, long_unicode=True)
    pdf_path = tmp_path / "nested" / "caulk-test.pdf"
    written = write_pdf_report(res, pdf_path)

    assert written.exists()
    raw = written.read_bytes()
    assert raw.startswith(b"%PDF-")
    assert len(raw) > 2000

    # Directory path must raise IsADirectoryError
    with pytest.raises(IsADirectoryError):
        write_pdf_report(res, tmp_path)


def test_missing_fpdf2_dependency_error(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    real_import = builtins.__import__

    def _fake_import(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "fpdf":
            raise ImportError("No module named 'fpdf'")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", _fake_import)
    with pytest.raises(PdfDependencyError, match="caulk-security\\[pdf\\]"):
        write_pdf_report(_build_scan_result(1), tmp_path / "out.pdf")


def test_cli_pdf_flags_and_auto_pdf_in_cwd(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    long_res = _build_scan_result(12)

    def _fake_scan(self: WebSecurityScanner, url: str) -> Any:
        return long_res

    monkeypatch.setattr(WebSecurityScanner, "scan", _fake_scan)

    # 1. Explicit --pdf <path>
    explicit_pdf = tmp_path / "explicit.pdf"
    res1 = runner.invoke(app, ["web", "scan", "https://example.com", "--pdf", str(explicit_pdf)])
    assert res1.exit_code == EXIT_SUCCESS_CLEAN
    assert explicit_pdf.exists()
    assert "Full report generated:" in res1.output

    # 2. Explicit --format pdf --output <path>
    fmt_pdf = tmp_path / "format.pdf"
    res2 = runner.invoke(
        app,
        ["web", "scan", "https://example.com", "--format", "pdf", "--output", str(fmt_pdf)],
    )
    assert res2.exit_code == EXIT_SUCCESS_CLEAN
    assert fmt_pdf.exists()

    # 3. Conflict: --no-pdf + --pdf -> EXIT_USAGE_ERROR (2)
    res_conflict = runner.invoke(
        app,
        ["web", "scan", "https://example.com", "--no-pdf", "--pdf", str(explicit_pdf)],
    )
    assert res_conflict.exit_code == EXIT_USAGE_ERROR

    # 4. Invalid directory path for --pdf -> EXIT_EXECUTION_ERROR (3)
    res_dir = runner.invoke(
        app,
        ["web", "scan", "https://example.com", "--pdf", str(tmp_path)],
    )
    assert res_dir.exit_code == EXIT_EXECUTION_ERROR

    # 5. Simulated auto-PDF when TTY triggers it
    monkeypatch.setattr("caulk.cli.should_auto_generate_pdf", lambda *a, **kw: True)
    prev_cwd = Path.cwd()
    os.chdir(tmp_path)
    try:
        res_auto = runner.invoke(app, ["web", "scan", "https://example.com"])
    finally:
        os.chdir(prev_cwd)
    assert res_auto.exit_code == EXIT_SUCCESS_CLEAN
    assert "Full report generated:" in res_auto.output
    generated_pdfs = list(tmp_path.glob("caulk-report-*.pdf"))
    assert len(generated_pdfs) == 1


def test_empty_large_long_url_and_missing_fpdf_cli_fallback(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    # 1. Empty report (0 findings) renders cleanly
    empty_res = _build_scan_result(0)
    empty_pdf = write_pdf_report(empty_res, tmp_path / "empty.pdf")
    assert empty_pdf.exists() and empty_pdf.read_bytes().startswith(b"%PDF-")

    # 2. Very large report (300 findings across 15 rules) + 200-char unbroken URL
    large_res = _build_scan_result(300)
    large_res.findings[0] = Finding(
        rule_id="WEB099",
        title="Long URL Test",
        description="Long URL wrapping verification.",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=FindingCategory.WEB,
        file_path="https://example.com/" + ("segment/" * 25),
        line_number=None,
        evidence="https://example.com/" + ("param=" * 30),
        impact="None",
        remediation="None",
        status=FindingStatus.VERIFIED,
        classification="configuration_weakness",
    )
    large_pdf = write_pdf_report(large_res, tmp_path / "large.pdf")
    assert large_pdf.exists() and large_pdf.read_bytes().startswith(b"%PDF-")

    # 3. Missing fpdf2: explicit --pdf fails with EXIT_EXECUTION_ERROR (3);
    #    auto-PDF falls back to terminal summary and preserves scan exit code (0)
    def _fake_scan(self: WebSecurityScanner, url: str) -> Any:
        return _build_scan_result(12)

    def _raise_dep(*args: Any, **kwargs: Any) -> Any:
        raise PdfDependencyError('Install with: pip install "caulk-security[pdf]"')

    monkeypatch.setattr(WebSecurityScanner, "scan", _fake_scan)
    monkeypatch.setattr("caulk.cli.write_pdf_report", _raise_dep)
    monkeypatch.setattr("caulk.cli.should_auto_generate_pdf", lambda *a, **kw: True)

    res_explicit_fail = runner.invoke(
        app,
        ["web", "scan", "https://example.com", "--pdf", str(tmp_path / "nope.pdf")],
    )
    assert res_explicit_fail.exit_code == EXIT_EXECUTION_ERROR
    assert "caulk-security[pdf]" in res_explicit_fail.output

    res_auto_fallback = runner.invoke(app, ["web", "scan", "https://example.com"])
    assert res_auto_fallback.exit_code == EXIT_SUCCESS_CLEAN
    assert "Automatic PDF skipped:" in res_auto_fallback.output
    assert "Findings (12" in res_auto_fallback.output
