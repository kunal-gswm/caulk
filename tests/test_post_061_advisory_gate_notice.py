from __future__ import annotations

import io
from pathlib import Path

from rich.console import Console
from typer.testing import CliRunner

from caulk.cli import app
from caulk.models import Confidence, Finding, FindingCategory, ScanResult, ScanSummary, Severity
from caulk.reporting.summary import generate_step_summary
from caulk.reporting.terminal import render_terminal_report


def test_step_summary_and_terminal_report_show_advisory_count(tmp_path: Path) -> None:
    report_data = {
        "target_path": str(tmp_path),
        "caulk_version": "0.6.2",
        "findings": [
            {
                "rule_id": "SEC007",
                "severity": "MEDIUM",
                "confidence": "MEDIUM",
                "file_path": "app.py",
                "line_number": 1,
                "title": "Hardcoded Secret",
                "evidence": "REDACTED",
            },
            {
                "rule_id": "DEP001",
                "severity": "LOW",
                "confidence": "HIGH",
                "file_path": "requirements.txt",
                "line_number": 1,
                "title": "Unpinned Dependency",
                "evidence": "requests",
            },
        ],
        "summary": {
            "is_complete": True,
            "total_findings": 2,
            "files_scanned": 2,
            "severity_counts": {"MEDIUM": 1, "LOW": 1},
            "duration_seconds": 0.1,
        },
        "errors": [],
    }
    summary_md = generate_step_summary(report_data, threshold=Severity.HIGH)
    assert "2 advisory finding(s) (MEDIUM and below) did not fail the HIGH gate." in summary_md

    scan_res = ScanResult(
        target_path=str(tmp_path),
        caulk_version="0.6.2",
        findings=[
            Finding(
                rule_id="SEC007",
                title="Hardcoded Secret",
                description="desc",
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                category=FindingCategory.SECRET,
                file_path="app.py",
                line_number=1,
                evidence="REDACTED",
                impact="impact",
                remediation="remediation",
            ),
            Finding(
                rule_id="DEP001",
                title="Unpinned Dependency",
                description="desc",
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                category=FindingCategory.DEPENDENCY,
                file_path="requirements.txt",
                line_number=1,
                evidence="requests",
                impact="impact",
                remediation="remediation",
            ),
        ],
        summary=ScanSummary(total_findings=2, files_scanned=2, is_complete=True),
    )
    buf = io.StringIO()
    con = Console(file=buf, force_terminal=False, width=120)
    render_terminal_report(scan_res, console=con, severity_threshold=Severity.HIGH)
    assert "2 advisory finding(s) (MEDIUM and below) did not fail the HIGH gate." in buf.getvalue()

    (tmp_path / "app.py").write_text('API_PASSWORD = "RealSecretValue99!"\n', encoding="utf-8")
    cli_res = CliRunner().invoke(app, ["scan", str(tmp_path)])
    assert cli_res.exit_code == 0
    assert "1 advisory finding(s) (MEDIUM and below) did not fail the HIGH gate." in cli_res.output
