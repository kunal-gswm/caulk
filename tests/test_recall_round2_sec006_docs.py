"""Regression tests for SEC006 scanning .md and .rst files at LOW severity."""

from __future__ import annotations

from pathlib import Path

from caulk.models import Confidence, Severity
from caulk.scanner import CaulkScanner


def test_sec006_reports_real_db_urls_in_md_and_rst_at_low_severity(tmp_path: Path) -> None:
    """SEC006 must report realistic DB URLs in .md/.rst at LOW and skip placeholders."""
    (tmp_path / "README.md").write_text(
        "\n".join(
            [
                "Connect with `postgres://appuser:RealSynthetic99!@db.prod.example:5432/app`.",
                "Template: `postgres://USERNAME:PASSWORD@HOST/DBNAME`.",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / "guide.rst").write_text(
        "Example: ``mysql://svc_user:R3alP4ssw0rd!@mysql.internal:3306/prod``\n",
        encoding="utf-8",
    )

    res = CaulkScanner().scan(tmp_path)
    sec006 = [f for f in res.findings if f.rule_id == "SEC006"]
    assert sorted((f.file_path, f.line_number, f.severity, f.confidence) for f in sec006) == [
        ("README.md", 1, Severity.LOW, Confidence.LOW),
        ("guide.rst", 1, Severity.LOW, Confidence.LOW),
    ]
