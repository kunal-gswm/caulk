"""Regression tests for skipping #-commented lines in SEC001 and SEC006."""

from __future__ import annotations

from pathlib import Path

from caulk.models import Severity
from caulk.scanner import CaulkScanner


def test_sec001_flags_commented_pem_with_real_body_and_ignores_placeholder(tmp_path: Path) -> None:
    """SEC001 must flag a commented PEM with a real key body, while ignoring placeholder bodies."""
    (tmp_path / "real_commented.yaml").write_text(
        "\n".join(
            [
                "# Leaked key:",
                "#   -----BEGIN PRIVATE KEY-----",
                "#   MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7",
                "#   -----END PRIVATE KEY-----",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / "placeholder_commented.yaml").write_text(
        "\n".join(
            [
                "# Example key:",
                "#   -----BEGIN PRIVATE KEY-----",
                "#   ...",
                "#   -----END PRIVATE KEY-----",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    res = CaulkScanner().scan(tmp_path)
    sec001 = [f for f in res.findings if f.rule_id == "SEC001"]
    assert [(f.file_path, f.line_number) for f in sec001] == [("real_commented.yaml", 2)]


def test_sec006_reports_commented_lines_at_low_unless_placeholder(tmp_path: Path) -> None:
    """SEC006 must report non-placeholder commented DB URIs at LOW and keep active lines HIGH."""
    (tmp_path / "db.yaml").write_text(
        "\n".join(
            [
                '# E.g.: "mysql://admin:RealPass99@zenml-mysql:3306/database"',
                "# template: postgres://USERNAME:PASSWORD@HOST/DBNAME",
                'url: "mysql://admin:RealPass99@zenml-mysql:3306/database"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    res = CaulkScanner().scan(tmp_path)
    sec006 = [f for f in res.findings if f.rule_id == "SEC006"]
    assert sorted((f.line_number, f.severity) for f in sec006) == [
        (1, Severity.LOW),
        (3, Severity.MEDIUM),
    ]
