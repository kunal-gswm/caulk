"""Regression tests for skipping #-commented lines in SEC001 and SEC006."""

from __future__ import annotations

from pathlib import Path

from caulk.scanner import CaulkScanner


def test_sec001_and_sec006_skip_commented_lines(tmp_path: Path) -> None:
    """SEC001 and SEC006 must ignore #-commented lines while still flagging active lines."""
    (tmp_path / "values.yaml").write_text(
        "\n".join(
            [
                "# Example key:",
                "#   -----BEGIN PRIVATE KEY-----",
                "#   MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7",
                "#   -----END PRIVATE KEY-----",
                '# E.g.: "mysql://admin:RealPass99@zenml-mysql:3306/database"',
                'url: "mysql://admin:RealPass99@zenml-mysql:3306/database"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    res = CaulkScanner().scan(tmp_path)
    sec001 = [f for f in res.findings if f.rule_id == "SEC001"]
    sec006 = [f for f in res.findings if f.rule_id == "SEC006"]
    assert sec001 == []
    assert [f.line_number for f in sec006] == [6]
