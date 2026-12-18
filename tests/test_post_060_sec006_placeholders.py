"""Regression tests for SEC006 placeholder user:password@host URIs."""

from __future__ import annotations

from pathlib import Path

from caulk.scanner import CaulkScanner


def test_sec006_ignores_placeholder_username_password_and_dummyuser_uris(tmp_path: Path) -> None:
    """SEC006 must ignore USERNAME:PASSWORD@HOST and DUMMYUSER:DUMMYPASSWORD style URIs."""
    (tmp_path / "config.yaml").write_text(
        "\n".join(
            [
                "template_url: postgres://USERNAME:PASSWORD@HOST/DBNAME",
                'dummy_uri: "mongodb://DUMMYUSER:DUMMYPASSWORD@mongo:27017/"',
                "example_url: mysql://USER:PASS@HOSTNAME:3306/app",
                "prod_url: postgres://prod_user:RealPass99@db.prod.internal:5432/app",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    res = CaulkScanner().scan(tmp_path)
    sec006 = [f for f in res.findings if f.rule_id == "SEC006"]
    assert [f.line_number for f in sec006] == [4]
