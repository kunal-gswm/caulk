"""Regression tests for SEC001 requiring a real key body after a PEM header."""

from __future__ import annotations

from pathlib import Path

from caulk.scanner import CaulkScanner


def test_sec001_ignores_bare_pem_header_literals_and_placeholder_bodies(tmp_path: Path) -> None:
    """SEC001 must not flag bare PEM header strings or '...' placeholders, but must flag real bodies."""
    (tmp_path / "schemas.py").write_text(
        "\n".join(
            [
                "header = '-----BEGIN PRIVATE KEY-----'",
                'doc_example = "-----BEGIN PRIVATE KEY-----\\n...\\n-----END PRIVATE KEY-----"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / "real_key.pem").write_text(
        "\n".join(
            [
                "-----BEGIN PRIVATE KEY-----",
                "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7",
                "-----END PRIVATE KEY-----",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    res = CaulkScanner().scan(tmp_path)
    sec001 = [f for f in res.findings if f.rule_id == "SEC001"]
    assert [(f.file_path, f.line_number) for f in sec001] == [("real_key.pem", 1)]
