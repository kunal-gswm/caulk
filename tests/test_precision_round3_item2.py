"""Regression tests for Round 3 Item 2: SEC002 skips only AKIAIOSFODNN7EXAMPLE."""

from __future__ import annotations

from pathlib import Path

from caulk.scanner import CaulkScanner


def test_sec002_skips_only_exact_documented_aws_example_key(tmp_path: Path) -> None:
    """SEC002 must skip AKIAIOSFODNN7EXAMPLE only, not arbitrary keys ending in EXAMPLE."""
    (tmp_path / "aws.py").write_text(
        "\n".join(
            [
                'DOC_KEY = "AKIAIOSFODNN7EXAMPLE"',
                'REAL_LIKE_KEY = "AKIA987654321EXAMPLE"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    res = CaulkScanner().scan(tmp_path)
    sec002 = [f for f in res.findings if f.rule_id == "SEC002"]
    assert [f.line_number for f in sec002] == [2]
