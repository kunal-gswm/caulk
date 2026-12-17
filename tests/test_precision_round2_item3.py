"""Regression tests for Round 2 Item 3: SEC007 detects Python annotated assignments."""

from __future__ import annotations

from pathlib import Path

from caulk.scanner import CaulkScanner


def test_sec007_detects_python_annotated_assignments(tmp_path: Path) -> None:
    """SEC007 must detect API_KEY: str = '...' and password: Optional[str] = '...'."""
    (tmp_path / "settings.py").write_text(
        "\n".join(
            [
                "from typing import Optional",
                'API_KEY: str = "real_synthetic_api_key_998877"',
                'password: Optional[str] = "SuperSecretPass99!"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    res = CaulkScanner().scan(tmp_path)
    sec007 = [f for f in res.findings if f.rule_id == "SEC007"]
    assert sorted(f.line_number for f in sec007 if f.line_number is not None) == [2, 3]
