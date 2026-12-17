"""Regression tests for Item 5: default max_file_size_bytes raised to 5 MB."""

from __future__ import annotations

from pathlib import Path

from caulk.config import CaulkConfig
from caulk.scanner import CaulkScanner


def test_default_max_file_size_is_5mb_and_scans_4_6mb_file(tmp_path: Path) -> None:
    """Default max_file_size_bytes must be 5 MB so 3-4.6 MB bundles/schemas scan cleanly."""
    assert CaulkConfig().max_file_size_bytes == 5 * 1024 * 1024

    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    # 4.6 MB JSON/JS file (covers Prefect 4.56 MB schema and CTFd 3.08 MB bundle)
    (tmp_path / "graphql_schema.json").write_bytes(b'{"data": "' + b"a" * 4_600_000 + b'"}')

    res = CaulkScanner().scan(tmp_path)
    assert res.summary.is_complete is True
    assert res.errors == []
