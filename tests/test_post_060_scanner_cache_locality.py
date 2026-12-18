"""Regression test for file-by-file rule scheduling to keep AST/file caches hot."""

from __future__ import annotations

import ast
from pathlib import Path
from unittest.mock import patch

from caulk.scanner import CaulkScanner


def test_scanner_parses_each_python_file_at_most_once_above_cache_limit(tmp_path: Path) -> None:
    """Scanning more files than max_cache_entries (128) must not thrash AST parsing across rules."""
    file_count = 150
    for i in range(file_count):
        (tmp_path / f"mod_{i}.py").write_text(f"x_{i} = {i}\n", encoding="utf-8")

    real_parse = ast.parse
    parse_calls = 0

    def counting_parse(*args, **kwargs):  # type: ignore[no-untyped-def]
        nonlocal parse_calls
        parse_calls += 1
        return real_parse(*args, **kwargs)

    with patch("caulk.rules.base.ast.parse", side_effect=counting_parse):
        res = CaulkScanner().scan(tmp_path)

    assert res.summary.files_scanned == file_count
    assert parse_calls == file_count
