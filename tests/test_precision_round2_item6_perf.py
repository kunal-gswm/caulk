"""Regression tests for Round 2 Item 6: SAST result caching across >128 files."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from caulk.rules.python_sast import PythonASTSecurityAnalyzer
from caulk.scanner import CaulkScanner


def test_sast_analyzes_each_python_file_at_most_once_beyond_128_files(tmp_path: Path) -> None:
    """SAST001-SAST004 must reuse cached SAST results even when >128 Python files are scanned."""
    for i in range(150):
        (tmp_path / f"mod_{i}.py").write_text(
            f"def fn_{i}(x):\n    return x + 1\n", encoding="utf-8"
        )

    call_count = 0
    orig_analyze = PythonASTSecurityAnalyzer.analyze

    def counting_analyze(self, tree):  # type: ignore[no-untyped-def]
        nonlocal call_count
        call_count += 1
        return orig_analyze(self, tree)

    with patch.object(PythonASTSecurityAnalyzer, "analyze", counting_analyze):
        res = CaulkScanner().scan(tmp_path)

    assert res.summary.files_scanned == 150
    assert call_count == 150
