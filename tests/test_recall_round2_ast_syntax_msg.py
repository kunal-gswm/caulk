"""Regression test for AST SyntaxError diagnostic mentioning interpreter version and Python 3.14+."""

from __future__ import annotations

import sys
from pathlib import Path

from caulk.scanner import CaulkScanner


def test_ast_syntax_error_diagnostic_mentions_python_version(tmp_path: Path) -> None:
    """PEP 758 syntax on Python <3.14 must report interpreter version and Python 3.14+ requirement."""
    (tmp_path / "pep758.py").write_text(
        "try:\n    pass\nexcept TypeError, AttributeError:\n    pass\n",
        encoding="utf-8",
    )

    res = CaulkScanner().scan(tmp_path)
    if sys.version_info < (3, 14):
        assert res.summary.is_complete is False
        assert any(
            "pep758.py" in err
            and f"Python {sys.version_info.major}.{sys.version_info.minor}" in err
            and "3.14+" in err
            for err in res.errors
        )
    else:
        assert res.summary.is_complete is True
