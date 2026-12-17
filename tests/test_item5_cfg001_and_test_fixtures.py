"""Regression tests for Item 5: CFG001 docstring FP and test-fixture severity/confidence."""

from __future__ import annotations

from pathlib import Path

from caulk.models import Confidence, Severity
from caulk.scanner import CaulkScanner


def test_cfg001_ignores_docstrings_and_strings_in_python(tmp_path: Path) -> None:
    """CFG001 must not flag DEBUG = True inside Python docstrings or string literals."""
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    (src_dir / "config.py").write_text(
        '''"""Example usage:

    DEBUG = True
    app.run(debug=True)
    app.config["DEBUG"] = True
"""

EXAMPLE = """
DEBUG = True
"""
''',
        encoding="utf-8",
    )
    res = CaulkScanner().scan(tmp_path)
    assert [f for f in res.findings if f.rule_id == "CFG001"] == []


def test_test_fixtures_are_still_scanned_with_lowered_severity_and_confidence(
    tmp_path: Path,
) -> None:
    """Files under tests/ must still be scanned for real secrets, with lowered severity/confidence."""
    tests_dir = tmp_path / "tests" / "test_apps"
    tests_dir.mkdir(parents=True)
    (tests_dir / "blueprint.py").write_text(
        'from flask import Flask\napp = Flask(__name__)\napp.config["DEBUG"] = True\n',
        encoding="utf-8",
    )
    (tests_dir / "creds.py").write_text(
        'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n',
        encoding="utf-8",
    )

    res = CaulkScanner().scan(tmp_path)
    cfg = [f for f in res.findings if f.rule_id == "CFG001"]
    sec = [f for f in res.findings if f.rule_id == "SEC002"]

    assert len(cfg) == 1
    assert cfg[0].severity == Severity.LOW
    assert cfg[0].confidence == Confidence.LOW

    assert len(sec) == 1
    assert sec[0].confidence == Confidence.LOW
