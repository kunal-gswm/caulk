"""Regression tests for dangling symlinks recorded as notices while outside-root symlinks fail closed."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from caulk.scanner import CaulkScanner


def test_dangling_symlink_is_notice_while_outside_symlink_marks_incomplete(tmp_path: Path) -> None:
    """Dangling in-repo symlinks produce a notice (is_complete=True); outside symlinks stay incomplete."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")

    try:
        os.symlink("missing_target.txt", repo / "dangling_link")
    except OSError as exc:
        pytest.skip(f"Symlinks not permitted in environment: {exc}")

    res = CaulkScanner().scan(repo)
    assert res.summary.is_complete is True
    assert res.errors == []
    assert any("dangling_link" in note for note in res.summary.checks_not_performed)

    outside = tmp_path / "outside.txt"
    outside.write_text("secret = 'x'\n", encoding="utf-8")
    os.symlink(outside, repo / "escape_link.txt")

    res_escape = CaulkScanner().scan(repo)
    assert res_escape.summary.is_complete is False
    assert any(
        "escape_link.txt" in err and "symlink_outside_root" in err for err in res_escape.errors
    )
