from __future__ import annotations

import os
from pathlib import Path

import pytest

from caulk.scanner import CaulkScanner


def _make_dir_symlink(link_path: Path, target_path: Path) -> None:
    try:
        os.symlink(target_path, link_path, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"Directory symlinks not permitted in this environment: {exc}")


def test_internal_dir_symlink_records_notice_without_marking_incomplete(tmp_path: Path) -> None:
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    (real_dir / "app.py").write_text("x = 1\n", encoding="utf-8")

    excluded_dir = tmp_path / "node_modules"
    excluded_dir.mkdir()
    (excluded_dir / "pkg.py").write_text("y = 2\n", encoding="utf-8")

    _make_dir_symlink(tmp_path / "link_dir", real_dir)
    _make_dir_symlink(tmp_path / "link_to_excluded", excluded_dir)

    res = CaulkScanner().scan(tmp_path)
    assert res.summary.is_complete is True
    assert any(
        "internal_dir_symlink" in msg and "link_dir" in msg
        for msg in res.summary.checks_not_performed
    )
    assert not any("link_to_excluded" in msg for msg in res.summary.checks_not_performed)
