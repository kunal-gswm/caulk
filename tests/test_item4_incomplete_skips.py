"""Regression tests for Item 4: symlink_outside_root, unresolvable_symlink, and exceeded_max_depth."""

from __future__ import annotations

from pathlib import Path

from caulk.config import CaulkConfig
from caulk.scanner import CaulkScanner


def test_symlink_outside_root_and_broken_symlink_mark_incomplete(tmp_path: Path) -> None:
    """Symlinks pointing outside root or broken symlinks must mark scan incomplete and name path."""
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "app.py").write_text("x = 1\n", encoding="utf-8")

    outside = tmp_path / "outside.py"
    outside.write_text("y = 2\n", encoding="utf-8")
    (proj / "escape.py").symlink_to(outside)
    (proj / "broken.py").symlink_to(tmp_path / "does_not_exist.py")

    res = CaulkScanner().scan(proj)
    assert res.summary.is_complete is False
    assert any("escape.py" in err and "symlink_outside_root" in err for err in res.errors)
    assert any("broken.py" in err and "symlink" in err for err in res.errors)


def test_exceeded_max_depth_marks_incomplete_and_names_path(tmp_path: Path) -> None:
    """Directories skipped for exceeding max_directory_depth must mark scan incomplete and name path."""
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    deep = tmp_path / "a" / "b" / "c"
    deep.mkdir(parents=True)
    (deep / "hidden.py").write_text("DEBUG = True\n", encoding="utf-8")

    cfg = CaulkConfig(max_directory_depth=1)
    res = CaulkScanner(config=cfg).scan(tmp_path)
    assert res.summary.is_complete is False
    assert any("a/b" in err and "exceeded_max_depth_1" in err for err in res.errors)
