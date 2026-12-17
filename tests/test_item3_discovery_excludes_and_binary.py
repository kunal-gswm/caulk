"""Regression tests for Item 3: CaulkConfig default excludes and binary-before-size discovery."""

from __future__ import annotations

from pathlib import Path

from caulk.config import CaulkConfig
from caulk.scanner import CaulkScanner


def test_default_caulk_config_excludes_git_dir_from_completeness_errors(tmp_path: Path) -> None:
    """CaulkConfig() without a file must still exclude .git so large packfiles don't fail scans."""
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    pack_dir = tmp_path / ".git" / "objects" / "pack"
    pack_dir.mkdir(parents=True)
    (pack_dir / "pack-test.pack").write_bytes(b"\x00" * (2_100_000))

    assert ".git" in CaulkConfig().exclude_patterns
    res = CaulkScanner().scan(tmp_path)
    assert res.summary.is_complete is True
    assert res.errors == []


def test_large_binary_is_skipped_as_binary_while_large_text_is_reported(tmp_path: Path) -> None:
    """Large binary assets should skip as binary_file; large text files must mark incomplete and name file."""
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "asset.bin").write_bytes(b"\x00\x01\x02" * 2_000_000)

    res_bin = CaulkScanner().scan(tmp_path)
    assert res_bin.summary.is_complete is True
    assert res_bin.errors == []

    (tmp_path / "huge.py").write_bytes(b"x = 1\n" * 900_000)
    res_text = CaulkScanner().scan(tmp_path)
    assert res_text.summary.is_complete is False
    assert any("huge.py" in err and "file_too_large_" in err for err in res_text.errors)
