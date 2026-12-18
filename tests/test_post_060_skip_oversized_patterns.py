"""Regression tests for scanner.skip_oversized_patterns configuration option."""

from __future__ import annotations

from pathlib import Path

from caulk.config import CaulkConfig
from caulk.scanner import CaulkScanner


def test_skip_oversized_patterns_default_and_configured(tmp_path: Path) -> None:
    """Default config fails closed on oversized files; skip_oversized_patterns turns matches into notices."""
    (tmp_path / "examples").mkdir()
    (tmp_path / "examples" / "big.ipynb").write_text("x" * 2048, encoding="utf-8")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")

    # Default behavior: skip_oversized_patterns is empty -> is_complete=False
    default_cfg = CaulkConfig(max_file_size_bytes=512)
    assert default_cfg.skip_oversized_patterns == []
    res_default = CaulkScanner(config=default_cfg).scan(tmp_path)
    assert res_default.summary.is_complete is False
    assert any("examples/big.ipynb" in e for e in res_default.errors)

    # Configured pattern: matching oversized file becomes a notice and keeps is_complete=True
    cfg_toml = tmp_path / ".caulk.toml"
    cfg_toml.write_text(
        '[scanner]\nmax_file_size_bytes = 512\nskip_oversized_patterns = ["*.ipynb"]\n',
        encoding="utf-8",
    )
    loaded = CaulkConfig.load(config_path=cfg_toml)
    assert loaded.skip_oversized_patterns == ["*.ipynb"]
    res_matched = CaulkScanner(config=loaded).scan(tmp_path)
    assert res_matched.summary.is_complete is True
    assert any("examples/big.ipynb" in n for n in res_matched.summary.checks_not_performed)

    # Non-matching oversized file must still mark scan incomplete
    (tmp_path / "src" / "huge.py").write_text("y = " + "1" * 2048 + "\n", encoding="utf-8")
    res_unmatched = CaulkScanner(config=loaded).scan(tmp_path)
    assert res_unmatched.summary.is_complete is False
    assert any("src/huge.py" in e for e in res_unmatched.errors)
