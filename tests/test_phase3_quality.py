"""Regression tests for Phase 3 engineering quality improvements."""

from __future__ import annotations

from pathlib import Path

from caulk.config import CaulkConfig
from caulk.discovery import DiscoveredFile, ProjectInventory
from caulk.rules.base import ScanContext
from caulk.rules.dependencies import inventory_dependencies


def test_scan_context_bounded_lru_eviction(tmp_path: Path) -> None:
    files = []
    for i in range(4):
        p = tmp_path / f"f{i}.py"
        p.write_text(f"x = {i}\n", encoding="utf-8")
        files.append(DiscoveredFile(p, f"f{i}.py", 6))

    inv = ProjectInventory(root_path=tmp_path, files=files)
    ctx = ScanContext(inventory=inv, config=CaulkConfig(), max_cache_entries=2)

    for f in files:
        ctx.read_text(f)
        ctx.get_lines(f)
        ctx.get_ast(f)

    assert len(ctx._file_cache) == 2
    assert len(ctx._line_cache) == 2
    assert len(ctx._ast_cache) == 2
    ctx.clear_caches()
    assert len(ctx._file_cache) == 0


def test_inventory_dependencies_uses_scan_context(tmp_path: Path) -> None:
    req = tmp_path / "requirements.txt"
    req.write_text("requests==2.31.0\n", encoding="utf-8")
    dfile = DiscoveredFile(req, "requirements.txt", 17)
    inv = ProjectInventory(root_path=tmp_path, files=[dfile])
    ctx = ScanContext(inventory=inv, config=CaulkConfig())

    deps = inventory_dependencies(inv, context=ctx)
    assert len(deps) == 1
    assert deps[0].name == "requests"
    assert dfile.path in ctx._file_cache
