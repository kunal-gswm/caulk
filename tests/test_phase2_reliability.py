"""Regression tests for Phase 2 scanner reliability and configuration fixes."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from typer.testing import CliRunner

from caulk.cli import EXIT_EXECUTION_ERROR, EXIT_SUCCESS_CLEAN, app
from caulk.config import CaulkConfig
from caulk.discovery import DiscoveredFile, ProjectInventory, discover_project
from caulk.history.scanner import GitHistoryScanner
from caulk.rules.base import ScanContext
from caulk.rules.dependencies import MissingLockfileRule, UnpinnedDependencyRule
from caulk.scanner import CaulkScanner


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)


def _init_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", str(repo)], check=True, capture_output=True, text=True)
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "user.email", "test@example.com")


def test_working_tree_oversized_file_marks_scan_incomplete(tmp_path: Path) -> None:
    (tmp_path / "ok.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "huge.py").write_bytes(b"a = 1\n" * 500)

    cfg = CaulkConfig(max_file_size_bytes=200, exclude_patterns=[])
    result = CaulkScanner(config=cfg).scan(tmp_path)
    assert result.summary.is_complete is False
    assert any("huge.py" in e and "file_too_large" in e for e in result.errors)

    # CLI returns exit code 3 when incomplete without threshold breach
    (tmp_path / ".caulk.toml").write_text(
        "[scanner]\nmax_file_size_bytes = 200\n", encoding="utf-8"
    )
    runner = CliRunner()
    cli_res = runner.invoke(app, ["scan", str(tmp_path)])
    assert cli_res.exit_code == EXIT_EXECUTION_ERROR


def test_history_scan_honors_caulk_toml_and_no_progress(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo)
    (repo / "app.py").write_text('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n', encoding="utf-8")
    (repo / ".caulk.toml").write_text('[rules]\ndisabled = ["SEC002"]\n', encoding="utf-8")
    _git(repo, "add", "app.py", ".caulk.toml")
    _git(repo, "commit", "-m", "init with disabled SEC002")

    runner = CliRunner()
    res = runner.invoke(app, ["history", "scan", str(repo), "--no-progress", "--format", "json"])
    assert res.exit_code == EXIT_SUCCESS_CLEAN
    data = json.loads(res.stdout)
    assert data["summary"]["total_findings"] == 0


def test_default_exclusions_do_not_drop_source_dirs_named_target_bin_out(tmp_path: Path) -> None:
    for sub in ("src/target", "src/bin", "src/out"):
        d = tmp_path / sub
        d.mkdir(parents=True)
        (d / "mod.py").write_text("x = 1\n", encoding="utf-8")

    cfg = CaulkConfig.load(base_dir=tmp_path)
    inv = discover_project(tmp_path, config=cfg)
    rels = {f.rel_path for f in inv.files}
    assert "src/target/mod.py" in rels
    assert "src/bin/mod.py" in rels
    assert "src/out/mod.py" in rels


def test_history_scanner_deduplicates_exclusions(tmp_path: Path) -> None:
    cfg = CaulkConfig.load(base_dir=tmp_path)
    scanner = GitHistoryScanner(tmp_path, config=cfg, extra_exclusions=[".git", "custom/*"])
    assert len(scanner.exclusions) == len(set(scanner.exclusions))
    assert "custom/*" in scanner.exclusions


def test_dep001_checks_pyproject_toml(tmp_path: Path) -> None:
    pyproject = (
        '[project]\nname = "demo"\ndependencies = ["requests", "pydantic==2.5.0"]\n'
        '[tool.poetry.dependencies]\npython = "^3.11"\nstar_pkg = "*"\n'
    )
    f = tmp_path / "pyproject.toml"
    f.write_text(pyproject, encoding="utf-8")
    dfile = DiscoveredFile(f, "pyproject.toml", len(pyproject))
    ctx = ScanContext(
        inventory=ProjectInventory(root_path=tmp_path, files=[dfile]), config=CaulkConfig()
    )

    findings = UnpinnedDependencyRule().scan_project(ctx)
    assert len(findings) == 2
    evidences = " ".join(x.evidence for x in findings)
    assert "requests" in evidences
    assert "star_pkg" in evidences


def test_dep002_checks_lockfile_per_package_directory(tmp_path: Path) -> None:
    pkg_a = tmp_path / "packages" / "a"
    pkg_b = tmp_path / "packages" / "b"
    pkg_a.mkdir(parents=True)
    pkg_b.mkdir(parents=True)

    (pkg_a / "package.json").write_text('{"name":"a"}', encoding="utf-8")
    (pkg_a / "package-lock.json").write_text('{"lockfileVersion":3}', encoding="utf-8")
    (pkg_b / "package.json").write_text('{"name":"b"}', encoding="utf-8")

    files = [
        DiscoveredFile(pkg_a / "package.json", "packages/a/package.json", 12),
        DiscoveredFile(pkg_a / "package-lock.json", "packages/a/package-lock.json", 21),
        DiscoveredFile(pkg_b / "package.json", "packages/b/package.json", 12),
    ]
    ctx = ScanContext(
        inventory=ProjectInventory(root_path=tmp_path, files=files), config=CaulkConfig()
    )
    findings = MissingLockfileRule().scan_project(ctx)

    assert len(findings) == 1
    assert findings[0].file_path == "packages/b/package.json"
