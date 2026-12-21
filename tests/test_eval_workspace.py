"""Tests for temporary workspace lifecycle and Windows-safe cleanup in eval/."""

from __future__ import annotations

import logging
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any

import pytest

# Allow importing eval/recall_round2_generator.py directly
_EVAL_DIR = pathlib.Path(__file__).resolve().parent.parent / "eval"
if str(_EVAL_DIR) not in sys.path:
    sys.path.insert(0, str(_EVAL_DIR))

import recall_round2_generator as r2  # noqa: E402


def _make_local_git_repo(repo_path: pathlib.Path) -> tuple[str, str]:
    """Create a tiny local git repo with one commit and return (url, sha)."""
    repo_path.mkdir(parents=True, exist_ok=True)
    (repo_path / "app").mkdir(exist_ok=True)
    (repo_path / "app" / "main.py").write_text("print('ok')\n", encoding="utf-8")
    subprocess.run(["git", "init"], cwd=repo_path, check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.email", "test@example.com"],
        cwd=repo_path,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "config", "user.name", "Test"],
        cwd=repo_path,
        check=True,
        capture_output=True,
    )
    subprocess.run(["git", "add", "."], cwd=repo_path, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo_path, check=True, capture_output=True)
    sha = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=repo_path,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    return repo_path.resolve().as_uri(), sha


def test_managed_workspace_cleans_up_on_success() -> None:
    created: pathlib.Path | None = None
    with r2.managed_eval_workspace(prefix="caulk-test-ok-") as ws:
        created = ws
        (ws / "sample.txt").write_text("hello", encoding="utf-8")
        assert ws.exists()
    assert created is not None
    assert not created.exists()


def test_managed_workspace_cleans_up_on_exception() -> None:
    created: pathlib.Path | None = None
    with (
        pytest.raises(RuntimeError, match="boom"),
        r2.managed_eval_workspace(prefix="caulk-test-err-") as ws,
    ):
        created = ws
        (ws / "sample.txt").write_text("hello", encoding="utf-8")
        raise RuntimeError("boom")
    assert created is not None
    assert not created.exists()


def test_managed_workspace_cleans_up_on_keyboard_interrupt() -> None:
    created: pathlib.Path | None = None
    with (
        pytest.raises(KeyboardInterrupt),
        r2.managed_eval_workspace(prefix="caulk-test-int-") as ws,
    ):
        created = ws
        (ws / "sample.txt").write_text("hello", encoding="utf-8")
        raise KeyboardInterrupt()
    assert created is not None
    assert not created.exists()


def test_rmtree_robust_handles_readonly_files(tmp_path: pathlib.Path) -> None:
    target = tmp_path / "readonly_repo"
    pack_dir = target / ".git" / "objects" / "pack"
    pack_dir.mkdir(parents=True)
    pack_file = pack_dir / "pack-test.pack"
    pack_file.write_bytes(b"packdata")
    os.chmod(pack_file, stat.S_IREAD)

    assert r2.rmtree_robust(target) is True
    assert not target.exists()


def test_rmtree_robust_retries_and_logs_persistent_failure(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    target = tmp_path / "locked_dir"
    target.mkdir()
    (target / "locked.tmp").write_text("locked", encoding="utf-8")

    attempts = 0

    def always_locked(*_args: Any, **_kwargs: Any) -> None:
        nonlocal attempts
        attempts += 1
        raise PermissionError("file in use")

    monkeypatch.setattr(shutil, "rmtree", always_locked)
    monkeypatch.setattr(time, "sleep", lambda _s: None)

    with caplog.at_level(logging.ERROR):
        result = r2.rmtree_robust(target, retries=3, delay_s=0.01)

    assert result is False
    assert attempts == 3
    assert target.exists()
    assert "Failed to remove temporary workspace" in caplog.text


def test_persistent_work_dir_is_preserved(tmp_path: pathlib.Path) -> None:
    origin = tmp_path / "origin_repo"
    url, sha = _make_local_git_repo(origin)

    persistent_dir = tmp_path / "user_persistent_work"
    persistent_dir.mkdir()
    fixture = persistent_dir / "keep_me.txt"
    fixture.write_text("important", encoding="utf-8")

    found, planted = r2.run_evaluation(
        seed=2026,
        work_dir=persistent_dir,
        repos=[("demo", url, sha)],
    )

    assert planted == 8
    assert found >= 0
    assert persistent_dir.exists()
    assert fixture.read_text(encoding="utf-8") == "important"
    assert (persistent_dir / "demo").exists()


def test_run_evaluation_temp_workspace_removed_after_run(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    origin = tmp_path / "origin_repo"
    url, sha = _make_local_git_repo(origin)

    isolated_tmp = tmp_path / "isolated_temp_root"
    isolated_tmp.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(isolated_tmp))

    found, planted = r2.run_evaluation(
        seed=2026,
        work_dir=None,
        repos=[("demo", url, sha)],
    )

    assert planted == 8
    assert found >= 0
    assert list(isolated_tmp.iterdir()) == []
