from __future__ import annotations

import pytest

from caulk.git_exec import build_git_env


def test_build_git_env_strips_git_config(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GIT_CONFIG", "/tmp/evil.gitconfig")
    env = build_git_env()
    assert "GIT_CONFIG" not in env
