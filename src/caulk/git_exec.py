"""Centralized, hardened Git subprocess execution helpers.

All Git invocations across Caulk must flow through this module so repository-local
configuration (such as `core.fsmonitor`, external diff drivers, pagers, or hooks)
cannot execute arbitrary commands during scanning.
"""

from __future__ import annotations

import functools
import os
import shutil
import subprocess
from collections.abc import Sequence
from pathlib import Path
from typing import Any

_DANGEROUS_GIT_ENV_VARS: tuple[str, ...] = (
    "GIT_EXEC_PATH",
    "GIT_EXTERNAL_DIFF",
    "GIT_CONFIG",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_PAGER",
    "GIT_TEMPLATE_DIR",
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
)

SAFE_GIT_CONFIG_FLAGS: tuple[str, ...] = (
    "-c",
    "core.fsmonitor=false",
    "-c",
    "diff.external=",
    "-c",
    "core.pager=cat",
    "-c",
    "core.hooksPath=",
    "-c",
    "protocol.ext.allow=never",
    "-c",
    "advice.detachedHead=false",
)


@functools.lru_cache(maxsize=1)
def resolve_git_executable() -> str:
    """Resolve the git executable path once for consistent invocation."""
    return shutil.which("git") or "git"


def build_git_env() -> dict[str, str]:
    """Build a sanitized environment for Git subprocesses preserving platform defaults."""
    env = os.environ.copy()
    for var in _DANGEROUS_GIT_ENV_VARS:
        env.pop(var, None)
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def build_git_command(
    repo_path: Path | str,
    args: Sequence[str],
    *,
    no_pager: bool = True,
) -> list[str]:
    """Build a hardened Git command argument list targeting repo_path."""
    cmd: list[str] = [resolve_git_executable(), *SAFE_GIT_CONFIG_FLAGS]
    if no_pager:
        cmd.append("--no-pager")
    cmd.extend(["-C", str(repo_path), *args])
    return cmd


def run_git(
    repo_path: Path | str,
    args: Sequence[str],
    *,
    timeout: float | None = 10.0,
    no_pager: bool = True,
) -> subprocess.CompletedProcess[str]:
    """Execute a synchronous Git command safely without shell interpolation."""
    cmd = build_git_command(repo_path, args, no_pager=no_pager)
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        shell=False,
        timeout=timeout,
        env=build_git_env(),
    )


def run_git_bytes(
    repo_path: Path | str,
    args: Sequence[str],
    *,
    timeout: float | None = 10.0,
    no_pager: bool = True,
) -> subprocess.CompletedProcess[bytes]:
    """Execute a synchronous Git command returning raw bytes without shell interpolation."""
    cmd = build_git_command(repo_path, args, no_pager=no_pager)
    return subprocess.run(
        cmd,
        capture_output=True,
        text=False,
        check=False,
        shell=False,
        timeout=timeout,
        env=build_git_env(),
    )


def popen_git(
    repo_path: Path | str,
    args: Sequence[str],
    *,
    stdin: int | None = None,
    stdout: int | None = subprocess.PIPE,
    stderr: int | None = subprocess.PIPE,
    text: bool = False,
    encoding: str | None = None,
    errors: str | None = None,
    bufsize: int = -1,
    no_pager: bool = True,
) -> subprocess.Popen[Any]:
    """Launch a streaming Git subprocess safely without shell interpolation."""
    cmd = build_git_command(repo_path, args, no_pager=no_pager)
    kwargs: dict[str, Any] = {
        "stdin": stdin,
        "stdout": stdout,
        "stderr": stderr,
        "text": text,
        "bufsize": bufsize,
        "shell": False,
        "env": build_git_env(),
    }
    if text:
        kwargs["encoding"] = encoding or "utf-8"
        kwargs["errors"] = errors or "replace"
    return subprocess.Popen(cmd, **kwargs)
