"""Centralized, hardened Git subprocess execution helpers.

All Git invocations across Caulk must flow through this module so repository-local
configuration (such as `core.fsmonitor`, external diff drivers, pagers, or hooks)
cannot execute arbitrary commands during scanning.
"""

from __future__ import annotations

import subprocess
from collections.abc import Sequence
from pathlib import Path
from typing import Any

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


def build_git_command(
    repo_path: Path | str,
    args: Sequence[str],
    *,
    no_pager: bool = True,
) -> list[str]:
    """Build a hardened Git command argument list targeting repo_path."""
    cmd: list[str] = ["git", *SAFE_GIT_CONFIG_FLAGS]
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
    }
    if text:
        kwargs["encoding"] = encoding or "utf-8"
        kwargs["errors"] = errors or "replace"
    return subprocess.Popen(cmd, **kwargs)
