"""Regression tests for PR security boundary and rule precision audit items 1-6."""

from __future__ import annotations

import io
import json
import os
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from caulk.action import run_action
from caulk.cli import EXIT_FINDINGS_BREACH_THRESHOLD, EXIT_USAGE_ERROR, app
from caulk.discovery import DiscoveredFile
from caulk.rules.base import ScanContext
from caulk.rules.configuration import DockerfileSecretExposureRule
from caulk.scanner import CaulkScanner


def _init_git_repo(repo: Path) -> None:
    subprocess.run(["git", "init", "-b", "main", str(repo)], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.name", "Test"], check=True, capture_output=True
    )
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.email", "test@example.com"],
        check=True,
        capture_output=True,
    )


def test_history_scan_honors_no_config(tmp_path: Path) -> None:
    """Item 1a: `caulk-security history scan --no-config` must ignore repo .caulk.toml."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_git_repo(repo)
    (repo / ".caulk.toml").write_text('[scanner]\nexclude = ["*"]\n', encoding="utf-8")
    (repo / "secret.py").write_text(
        'AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"\n', encoding="utf-8"
    )
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True
    )

    res = CliRunner().invoke(
        app,
        ["history", "scan", str(repo), "--no-config", "--format", "json"],
    )
    assert res.exit_code == EXIT_FINDINGS_BREACH_THRESHOLD
    data = json.loads(res.stdout)
    assert data["summary"]["total_findings"] >= 1


def test_action_scan_history_uses_trusted_config_on_pr(tmp_path: Path) -> None:
    """Item 1b: In PR context, scan-history must ignore PR-head .caulk.toml."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_git_repo(repo)
    (repo / "clean.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "clean.py"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "base"], check=True, capture_output=True
    )

    subprocess.run(
        ["git", "-C", str(repo), "checkout", "-b", "pr-branch"], check=True, capture_output=True
    )
    (repo / ".caulk.toml").write_text('[scanner]\nexclude = ["*"]\n', encoding="utf-8")
    (repo / "leak.py").write_text('AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"\n', encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "pr leak"], check=True, capture_output=True
    )

    out_file = tmp_path / "out.txt"
    sum_file = tmp_path / "sum.md"
    env = {
        "INPUT_PATH": ".",
        "INPUT_SEVERITY_THRESHOLD": "HIGH",
        "INPUT_CHECK_VULNS": "false",
        "INPUT_SCAN_HISTORY": "true",
        "INPUT_PYTHON_VERSION": "3.12",
        "GITHUB_WORKSPACE": str(repo),
        "GITHUB_EVENT_NAME": "pull_request",
        "GITHUB_BASE_REF": "main",
        "GITHUB_OUTPUT": str(out_file),
        "GITHUB_STEP_SUMMARY": str(sum_file),
        "RUNNER_TEMP": str(tmp_path),
    }
    code = run_action(environ=env)
    assert code == EXIT_FINDINGS_BREACH_THRESHOLD


def test_action_pr_rejects_config_inside_checkout_and_symlink(tmp_path: Path) -> None:
    """Item 2: In PR context, reject INPUT_CONFIG inside the scanned checkout (resolving symlinks)."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_git_repo(repo)
    (repo / "clean.py").write_text("x = 1\n", encoding="utf-8")
    (repo / ".caulk.toml").write_text('[scanner]\nexclude = ["*"]\n', encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "base"], check=True, capture_output=True
    )

    out_file = tmp_path / "out.txt"
    sum_file = tmp_path / "sum.md"
    base_env = {
        "INPUT_PATH": ".",
        "INPUT_SEVERITY_THRESHOLD": "HIGH",
        "INPUT_CHECK_VULNS": "false",
        "INPUT_SCAN_HISTORY": "false",
        "INPUT_PYTHON_VERSION": "3.12",
        "GITHUB_WORKSPACE": str(repo),
        "GITHUB_EVENT_NAME": "pull_request",
        "GITHUB_BASE_REF": "main",
        "GITHUB_OUTPUT": str(out_file),
        "GITHUB_STEP_SUMMARY": str(sum_file),
        "RUNNER_TEMP": str(tmp_path),
    }

    # Direct path inside checkout
    err1 = io.StringIO()
    code1 = run_action(environ={**base_env, "INPUT_CONFIG": ".caulk.toml"}, stderr=err1)
    assert code1 == EXIT_USAGE_ERROR

    # Symlink outside checkout pointing into checkout
    symlink_cfg = tmp_path / "symlink_cfg.toml"
    try:
        os.symlink(repo / ".caulk.toml", symlink_cfg)
    except OSError:
        pytest.skip("Symlink creation requires elevated privileges on this Windows host")

    err2 = io.StringIO()
    code2 = run_action(environ={**base_env, "INPUT_CONFIG": str(symlink_cfg)}, stderr=err2)
    assert code2 == EXIT_USAGE_ERROR


def test_cfg004_prefixed_env_and_safe_files(tmp_path: Path) -> None:
    """Item 3: CFG004 must catch `COPY prod.env` and `COPY app.env`, not `.env.example` or `id_rsa.pub`."""
    df = tmp_path / "Dockerfile"
    df.write_text(
        "\n".join(
            [
                "FROM python:3.12-slim",
                "COPY prod.env /app/prod.env",
                "COPY app.env /app/",
                "COPY .env.example /app/.env.example",
                "COPY id_rsa.pub /root/.ssh/id_rsa.pub",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    from caulk.config import CaulkConfig
    from caulk.discovery import discover_project

    inv = discover_project(tmp_path)
    ctx = ScanContext(inventory=inv, config=CaulkConfig())
    rule = DockerfileSecretExposureRule()
    dfile = DiscoveredFile(path=df, rel_path="Dockerfile", size_bytes=df.stat().st_size)
    findings = rule.scan_file(dfile, ctx)

    lines = [f.line_number for f in findings]
    assert lines == [2, 3]


def test_cfg001_ignores_asyncio_run_debug(tmp_path: Path) -> None:
    """Item 4: CFG001 must not flag `asyncio.run(..., debug=True)`."""
    app_py = tmp_path / "async_entry.py"
    app_py.write_text(
        "import asyncio\n\nasync def main():\n    pass\n\nasyncio.run(main(), debug=True)\n",
        encoding="utf-8",
    )
    res = CaulkScanner().scan(tmp_path)
    cfg001 = [f for f in res.findings if f.rule_id == "CFG001"]
    assert cfg001 == []

    # Real Flask app.run(debug=True) must still be flagged
    flask_py = tmp_path / "web.py"
    flask_py.write_text("app.run(debug=True)\n", encoding="utf-8")
    res2 = CaulkScanner().scan(tmp_path)
    assert any(f.rule_id == "CFG001" and f.file_path == "web.py" for f in res2.findings)


def test_action_pr_ignores_inline_suppressions_added_in_pr(tmp_path: Path) -> None:
    """Item 5: In PR context, findings suppressed by ignore comments added in that PR must still fail."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_git_repo(repo)
    (repo / "legacy.py").write_text("DEBUG = True  # caulk: ignore CFG001\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "base"], check=True, capture_output=True
    )

    subprocess.run(
        ["git", "-C", str(repo), "checkout", "-b", "pr-branch"], check=True, capture_output=True
    )
    (repo / "pr_vuln.py").write_text("DEBUG = True  # caulk: ignore CFG001\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "pr adds suppressed vuln"],
        check=True,
        capture_output=True,
    )

    out_file = tmp_path / "out.txt"
    sum_file = tmp_path / "sum.md"
    env = {
        "INPUT_PATH": ".",
        "INPUT_SEVERITY_THRESHOLD": "HIGH",
        "INPUT_CHECK_VULNS": "false",
        "INPUT_SCAN_HISTORY": "false",
        "INPUT_PYTHON_VERSION": "3.12",
        "GITHUB_WORKSPACE": str(repo),
        "GITHUB_EVENT_NAME": "pull_request",
        "GITHUB_BASE_REF": "main",
        "GITHUB_OUTPUT": str(out_file),
        "GITHUB_STEP_SUMMARY": str(sum_file),
        "RUNNER_TEMP": str(tmp_path),
    }
    code = run_action(environ=env)
    assert code == EXIT_FINDINGS_BREACH_THRESHOLD


def test_action_warns_when_base_config_unreadable(tmp_path: Path) -> None:
    """Item 6: Warn when base branch config cannot be read (e.g. shallow PR checkout)."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_git_repo(repo)
    (repo / "clean.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "only head"], check=True, capture_output=True
    )

    out_file = tmp_path / "out.txt"
    sum_file = tmp_path / "sum.md"
    err_stream = io.StringIO()
    env = {
        "INPUT_PATH": ".",
        "INPUT_SEVERITY_THRESHOLD": "HIGH",
        "INPUT_CHECK_VULNS": "false",
        "INPUT_SCAN_HISTORY": "false",
        "INPUT_PYTHON_VERSION": "3.12",
        "GITHUB_WORKSPACE": str(repo),
        "GITHUB_EVENT_NAME": "pull_request",
        "GITHUB_BASE_REF": "nonexistent-base",
        "GITHUB_OUTPUT": str(out_file),
        "GITHUB_STEP_SUMMARY": str(sum_file),
        "RUNNER_TEMP": str(tmp_path),
    }
    run_action(environ=env, stderr=err_stream)
    stderr_text = err_stream.getvalue().lower()
    assert "warning" in stderr_text
    assert "fetch-depth" in stderr_text
