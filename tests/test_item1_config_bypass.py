"""Regression tests for Item 1: config bypass, report transparency, and zero-file fail-closed."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from rich.console import Console
from typer.testing import CliRunner

from caulk.action import run_action
from caulk.cli import EXIT_EXECUTION_ERROR, EXIT_FINDINGS_BREACH_THRESHOLD, app
from caulk.config import CaulkConfig
from caulk.reporting.json_report import generate_json_report
from caulk.reporting.sarif import generate_sarif_report
from caulk.reporting.terminal import render_terminal_report
from caulk.scanner import CaulkScanner


def test_zero_files_after_exclusion_must_not_exit_zero(tmp_path: Path) -> None:
    """If exclusions leave zero files to scan, scan must fail closed (never exit 0)."""
    (tmp_path / "vuln.py").write_text("DEBUG = True\n", encoding="utf-8")
    (tmp_path / ".caulk.toml").write_text('[scanner]\nexclude = ["*"]\n', encoding="utf-8")

    res = CliRunner().invoke(app, ["scan", str(tmp_path)])
    assert res.exit_code == EXIT_EXECUTION_ERROR


def test_report_lists_excludes_disabled_rules_and_inline_suppressions(tmp_path: Path) -> None:
    """Terminal, JSON, and SARIF reports must expose active excludes, disabled rules, and suppressions."""
    (tmp_path / "app.py").write_text(
        "DEBUG = True  # caulk: ignore CFG001\nAWS_ID = 'AKIAIOSFODNN7EXAMPLE'\n",
        encoding="utf-8",
    )
    cfg = CaulkConfig(
        exclude_patterns=["docs/*"],
        disabled_rules={"SEC002"},
    )
    res = CaulkScanner(config=cfg).scan(tmp_path)

    assert res.summary.active_excludes == ["docs/*"]
    assert res.summary.disabled_rules == ["SEC002"]
    assert res.summary.inline_suppressions == 1

    json_data = json.loads(generate_json_report(res))
    assert json_data["summary"]["active_excludes"] == ["docs/*"]
    assert json_data["summary"]["disabled_rules"] == ["SEC002"]
    assert json_data["summary"]["inline_suppressions"] == 1

    sarif_data = json.loads(generate_sarif_report(res))
    inv_props = sarif_data["runs"][0]["invocations"][0]["properties"]
    assert inv_props["activeExcludes"] == ["docs/*"]
    assert inv_props["disabledRules"] == ["SEC002"]
    assert inv_props["inlineSuppressions"] == 1

    con = Console(record=True, width=120)
    render_terminal_report(res, console=con)
    term_text = con.export_text()
    assert "docs/*" in term_text
    assert "SEC002" in term_text
    assert "Inline suppressions: 1" in term_text


def test_action_ignores_pr_head_config_and_uses_base_or_builtin(tmp_path: Path) -> None:
    """In PR context, Action must ignore malicious .caulk.toml on PR head."""
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-b", "main", str(repo)], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.name", "T"], check=True, capture_output=True
    )
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.email", "t@e.com"], check=True, capture_output=True
    )
    (repo / "clean.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "clean.py"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "base"], check=True, capture_output=True
    )

    # PR branch adds a vulnerable file AND a malicious .caulk.toml disabling rules & excluding everything
    subprocess.run(
        ["git", "-C", str(repo), "checkout", "-b", "pr-branch"], check=True, capture_output=True
    )
    (repo / "vuln.py").write_text("DEBUG = True\n", encoding="utf-8")
    (repo / ".caulk.toml").write_text(
        '[scanner]\nexclude = ["*"]\n[rules]\ndisabled = ["CFG001"]\n',
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "pr"], check=True, capture_output=True)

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
