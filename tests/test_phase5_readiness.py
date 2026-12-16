"""Tests for Phase 5 product readiness (SARIF 2.1.0, inline suppressions, pre-commit)."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from caulk.cli import EXIT_FINDINGS_BREACH_THRESHOLD, EXIT_SUCCESS_CLEAN, app
from caulk.scanner import CaulkScanner


def test_cli_sarif_output_and_file_write(tmp_path: Path) -> None:
    (tmp_path / "settings.py").write_text("DEBUG = True\n", encoding="utf-8")
    out_sarif = tmp_path / "caulk.sarif"

    runner = CliRunner()
    res = runner.invoke(
        app, ["scan", str(tmp_path), "--format", "sarif", "--output", str(out_sarif)]
    )
    assert res.exit_code == EXIT_FINDINGS_BREACH_THRESHOLD
    assert out_sarif.is_file()

    sarif = json.loads(out_sarif.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "Caulk"
    assert run["invocations"][0]["executionSuccessful"] is True
    assert len(run["results"]) == 1
    assert run["results"][0]["ruleId"] == "CFG001"
    assert run["results"][0]["level"] == "error"
    assert run["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 1


def test_inline_rule_suppression(tmp_path: Path) -> None:
    app_py = tmp_path / "app.py"
    app_py.write_text(
        "DEBUG = True  # caulk: ignore CFG001 - intentional dev flag\n"
        'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n',
        encoding="utf-8",
    )
    result = CaulkScanner().scan(tmp_path)
    rule_ids = [f.rule_id for f in result.findings]
    assert "CFG001" not in rule_ids
    assert "SEC002" in rule_ids

    # Suppressing all findings makes scan clean
    app_py.write_text("DEBUG = True  # caulk: ignore CFG001\n", encoding="utf-8")
    runner = CliRunner()
    res = runner.invoke(app, ["scan", str(tmp_path)])
    assert res.exit_code == EXIT_SUCCESS_CLEAN


def test_pre_commit_hooks_manifest_exists() -> None:
    hooks_file = Path(".pre-commit-hooks.yaml")
    assert hooks_file.is_file()
    text = hooks_file.read_text(encoding="utf-8")
    assert "id: caulk-scan" in text
    assert "entry: caulk-security scan ." in text
