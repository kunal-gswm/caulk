"""Regression tests for Item 2: SAST001 parameter-only findings become MEDIUM severity."""

from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from caulk.cli import EXIT_FINDINGS_BREACH_THRESHOLD, EXIT_SUCCESS_CLEAN, app
from caulk.models import Confidence, Severity
from caulk.scanner import CaulkScanner


def test_sast001_param_only_is_medium_and_traced_input_is_high(tmp_path: Path) -> None:
    """SAST001 without traced user input must be MEDIUM so it does not fail HIGH threshold."""
    mig = tmp_path / "migrations.py"
    mig.write_text(
        "\n".join(
            [
                "from sqlalchemy import text",
                "def normalize(session, table: str):",
                '    return session.execute(text(f"SELECT id FROM {table}")).fetchall()',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    res = CaulkScanner().scan(tmp_path)
    sast = [f for f in res.findings if f.rule_id == "SAST001"]
    assert len(sast) == 1
    assert sast[0].severity == Severity.MEDIUM
    assert sast[0].confidence == Confidence.MEDIUM

    cli_res = CliRunner().invoke(app, ["scan", str(tmp_path), "--severity-threshold", "HIGH"])
    assert cli_res.exit_code == EXIT_SUCCESS_CLEAN

    # Traced HTTP user input must remain HIGH and fail HIGH threshold
    route = tmp_path / "routes.py"
    route.write_text(
        "\n".join(
            [
                "from flask import request",
                "def view(cursor):",
                '    uid = request.args["id"]',
                '    cursor.execute(f"SELECT * FROM users WHERE id = {uid}")',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    res2 = CaulkScanner().scan(tmp_path)
    route_sast = [f for f in res2.findings if f.rule_id == "SAST001" and f.file_path == "routes.py"]
    assert len(route_sast) == 1
    assert route_sast[0].severity == Severity.HIGH
    assert route_sast[0].confidence == Confidence.HIGH

    cli_res2 = CliRunner().invoke(app, ["scan", str(tmp_path), "--severity-threshold", "HIGH"])
    assert cli_res2.exit_code == EXIT_FINDINGS_BREACH_THRESHOLD
