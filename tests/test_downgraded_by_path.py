"""Tests for downgraded_by_path summary counts across JSON, SARIF, and terminal outputs."""

from __future__ import annotations

import json
from io import StringIO
from pathlib import Path

from rich.console import Console

from caulk.reporting.sarif import generate_sarif_report
from caulk.reporting.terminal import render_terminal_report
from caulk.scanner import CaulkScanner


def test_downgraded_by_path_counts_in_json_sarif_and_terminal(tmp_path: Path) -> None:
    """Path-downgraded findings must be counted per rule in JSON, SARIF, and terminal summaries."""
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_a.py").write_text(
        'API_KEY = "real_looking_synthetic_key_998877"\n',
        encoding="utf-8",
    )
    (tmp_path / "tests" / "test_b.py").write_text(
        'SECRET_KEY = "another_synthetic_key_887766"\n',
        encoding="utf-8",
    )
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "db.yml").write_text(
        "url: postgres://admin:RealPass99@db.prod.internal:5432/app\n",
        encoding="utf-8",
    )

    result = CaulkScanner().scan(tmp_path)
    assert result.summary.downgraded_by_path == {"SEC006": 1, "SEC007": 2}

    json_doc = result.to_dict()
    assert json_doc["summary"]["downgraded_by_path"] == {"SEC006": 1, "SEC007": 2}

    sarif_doc = json.loads(generate_sarif_report(result))
    props = sarif_doc["runs"][0]["invocations"][0]["properties"]
    assert props["downgraded_by_path"] == {"SEC006": 1, "SEC007": 2}

    buf = StringIO()
    con = Console(file=buf, force_terminal=False, width=120)
    render_terminal_report(result, console=con)
    term_out = buf.getvalue()
    assert "downgraded_by_path" in term_out or "Downgraded by path" in term_out
    assert "SEC006=1" in term_out
    assert "SEC007=2" in term_out
