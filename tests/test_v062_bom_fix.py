from __future__ import annotations

from pathlib import Path

from caulk.models import Severity
from caulk.scanner import CaulkScanner


def test_utf8_bom_python_file_parses_and_reports_sast002(tmp_path: Path) -> None:
    target = tmp_path / "bom_handler.py"
    code = (
        "\ufeff"
        "from flask import request\n"
        "import subprocess\n\n"
        "def run_cmd() -> None:\n"
        '    cmd = request.args.get("cmd")\n'
        "    subprocess.run(cmd, shell=True)\n"
    )
    target.write_bytes(code.encode("utf-8"))

    result = CaulkScanner().scan(tmp_path)
    assert result.summary.is_complete is True
    assert result.errors == []
    sast002 = [f for f in result.findings if f.rule_id == "SAST002"]
    assert len(sast002) == 1
    assert sast002[0].severity == Severity.HIGH
    assert sast002[0].line_number == 6
