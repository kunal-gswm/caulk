from __future__ import annotations

from pathlib import Path

from caulk.models import Severity
from caulk.scanner import CaulkScanner


def test_sec007_reports_6_to_11_char_plausible_secrets_at_medium(tmp_path: Path) -> None:
    target = tmp_path / "settings.py"
    content = (
        'DB_PASSWORD = "Winter26!"\n'
        'USER_PASSWORD = "hunter2024"\n'
        'ANNOTATED_PASSWORD: str = "Winter26!"\n'
        'LONG_PASSWORD = "RealSecretValue99!"\n'
        'PLACEHOLDER_PW = "changeme"\n'
        'TOO_SHORT = "Ab1!x"\n'
    )
    target.write_text(content, encoding="utf-8")

    summary = CaulkScanner().scan(tmp_path)
    by_line = {f.line_number: f for f in summary.findings if f.rule_id == "SEC007"}

    assert 1 in by_line
    assert by_line[1].rule_id == "SEC007"
    assert by_line[1].severity == Severity.MEDIUM

    assert 2 in by_line
    assert by_line[2].rule_id == "SEC007"
    assert by_line[2].severity == Severity.MEDIUM

    assert 3 in by_line
    assert by_line[3].rule_id == "SEC007"
    assert by_line[3].severity == Severity.MEDIUM

    assert 4 in by_line
    assert by_line[4].rule_id == "SEC007"
    assert by_line[4].severity == Severity.MEDIUM

    assert 5 not in by_line
    assert 6 not in by_line
