from __future__ import annotations

from pathlib import Path

from caulk.scanner import CaulkScanner


def test_sec007_ignores_doctest_prompt_lines_but_flags_real_code(tmp_path: Path) -> None:
    target = tmp_path / "client.py"
    target.write_text(
        "def init_client() -> None:\n"
        '    """Initialize the client.\n'
        "\n"
        '    >>> init_client(api_key="4AkeAPIk3Y")\n'
        "    >>> connect(\n"
        '    ...     api_key="4AkeAPIk3Y2"\n'
        "    ... )\n"
        '    """\n'
        '    API_KEY = "RealSecretValue99!"\n',
        encoding="utf-8",
    )

    summary = CaulkScanner().scan(tmp_path)
    sec007 = [f for f in summary.findings if f.rule_id == "SEC007"]
    assert [f.line_number for f in sec007] == [9]
