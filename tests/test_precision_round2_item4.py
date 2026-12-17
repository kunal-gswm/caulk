"""Regression tests for Round 2 Item 4: SEC007 must not flag Python string type annotations."""

from __future__ import annotations

from pathlib import Path

from caulk.scanner import CaulkScanner


def test_sec007_ignores_python_forward_ref_type_annotations(tmp_path: Path) -> None:
    """SEC007 must ignore forward-reference string type annotations like master_api_key: 'MasterAPIKey'."""
    (tmp_path / "annotations.py").write_text(
        "\n".join(
            [
                "class Service:",
                '    master_api_key: "MasterAPIKey"',
                '    environment_api_key: "EnvironmentAPIKey"',
                "",
                'def check(master_api_key: "MasterAPIKey", environment_api_key: "EnvironmentAPIKey") -> None:',
                "    pass",
                "",
                "# Annotated assignment WITH a real secret value must still be detected",
                'api_key: "MasterAPIKey" = "real_secret_value_9988"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    res = CaulkScanner().scan(tmp_path)
    sec007 = [f for f in res.findings if f.rule_id == "SEC007"]
    assert [f.line_number for f in sec007] == [9]
