"""Regression tests for SEC007 ignoring Python type annotations in all positions."""

from __future__ import annotations

from pathlib import Path

from caulk.scanner import CaulkScanner


def test_sec007_ignores_return_annotations_raw_strings_and_pyi_stubs(tmp_path: Path) -> None:
    """SEC007 must ignore string type annotations in return annotations, raw strings, and .pyi stubs."""
    (tmp_path / "typed_returns.py").write_text(
        "\n".join(
            [
                "from typing import Annotated",
                'def get_key() -> "api_key: MasterAPIKey":',
                "    pass",
                "def get_annotated() -> Annotated[str, \"api_key='MasterAPIKey'\"]:",
                "    pass",
                'def check(master_api_key: r"MasterAPIKey") -> "SecretTypeName":',
                "    pass",
                # Real hardcoded secret must still be detected
                'api_key = "real_synthetic_key_998877"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / "stubs.pyi").write_text(
        "\n".join(
            [
                "class Client:",
                '    master_api_key: "MasterAPIKey"',
                '    def auth(self, secret_token: "SecretTokenType") -> "ApiKeyTypeName": ...',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    res = CaulkScanner().scan(tmp_path)
    sec007 = [f for f in res.findings if f.rule_id == "SEC007"]
    assert [(f.file_path, f.line_number) for f in sec007] == [("typed_returns.py", 8)]
