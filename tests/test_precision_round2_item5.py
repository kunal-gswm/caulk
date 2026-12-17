"""Regression tests for Round 2 Item 5: SEC007 ignores os.environ refs and mirrored constants."""

from __future__ import annotations

from pathlib import Path

from caulk.scanner import CaulkScanner


def test_sec007_ignores_os_environ_refs_and_mirrored_constants(tmp_path: Path) -> None:
    """SEC007 must ignore os.environ/VAR_NAME and values mirroring their key as UPPER_SNAKE."""
    (tmp_path / "mappings.py").write_text(
        "\n".join(
            [
                'api_key = "os.environ/OPENAI_API_KEY"',
                'wandb_api_key = "os.environ/WANDB_KEY"',
                'CONFIG = {"preventEmailPassword": "PREVENT_EMAIL_PASSWORD"}',
                # Real secrets must still be detected
                'SECRET_KEY = "sk_test_real_synthetic_998877"',
                'api_key = "UNRELATED_SECRET_VALUE_9988"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    res = CaulkScanner().scan(tmp_path)
    sec007 = [f for f in res.findings if f.rule_id == "SEC007"]
    assert sorted(f.line_number for f in sec007 if f.line_number is not None) == [4, 5]
