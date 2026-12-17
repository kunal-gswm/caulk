"""Regression tests for Item 4: SEC002 and SEC005 ignore documented dummy values."""

from __future__ import annotations

from pathlib import Path

from caulk.scanner import CaulkScanner


def test_sec002_and_sec005_ignore_documented_dummy_values(tmp_path: Path) -> None:
    """SEC002 and SEC005 must ignore documented example keys and dummy Slack webhooks."""
    webhook_base = "https://" + "hooks.slack.com/services/"
    (tmp_path / "docs_examples.yml").write_text(
        "\n".join(
            [
                "AWS_ACCESS_KEY_ID: AKIAIOSFODNN7EXAMPLE",
                "AWS_SECRET_ACCESS_KEY: wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                f'SLACK_1 = "{webhook_base}T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX"',
                f'SLACK_2 = "{webhook_base}T1234/B5678/abcdefghijk"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    # Non-documented synthetic AWS key & Slack webhook must still trigger
    (tmp_path / "real_like.py").write_text(
        "\n".join(
            [
                'AWS_ACCESS_KEY_ID = "AKIAFAKEKEY987654321"',
                f'SLACK = "{webhook_base}T9A8B7C6D/B1E2F3G4H/k9m3p7q2r8s4t6v1w5x0"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    res = CaulkScanner().scan(tmp_path)
    sec_findings = [f for f in res.findings if f.rule_id in ("SEC002", "SEC005")]
    assert {(f.rule_id, f.file_path) for f in sec_findings} == {
        ("SEC002", "real_like.py"),
        ("SEC005", "real_like.py"),
    }
