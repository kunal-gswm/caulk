"""Regression tests for Round 3 Item 1: boundary-anchored DUMMY_SUBSTRINGS."""

from __future__ import annotations

from pathlib import Path

from caulk.scanner import CaulkScanner


def test_dummy_substrings_only_match_whole_prefix_or_suffix(tmp_path: Path) -> None:
    """DUMMY_SUBSTRINGS must match only whole value, prefix-, or -suffix, not inside."""
    (tmp_path / "passwords.py").write_text(
        "\n".join(
            [
                # Real-looking secrets containing 'changeme' inside MUST be reported
                'PROD_PASSWORD = "Prod-changeme-9xQ2!"',
                'API_PASSWORD = "xK2changemeP9z"',
                # Boundary-anchored placeholders MUST still be suppressed
                'DEV_SECRET = "change-me-in-production"',
                'DEV_PASSWORD = "PASSWORD-PLACEHOLDER"',
                'CI_SECRET = "ci-release-not-a-real-secret"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    res = CaulkScanner().scan(tmp_path)
    sec007 = [f for f in res.findings if f.rule_id == "SEC007"]
    assert sorted(f.line_number for f in sec007 if f.line_number is not None) == [1, 2]
