"""Regression tests for SEC007 ignoring ENV_X = 'X' mirrored constants and $$ / ${} values."""

from __future__ import annotations

from pathlib import Path

from caulk.scanner import CaulkScanner


def test_sec007_ignores_env_prefixed_mirrored_constants_and_shell_vars(tmp_path: Path) -> None:
    """SEC007 must ignore ENV_X='X' and values containing $$ or ${...}, while flagging real keys."""
    (tmp_path / "settings.py").write_text(
        "\n".join(
            [
                'ENV_DEFAULT_USER_PASSWORD = "DEFAULT_USER_PASSWORD"',
                'PASSWORD = "app-screenshots-$$"',
                'API_KEY = "bearer-${API_KEY_VALUE}"',
                # Real secrets must still be detected
                'ENV_REAL_API_KEY = "real_synthetic_secret_998877"',
                'PROD_PASSWORD = "RealPassword99!$"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    (tmp_path / "run.sh").write_text(
        'PASSWORD="app-screenshots-$$"\n',
        encoding="utf-8",
    )

    res = CaulkScanner().scan(tmp_path)
    sec007 = [f for f in res.findings if f.rule_id == "SEC007"]
    assert [(f.file_path, f.line_number) for f in sec007] == [
        ("settings.py", 4),
        ("settings.py", 5),
    ]
