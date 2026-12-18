"""Regression tests for SEC008 requiring plausible credentials in tracked .env files."""

from __future__ import annotations

import subprocess
from pathlib import Path

from caulk.scanner import CaulkScanner


def test_sec008_reports_tracked_env_only_with_plausible_credential(tmp_path: Path) -> None:
    """Tracked .env without plausible credentials must not be reported; tracked .env with one must."""
    subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.email", "test@example.com"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "config", "user.name", "Test"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )

    (tmp_path / ".env").write_text("ADDRESS=setup.mailu.io\nVERSION=master\n", encoding="utf-8")
    (tmp_path / "prod").mkdir()
    (tmp_path / "prod" / ".env").write_text(
        "API_KEY=tracked_env_secret_998877\n",
        encoding="utf-8",
    )
    subprocess.run(
        ["git", "add", ".env", "prod/.env"], cwd=tmp_path, check=True, capture_output=True
    )
    subprocess.run(["git", "commit", "-m", "init"], cwd=tmp_path, check=True, capture_output=True)

    res = CaulkScanner().scan(tmp_path)
    sec008 = [f for f in res.findings if f.rule_id == "SEC008"]
    assert [f.file_path.replace("\\", "/") for f in sec008] == ["prod/.env"]


def test_tracked_env_with_database_url_is_reported(tmp_path: Path) -> None:
    """A tracked .env with a realistic DATABASE_URL credential must be reported by SEC006 or SEC008."""
    subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.email", "test@example.com"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "config", "user.name", "Test"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )

    (tmp_path / ".env").write_text(
        "DATABASE_URL=postgres://user:RealSyntheticPass99!@db.example.org/app\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "add", ".env"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=tmp_path, check=True, capture_output=True)

    res = CaulkScanner().scan(tmp_path)
    matched = [f for f in res.findings if f.rule_id in ("SEC006", "SEC008")]
    assert matched, "Expected SEC006 or SEC008 finding on tracked .env with DATABASE_URL"
