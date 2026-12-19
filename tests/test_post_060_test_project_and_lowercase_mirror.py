"""Regression tests for test_project/test_projects/tests_* paths and lowercase mirrored constants."""

from __future__ import annotations

from pathlib import Path

from caulk.models import Confidence, Severity
from caulk.scanner import CaulkScanner


def test_test_project_dirs_downgraded_and_lowercase_mirrored_constants_ignored(
    tmp_path: Path,
) -> None:
    """test_project, test_projects, tests_* downgrade secrets to LOW; X='x' mirrored constants are ignored."""
    for rel_dir in ("test_project", "test_projects", "tests_unit"):
        d = tmp_path / rel_dir
        d.mkdir()
        (d / "settings.py").write_text(
            'SECRET_KEY = "real_looking_synthetic_key_998877"\n',
            encoding="utf-8",
        )

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "notify.py").write_text(
        "\n".join(
            [
                'ACCOUNT_SET_CUSTOMER_PASSWORD = "account_set_customer_password"',
                'ACCOUNT_STAFF_RESET_PASSWORD = "account_staff_reset_password"',
                'API_KEY = "real_looking_synthetic_key_998877"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    res = CaulkScanner().scan(tmp_path)
    by_file = {f.file_path.replace("\\", "/"): f for f in res.findings if f.rule_id == "SEC007"}

    for rel_dir in ("test_project", "test_projects", "tests_unit"):
        path = f"{rel_dir}/settings.py"
        assert path in by_file
        assert by_file[path].severity == Severity.LOW
        assert by_file[path].confidence == Confidence.LOW

    assert "src/notify.py" in by_file
    assert by_file["src/notify.py"].line_number == 3
    assert by_file["src/notify.py"].severity == Severity.MEDIUM
