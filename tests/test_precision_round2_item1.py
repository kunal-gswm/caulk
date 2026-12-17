"""Regression tests for Round 2 Item 1: ensure new filters do not suppress real secrets."""

from __future__ import annotations

from pathlib import Path

from caulk.scanner import CaulkScanner


def test_real_detections_not_suppressed_by_new_filters(tmp_path: Path) -> None:
    """Dotted passwords, values containing your_/goes-here, JWTs, and non-matching db/localhost URIs must be found."""
    (tmp_path / "real_cases.py").write_text(
        "\n".join(
            [
                # Dotted password (must not be treated as dotted config/module path)
                'db_password = "my.secret.pass99"',
                # Values containing "your_" or "goes-here"
                'api_key = "secret_your_prod_key_9988"',
                'auth_token = "tok_goes-here_9988aabb"',
                # JWT
                'jwt_token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"',
                # db and localhost connection strings where user != password
                'LOCAL_URI = "postgresql://appuser:StrongLocalPass99@localhost:5432/app"',
                'DB_URI = "postgresql://svc_user:StrongDbPass99@db:5432/app"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    res = CaulkScanner().scan(tmp_path)
    lines = sorted(f.line_number for f in res.findings if f.line_number is not None)
    assert lines == [1, 2, 3, 4, 5, 6]
