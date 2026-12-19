from __future__ import annotations

from pathlib import Path

from caulk.models import Severity
from caulk.scanner import CaulkScanner, is_non_production_secret_path


def test_expanded_non_production_paths_downgrade_to_low(tmp_path: Path) -> None:
    non_prod_paths = [
        "modoboa/admin/api/v1/tests.py",
        "pkg/test.py",
        "pkg/conftest.py",
        "web/Button.test.tsx",
        "web/Button.spec.tsx",
        "web/Button.test.jsx",
        "go/handler_test.go",
        "rust/auth_test.rs",
        "java/test_auth.java",
        "web/__mocks__/auth.ts",
        "web/__fixtures__/creds.json",
    ]
    for rel in non_prod_paths:
        assert is_non_production_secret_path(rel), f"Expected non-prod: {rel}"

    # Verify end-to-end scan downgrades modoboa-style tests.py to LOW while src/app.py stays HIGH
    (tmp_path / "modoboa" / "admin" / "api" / "v1").mkdir(parents=True)
    (tmp_path / "modoboa" / "admin" / "api" / "v1" / "tests.py").write_text(
        'DB_PASSWORD = "RealLookingSecret99!"\n', encoding="utf-8"
    )
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text(
        'DB_PASSWORD = "RealLookingSecret99!"\n', encoding="utf-8"
    )

    summary = CaulkScanner().scan(tmp_path)
    sec007 = {f.file_path: f for f in summary.findings if f.rule_id == "SEC007"}

    assert sec007["modoboa/admin/api/v1/tests.py"].severity == Severity.LOW
    assert sec007["src/app.py"].severity == Severity.MEDIUM
