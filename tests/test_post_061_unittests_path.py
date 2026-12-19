from __future__ import annotations

from pathlib import Path

from caulk.models import Severity
from caulk.scanner import CaulkScanner, is_non_production_secret_path


def test_unittests_unittest_and_testing_py_downgrade_to_low(tmp_path: Path) -> None:
    assert is_non_production_secret_path("unittests/scans/x.json")
    assert is_non_production_secret_path("unittest/fixtures/x.json")
    assert is_non_production_secret_path("backend/common/testing.py")
    assert not is_non_production_secret_path("src/app.py")

    (tmp_path / "unittests" / "scans").mkdir(parents=True)
    pem_body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7"
    (tmp_path / "unittests" / "scans" / "x.json").write_text(
        f'{{"key": "-----BEGIN PRIVATE KEY-----\\n{pem_body}\\n-----END PRIVATE KEY-----"}}\n',
        encoding="utf-8",
    )
    (tmp_path / "backend" / "common").mkdir(parents=True)
    (tmp_path / "backend" / "common" / "testing.py").write_text(
        'PASSWORD = "RealLookingSecret99!"\n', encoding="utf-8"
    )
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text(
        f'KEY = "-----BEGIN PRIVATE KEY-----\\n{pem_body}\\n-----END PRIVATE KEY-----"\n',
        encoding="utf-8",
    )

    summary = CaulkScanner().scan(tmp_path)
    sec001 = {f.file_path: f for f in summary.findings if f.rule_id == "SEC001"}
    sec007 = {f.file_path: f for f in summary.findings if f.rule_id == "SEC007"}

    assert sec001["unittests/scans/x.json"].severity == Severity.LOW
    assert sec001["src/app.py"].severity == Severity.CRITICAL
    assert sec007["backend/common/testing.py"].severity == Severity.LOW
