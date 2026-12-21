from __future__ import annotations

from pathlib import Path

from caulk.models import Confidence, Finding, FindingCategory, Severity
from caulk.scanner import CaulkScanner, adjust_finding_severity_and_confidence


def _make_finding(
    rule_id: str,
    file_path: str,
    severity: Severity,
    category: FindingCategory,
    confidence: Confidence = Confidence.HIGH,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        title=f"Title {rule_id}",
        description="desc",
        severity=severity,
        confidence=confidence,
        category=category,
        file_path=file_path,
        line_number=1,
        evidence="ev",
        impact="impact",
        remediation="remediation",
    )


def test_sast001_to_004_downgrade_in_tests_and_keep_severity_in_src(tmp_path: Path) -> None:
    sast_cases = [
        ("SAST001", Severity.HIGH),
        ("SAST002", Severity.HIGH),
        ("SAST003", Severity.HIGH),
        ("SAST004", Severity.HIGH),
    ]
    test_paths = [
        "tests/test_views.py",
        "conftest.py",
        "test_handler.py",
        "handler_test.py",
        "unittests/test_exec.py",
    ]
    for rule_id, orig_sev in sast_cases:
        for rel in test_paths:
            sev, conf = adjust_finding_severity_and_confidence(
                _make_finding(rule_id, rel, orig_sev, FindingCategory.SAST)
            )
            assert sev == Severity.LOW, f"{rule_id} in {rel} should be LOW"
            assert conf == Confidence.LOW

        prod_sev, _ = adjust_finding_severity_and_confidence(
            _make_finding(rule_id, "src/app.py", orig_sev, FindingCategory.SAST)
        )
        assert prod_sev == orig_sev


def test_sast001_downgrades_in_migrations_alembic_versions_only() -> None:
    for rel in (
        "migrations/0001_init.py",
        "alembic/env.py",
        "alembic/versions/x.py",
        "migrations/versions/132_add_col.py",
    ):
        sev, _ = adjust_finding_severity_and_confidence(
            _make_finding("SAST001", rel, Severity.HIGH, FindingCategory.SAST)
        )
        assert sev == Severity.LOW

    for prod_rel in ("api/versions/x.py", "src/app.py"):
        prod_sev, _ = adjust_finding_severity_and_confidence(
            _make_finding("SAST001", prod_rel, Severity.HIGH, FindingCategory.SAST)
        )
        assert prod_sev == Severity.HIGH


def test_cfg001_downgrades_in_example_demo_and_dev_settings_only() -> None:
    for rel in (
        "example/app.py",
        "examples/run.py",
        "example_app/endpoints.py",
        "samples/server.py",
        "demo/app.py",
        "config/development.py",
        "config/dev.py",
        "config/local.py",
    ):
        sev, _ = adjust_finding_severity_and_confidence(
            _make_finding("CFG001", rel, Severity.HIGH, FindingCategory.CONFIGURATION)
        )
        assert sev == Severity.LOW, f"CFG001 in {rel} should be LOW"

    prod_sev, _ = adjust_finding_severity_and_confidence(
        _make_finding("CFG001", "src/app.py", Severity.HIGH, FindingCategory.CONFIGURATION)
    )
    assert prod_sev == Severity.HIGH


def test_sec003_downgrades_to_medium_in_tests_and_stays_critical_in_src() -> None:
    for rel in ("tests/test_oauth.py", "oauth/tests.py", "conftest.py", "unittests/test_gh.py"):
        sev, _ = adjust_finding_severity_and_confidence(
            _make_finding("SEC003", rel, Severity.CRITICAL, FindingCategory.SECRET)
        )
        assert sev == Severity.MEDIUM, f"SEC003 in {rel} should be MEDIUM"

    prod_sev, _ = adjust_finding_severity_and_confidence(
        _make_finding("SEC003", "src/app.py", Severity.CRITICAL, FindingCategory.SECRET)
    )
    assert prod_sev == Severity.CRITICAL


def test_sec006_and_sec007_k8s_configmap_under_example_sample_demo_vs_prod() -> None:
    for rule_id in ("SEC006", "SEC007"):
        for rel in (
            "examples/k8s/configmap.yaml",
            "demo/kubernetes/app-configmap.yaml",
            "sample/helm/values.yaml",
            "demo/charts/secrets.yaml",
        ):
            sev, _ = adjust_finding_severity_and_confidence(
                _make_finding(
                    rule_id, rel, Severity.MEDIUM, FindingCategory.SECRET, Confidence.MEDIUM
                )
            )
            assert sev == Severity.LOW, f"{rule_id} in {rel} should be LOW"

        # Non-example/sample/demo k8s configmap and src/app.py stay MEDIUM
        for prod_rel in ("k8s/prod/configmap.yaml", "src/app.py"):
            sev, _ = adjust_finding_severity_and_confidence(
                _make_finding(
                    rule_id, prod_rel, Severity.MEDIUM, FindingCategory.SECRET, Confidence.MEDIUM
                )
            )
            assert sev == Severity.MEDIUM, f"{rule_id} in {prod_rel} should stay MEDIUM"


def test_sec002_and_sec005_stay_undowngraded_and_sast002_e2e(tmp_path: Path) -> None:
    for rule_id, orig in (("SEC002", Severity.CRITICAL), ("SEC005", Severity.HIGH)):
        sev, _ = adjust_finding_severity_and_confidence(
            _make_finding(rule_id, "tests/test_keys.py", orig, FindingCategory.SECRET)
        )
        assert sev == Severity.MEDIUM
        prod_sev, _ = adjust_finding_severity_and_confidence(
            _make_finding(rule_id, "src/keys.py", orig, FindingCategory.SECRET)
        )
        assert prod_sev == orig

    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_cmd.py").write_text(
        'from flask import request\nimport subprocess\ndef f():\n    subprocess.run(request.args.get("c"), shell=True)\n',
        encoding="utf-8",
    )
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text(
        'from flask import request\nimport subprocess\ndef f():\n    subprocess.run(request.args.get("c"), shell=True)\n',
        encoding="utf-8",
    )
    res = CaulkScanner().scan(tmp_path)
    sast002 = {f.file_path: f.severity for f in res.findings if f.rule_id == "SAST002"}
    assert sast002["tests/test_cmd.py"] == Severity.LOW
    assert sast002["src/app.py"] == Severity.HIGH
