"""Tests for PR 1b: --format agent (schema 1.0), completeness parity, truncation, and redaction."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from caulk.cli import app
from caulk.models import Confidence, Finding, FindingCategory, ScanResult, ScanSummary, Severity
from caulk.reporting.agent import (
    AGENT_SCHEMA_PATH,
    generate_agent_report,
    validate_agent_output,
)
from caulk.reporting.json_report import generate_json_report
from caulk.reporting.sarif import generate_sarif_report
from caulk.scanner import CaulkScanner


def test_agent_schema_file_exists_and_valid_json() -> None:
    assert AGENT_SCHEMA_PATH.is_file()
    schema = json.loads(AGENT_SCHEMA_PATH.read_text(encoding="utf-8"))
    assert schema["$schema"].startswith("https://json-schema.org/")
    assert "schema_version" in schema["properties"]


def test_legacy_formats_and_exit_codes_unchanged(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("def f(x):\n    return eval(x)\n", encoding="utf-8")
    res = CaulkScanner().scan(tmp_path)

    json_out = generate_json_report(res)
    parsed = json.loads(json_out)
    assert "schema_version" not in parsed
    assert "not_checked_records" not in parsed
    assert "scope_fully_inspected" not in parsed
    assert "finding_id" not in json_out

    sarif_out = generate_sarif_report(res)
    assert "finding_id" not in sarif_out

    runner = CliRunner()
    assert (
        runner.invoke(
            app, ["scan", str(tmp_path), "--offline", "--severity-threshold", "CRITICAL"]
        ).exit_code
        == 0
    )
    assert (
        runner.invoke(
            app, ["scan", str(tmp_path), "--offline", "--severity-threshold", "MEDIUM"]
        ).exit_code
        == 1
    )
    assert runner.invoke(app, ["scan", str(tmp_path), "--format", "invalid"]).exit_code == 2
    (tmp_path / "bad.py").write_text("def broken(:\n", encoding="utf-8")
    assert (
        runner.invoke(
            app, ["scan", str(tmp_path), "--offline", "--severity-threshold", "CRITICAL"]
        ).exit_code
        == 3
    )


def test_completeness_parity_and_whole_repo_inspected_synthetic(tmp_path: Path) -> None:
    # 1. Clean repo with binary file + built-in exclusion -> scope_fully_inspected=True, whole_repo_inspected=False (offline),
    #    and when advisories enabled (mocked/clean), whole_repo_inspected=True!
    repo1 = tmp_path / "repo1"
    repo1.mkdir()
    (repo1 / "app.py").write_text("x = 1\n", encoding="utf-8")
    (repo1 / "logo.bin").write_bytes(b"\x00\x01\x02binary")
    (repo1 / "node_modules").mkdir()
    (repo1 / "node_modules" / "ignored.js").write_text("x = 1\n", encoding="utf-8")

    r1 = CaulkScanner().scan(repo1)
    d1 = json.loads(generate_agent_report(r1, root_path=repo1))
    validate_agent_output(d1)
    assert d1["scope_fully_inspected"] is r1.summary.is_complete is True
    # Offline mode skipped DEP003 -> check_not_run -> whole_repo_inspected is False
    assert d1["whole_repo_inspected"] is False
    assert d1["not_checked_counts"]["unsupported_type"] == 1
    assert d1["not_checked_counts"]["check_not_run"] == 1

    # 2. User exclusion flips whole_repo_inspected=False while keeping scope_fully_inspected=True
    repo2 = tmp_path / "repo2"
    repo2.mkdir()
    (repo2 / "app.py").write_text("x = 1\n", encoding="utf-8")
    (repo2 / "secret_notes.txt").write_text("hello\n", encoding="utf-8")
    (repo2 / ".caulk.toml").write_text(
        '[scanner]\nexclude = ["secret_notes.txt"]\n', encoding="utf-8"
    )
    runner = CliRunner()
    res_cli = runner.invoke(app, ["scan", str(repo2), "--offline", "--format", "agent"])
    assert res_cli.exit_code == 0, res_cli.output
    d2 = json.loads(res_cli.output)
    validate_agent_output(d2)
    assert d2["scope_fully_inspected"] is True
    assert d2["whole_repo_inspected"] is False
    assert d2["not_checked_counts"]["excluded_by_config"] >= 1

    # 3. Oversized data (.json) -> notice, scope_fully_inspected=True, whole_repo_inspected=False
    repo3 = tmp_path / "repo3"
    repo3.mkdir()
    (repo3 / "app.py").write_text("x = 1\n", encoding="utf-8")
    (repo3 / "big.json").write_bytes(b"{}" + b" " * (5 * 1024 * 1024 + 100))
    r3 = CaulkScanner().scan(repo3)
    d3 = json.loads(generate_agent_report(r3, root_path=repo3))
    assert d3["scope_fully_inspected"] is r3.summary.is_complete is True
    assert d3["whole_repo_inspected"] is False
    assert d3["not_checked_counts"]["size_limit"] == 1

    # 4. Oversized production .py -> scope_fully_inspected=False == is_complete
    repo4 = tmp_path / "repo4"
    repo4.mkdir()
    (repo4 / "big.py").write_bytes(b"# " + b"a" * (5 * 1024 * 1024 + 100))
    r4 = CaulkScanner().scan(repo4)
    d4 = json.loads(generate_agent_report(r4, root_path=repo4))
    assert d4["scope_fully_inspected"] is r4.summary.is_complete is False
    assert d4["whole_repo_inspected"] is False

    # 5. Jinja .py template -> notice, scope_fully_inspected=True
    repo5 = tmp_path / "repo5"
    repo5.mkdir()
    (repo5 / "tmpl.py").write_text(
        "{% if cookiecutter.flag %}\nx = 1\n{% endif %}\n", encoding="utf-8"
    )
    r5 = CaulkScanner().scan(repo5)
    d5 = json.loads(generate_agent_report(r5, root_path=repo5))
    assert d5["scope_fully_inspected"] is r5.summary.is_complete is True
    assert d5["not_checked_counts"]["parse_failure"] == 1

    # 6. Test-path AST error vs prod AST error
    repo6 = tmp_path / "repo6"
    (repo6 / "tests").mkdir(parents=True)
    (repo6 / "tests" / "bad_test.py").write_text("def broken(:\n", encoding="utf-8")
    r6 = CaulkScanner().scan(repo6)
    d6 = json.loads(generate_agent_report(r6, root_path=repo6))
    assert d6["scope_fully_inspected"] is r6.summary.is_complete is True
    assert d6["whole_repo_inspected"] is False

    repo7 = tmp_path / "repo7"
    repo7.mkdir()
    (repo7 / "bad.py").write_text("def broken(:\n", encoding="utf-8")
    r7 = CaulkScanner().scan(repo7)
    d7 = json.loads(generate_agent_report(r7, root_path=repo7))
    assert d7["scope_fully_inspected"] is r7.summary.is_complete is False

    # 7. Empty / 0 scannable files -> scope_fully_inspected=False == is_complete
    repo8 = tmp_path / "repo8"
    repo8.mkdir()
    r8 = CaulkScanner().scan(repo8)
    d8 = json.loads(generate_agent_report(r8, root_path=repo8))
    assert d8["scope_fully_inspected"] is r8.summary.is_complete is False


@pytest.mark.skipif(
    sys.platform == "win32", reason="Symlinks require elevated privileges on Windows"
)
def test_symlink_parity(tmp_path: Path) -> None:
    outside = tmp_path / "outside.py"
    outside.write_text("x = 1\n", encoding="utf-8")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    os.symlink(outside, repo / "link.py")
    r = CaulkScanner().scan(repo)
    d = json.loads(generate_agent_report(r, root_path=repo))
    assert d["scope_fully_inspected"] is r.summary.is_complete is False
    assert d["not_checked_counts"]["check_not_run"] >= 1


def test_counts_before_truncation_and_gating_parity(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text(
        "def f(x, y):\n    a = eval(x)\n    b = eval(y)\n    return a, b\n",
        encoding="utf-8",
    )
    (tmp_path / "requirements.txt").write_text("requests\n", encoding="utf-8")
    runner = CliRunner()
    res = runner.invoke(
        app,
        [
            "scan",
            str(tmp_path),
            "--offline",
            "--format",
            "agent",
            "--max-findings",
            "1",
            "--severity-threshold",
            "MEDIUM",
        ],
    )
    assert res.exit_code == 1
    data = json.loads(res.output)
    validate_agent_output(data)
    assert data["max_findings"] == 1
    assert data["truncated"] is True
    assert len(data["findings"]) == 1
    # DEP001 is LOW (omitted by default), SAST003 x2 are MEDIUM -> 2 MEDIUM total, 1 omitted
    assert data["counts"]["medium"] == 2
    assert data["counts"]["low"] == 1
    assert data["findings_omitted"] == 1

    # With --include-low, LOW is included in findings and counted in truncation
    res_low = runner.invoke(
        app,
        [
            "scan",
            str(tmp_path),
            "--offline",
            "--format",
            "agent",
            "--include-low",
            "--max-findings",
            "1",
        ],
    )
    data_low = json.loads(res_low.output)
    validate_agent_output(data_low)
    assert len(data_low["findings"]) == 1
    assert data_low["findings_omitted"] == 2


def test_universal_redaction_and_untrusted_isolation(tmp_path: Path) -> None:
    # SAST finding whose line contains a literal password + ANSI/bidi characters
    (tmp_path / "db.py").write_text(
        "def login(cursor, uid):\n"
        "    cursor.execute(\"SELECT * FROM users WHERE pw='hunter2' AND id=\" + uid)\n",
        encoding="utf-8",
    )
    res = CaulkScanner().scan(tmp_path)
    out = json.loads(generate_agent_report(res, root_path=tmp_path))
    validate_agent_output(out)
    assert len(out["findings"]) == 1
    finding = out["findings"][0]
    assert "hunter2" not in finding["untrusted"]["evidence"]
    # Static guidance fields must never contain repo-derived strings
    assert "users" not in finding["why"]
    assert "users" not in finding["fix_hint"]
    assert all("users" not in h for h in finding["triage_hints"])
    assert "users" not in out["summary"]

    # Direct sanitization test for ANSI, bidi, zero-width, and length bounds
    dirty = Finding(
        rule_id="SAST001",
        title="SQLi",
        description="SQLi",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=FindingCategory.SAST,
        file_path="src/\x1b[31mapp\x1b[0m\u202e.py",
        line_number=5,
        evidence="cursor.execute('SELECT * FROM t WHERE pw=\"hunter2\"') \x1b[31mFAKE\x1b[0m\u200b "
        + "x" * 200,
        impact="SQLi",
        remediation="Parameterize",
    )
    synthetic = ScanResult(
        caulk_version="0.8.1",
        target_path=str(tmp_path),
        findings=[dirty],
        summary=ScanSummary(
            files_scanned=1,
            total_findings=1,
            severity_counts={"CRITICAL": 0, "HIGH": 1, "MEDIUM": 0, "LOW": 0, "INFO": 0},
        ),
    )
    cleaned = json.loads(generate_agent_report(synthetic, root_path=tmp_path))
    u = cleaned["findings"][0]["untrusted"]
    assert "\x1b" not in u["evidence"] and "\u200b" not in u["evidence"]
    assert "\x1b" not in u["path"] and "\u202e" not in u["path"]
    assert "hunter2" not in u["evidence"]
    assert len(u["evidence"]) <= 120
    assert len(u["path"]) <= 512
    assert len(u["anchor"]) <= 128


def test_schema_version_validation() -> None:
    runner = CliRunner()
    res = runner.invoke(app, ["scan", ".", "--format", "agent", "--schema-version", "9.9"])
    assert res.exit_code == 2


def test_agent_worst_case_5000_findings_linear(tmp_path: Path) -> None:
    import time

    # 5,000 findings in 1 YAML file
    yml_lines = ["root:"] + [f'  k{i}: "val_{i}_secret_123456"' for i in range(5000)]
    (tmp_path / "big.yml").write_text("\n".join(yml_lines) + "\n", encoding="utf-8")
    findings_one = [
        Finding(
            rule_id="SEC007",
            title="Secret",
            description="d",
            severity=Severity.MEDIUM,
            confidence=Confidence.MEDIUM,
            category=FindingCategory.SECRET,
            file_path="big.yml",
            line_number=i + 2,
            evidence=f"k{i}: val_{i}_secret_123456",
            impact="i",
            remediation="r",
            content=f"val_{i}_secret_123456",
        )
        for i in range(5000)
    ]
    res1 = ScanResult(
        caulk_version="0.8.1",
        target_path=str(tmp_path),
        findings=findings_one,
        summary=ScanSummary(files_scanned=1, total_findings=5000),
    )
    t0 = time.perf_counter()
    out1 = json.loads(generate_agent_report(res1, root_path=tmp_path, max_findings=0))
    elapsed1 = time.perf_counter() - t0
    assert len(out1["findings"]) == 5000
    assert elapsed1 < 5.0

    # 5,000 findings across 500 YAML files
    findings_500 = []
    for fidx in range(500):
        (tmp_path / f"f_{fidx}.yml").write_text(
            "root:\n" + "\n".join(f'  k{j}: "val_{j}_secret_123456"' for j in range(10)) + "\n",
            encoding="utf-8",
        )
        for j in range(10):
            findings_500.append(
                Finding(
                    rule_id="SEC007",
                    title="Secret",
                    description="d",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    category=FindingCategory.SECRET,
                    file_path=f"f_{fidx}.yml",
                    line_number=j + 2,
                    evidence=f"k{j}: val_{j}_secret_123456",
                    impact="i",
                    remediation="r",
                    content=f"val_{j}_secret_123456",
                )
            )
    res2 = ScanResult(
        caulk_version="0.8.1",
        target_path=str(tmp_path),
        findings=findings_500,
        summary=ScanSummary(files_scanned=500, total_findings=5000),
    )
    t1 = time.perf_counter()
    out2 = json.loads(generate_agent_report(res2, root_path=tmp_path, max_findings=0))
    elapsed2 = time.perf_counter() - t1
    assert len(out2["findings"]) == 5000
    assert elapsed2 < 5.0


def test_agent_redaction_zero_trailing_chars_across_secret_rules(tmp_path: Path) -> None:
    aws_val = "AKIA" + "1234567890ABCDEF"
    slack_val = "xoxb-" + "1111111111-2222222222-AAAAAAAAAAAAAAAAAAAAAAAA"
    findings = [
        Finding(
            rule_id="SEC001",
            title="Private Key",
            description="PEM",
            severity=Severity.CRITICAL,
            confidence=Confidence.CONFIRMED,
            category=FindingCategory.SECRET,
            file_path="src/k.pem",
            line_number=1,
            evidence="-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA",
            impact="i",
            remediation="r",
        ),
        Finding(
            rule_id="SEC002",
            title="AWS",
            description="AWS",
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            category=FindingCategory.SECRET,
            file_path="src/a.py",
            line_number=1,
            evidence="AWS Key detected: AKIA************CDEF",
            impact="i",
            remediation="r",
            content=aws_val,
        ),
        Finding(
            rule_id="SEC005",
            title="Slack",
            description="Slack",
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            category=FindingCategory.SECRET,
            file_path="src/s.py",
            line_number=1,
            evidence=slack_val,
            impact="i",
            remediation="r",
            content=slack_val,
        ),
        Finding(
            rule_id="SEC006",
            title="DB URL",
            description="DB",
            severity=Severity.MEDIUM,
            confidence=Confidence.MEDIUM,
            category=FindingCategory.SECRET,
            file_path="src/db.py",
            line_number=1,
            evidence="postgres://myadmin:SuperSecretPass99@db.internal:5432/prod",
            impact="i",
            remediation="r",
            content="postgres://myadmin:SuperSecretPass99@db.internal:5432/prod",
        ),
        Finding(
            rule_id="SEC006",
            title="DB URL special chars",
            description="DB",
            severity=Severity.MEDIUM,
            confidence=Confidence.MEDIUM,
            category=FindingCategory.SECRET,
            file_path="src/db2.py",
            line_number=1,
            evidence="postgres://myadmin2:p@ss/w0rd99@db.internal:5432/prod",
            impact="i",
            remediation="r",
            content="postgres://myadmin2:p@ss/w0rd99@db.internal:5432/prod",
        ),
        Finding(
            rule_id="SEC007",
            title="Hardcoded",
            description="Hardcoded",
            severity=Severity.MEDIUM,
            confidence=Confidence.MEDIUM,
            category=FindingCategory.SECRET,
            file_path="src/cfg.py",
            line_number=1,
            evidence='signing_secret = "zQ9mKp2xL7vN4wR8tY3b"',
            impact="i",
            remediation="r",
            content='signing_secret = "zQ9mKp2xL7vN4wR8tY3b"',
        ),
        Finding(
            rule_id="SEC009",
            title="Provider",
            description="Provider",
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            category=FindingCategory.SECRET,
            file_path="src/pay.py",
            line_number=1,
            evidence="Stripe Live Key detected: sk_li****************xyz",
            impact="i",
            remediation="r",
            content="sk_live_" + "1234567890abcdef12345xyz",
        ),
    ]
    res = ScanResult(
        caulk_version="0.8.1",
        target_path=str(tmp_path),
        findings=findings,
        summary=ScanSummary(files_scanned=7, total_findings=7),
    )
    out = generate_agent_report(res, root_path=tmp_path, include_low=True)
    assert "MIIEowIB" not in out
    assert "CDEF" not in out
    assert "AKIA[REDACTED]" in out
    assert "AAAAAAAA" not in out
    assert "SuperSecretPass99" not in out
    assert "myadmin" not in out
    assert "w0rd99" not in out
    assert "myadmin2" not in out
    assert "zQ9mKp2xL7vN4wR8tY3b" not in out
    assert "xyz" not in out
    assert "[REDACTED_PROVIDER_TOKEN]" in out
