"""Tests for Caulk baseline creation, matching, integrity, reporting, and PR trust model."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from rich.console import Console
from typer.testing import CliRunner

from caulk.action import run_action
from caulk.baseline import (
    MAX_BASELINE_FILE_BYTES,
    BaselineFile,
    apply_baseline,
    load_baseline,
)
from caulk.cli import app
from caulk.models import (
    Confidence,
    Finding,
    FindingCategory,
    Severity,
)
from caulk.reporting.json_report import generate_json_report
from caulk.reporting.sarif import generate_sarif_report
from caulk.reporting.summary import generate_step_summary
from caulk.reporting.terminal import render_terminal_report
from caulk.scanner import CaulkScanner

runner = CliRunner()


def _fake_aws_key(suffix: str = "Q7X9M2P4K8R1T3V5") -> str:
    return "AKIA" + suffix


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        check=True,
        capture_output=True,
        text=True,
    )


def _init_git_repo(repo: Path) -> None:
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "ci@example.com")
    _git(repo, "config", "user.name", "CI Bot")


def _make_finding(
    *,
    rule_id: str = "SEC002",
    file_path: str = "src/app.py",
    line_number: int = 10,
    column: int = 5,
    severity: Severity = Severity.CRITICAL,
    evidence: str = "AWS Key detected: AKIA****T3V5",
    content: str = "AKIAQ7X9M2P4K8R1T3V5",
) -> Finding:
    return Finding(
        rule_id=rule_id,
        title="Test Finding",
        description="Test description",
        severity=severity,
        confidence=Confidence.HIGH,
        category=FindingCategory.SECRET,
        file_path=file_path,
        line_number=line_number,
        column=column,
        evidence=evidence,
        content=content,
        impact="Test impact",
        remediation="Test remediation",
    )


def test_baseline_create_and_auto_load_scan(tmp_path: Path) -> None:
    secret_val = _fake_aws_key("A1B2C3D4E5F6G7H8")
    (tmp_path / "app.py").write_text(f'AWS_KEY = "{secret_val}"\n', encoding="utf-8")

    res_create = runner.invoke(app, ["baseline", "create", str(tmp_path)])
    assert res_create.exit_code == 0, res_create.output

    baseline_path = tmp_path / ".caulk-baseline.json"
    assert baseline_path.is_file()
    raw_text = baseline_path.read_text(encoding="utf-8")
    assert secret_val not in raw_text

    data = json.loads(raw_text)
    assert data["schema_version"] == 1
    assert data["fingerprint_version"] == 1
    assert isinstance(data["salt"], str) and len(data["salt"]) == 64
    assert len(data["entries"]) == 1
    entry = data["entries"][0]
    assert set(entry.keys()) >= {"fingerprint", "rule_id", "path", "severity", "caulk_version"}
    assert entry["rule_id"] == "SEC002"
    assert entry["path"] == "app.py"
    assert entry["severity"] == "CRITICAL"

    # Auto-loaded baseline suppresses old finding -> exit 0
    res_scan = runner.invoke(app, ["scan", str(tmp_path), "--format", "json", "--no-config"])
    assert res_scan.exit_code == 0, res_scan.output
    report = json.loads(res_scan.stdout)
    assert report["summary"]["baselined_count"] == 1
    assert report["summary"]["total_findings"] == 0


def test_baseline_preserves_salt_on_update(tmp_path: Path) -> None:
    secret_a = _fake_aws_key("A1B2C3D4E5F6G7H8")
    (tmp_path / "app.py").write_text(f'K1 = "{secret_a}"\n', encoding="utf-8")
    res1 = runner.invoke(app, ["baseline", "create", str(tmp_path)])
    assert res1.exit_code == 0, res1.output
    salt1 = json.loads((tmp_path / ".caulk-baseline.json").read_text(encoding="utf-8"))["salt"]

    secret_b = _fake_aws_key("Z9Y8X7W6V5U4T3S2")
    (tmp_path / "other.py").write_text(f'K2 = "{secret_b}"\n', encoding="utf-8")
    res2 = runner.invoke(app, ["baseline", "create", str(tmp_path)])
    assert res2.exit_code == 0, res2.output
    salt2 = json.loads((tmp_path / ".caulk-baseline.json").read_text(encoding="utf-8"))["salt"]

    assert salt2 == salt1


def test_baseline_moved_line_renamed_file_and_changed_content(tmp_path: Path) -> None:
    secret_val = _fake_aws_key("M1N2O3P4Q5R6S7T8")
    app_file = tmp_path / "app.py"
    app_file.write_text(f'AWS_KEY = "{secret_val}"\n', encoding="utf-8")

    assert runner.invoke(app, ["baseline", "create", str(tmp_path)]).exit_code == 0

    # 1. Move finding down by adding lines above -> still baselined
    app_file.write_text("\n\n# comment\n\n" + f'AWS_KEY = "{secret_val}"\n', encoding="utf-8")
    res_moved = runner.invoke(app, ["scan", str(tmp_path), "--format", "json", "--no-config"])
    assert res_moved.exit_code == 0, res_moved.output
    moved_report = json.loads(res_moved.stdout)
    assert moved_report["summary"]["baselined_count"] == 1
    assert moved_report["summary"]["baseline_fixed_count"] == 0

    # 2. Change content -> becomes NEW, old entry becomes fixed
    changed_val = _fake_aws_key("X1Y2Z3A4B5C6D7E8")
    app_file.write_text(f'AWS_KEY = "{changed_val}"\n', encoding="utf-8")
    res_changed = runner.invoke(app, ["scan", str(tmp_path), "--format", "json", "--no-config"])
    assert res_changed.exit_code == 1
    changed_report = json.loads(res_changed.stdout)
    assert changed_report["summary"]["baselined_count"] == 0
    assert changed_report["summary"]["baseline_fixed_count"] == 1
    assert changed_report["summary"]["total_findings"] == 1

    # 3. Restore original content in a renamed file -> becomes NEW, old entry fixed
    app_file.unlink()
    (tmp_path / "renamed_app.py").write_text(f'AWS_KEY = "{secret_val}"\n', encoding="utf-8")
    res_renamed = runner.invoke(app, ["scan", str(tmp_path), "--format", "json", "--no-config"])
    assert res_renamed.exit_code == 1
    renamed_report = json.loads(res_renamed.stdout)
    assert renamed_report["summary"]["baselined_count"] == 0
    assert renamed_report["summary"]["baseline_fixed_count"] == 1


def test_baseline_duplicates_occurrence_index_and_isolation(tmp_path: Path) -> None:
    secret_a = _fake_aws_key("D1U2P3L4I5C6A7T8")
    secret_b = _fake_aws_key("O9T8H7E6R5S4E3C2")
    app_file = tmp_path / "app.py"
    app_file.write_text(f'K1 = "{secret_a}"\n', encoding="utf-8")

    assert runner.invoke(app, ["baseline", "create", str(tmp_path)]).exit_code == 0

    # Add a second identical duplicate + a different secret:
    # First duplicate is baselined, second duplicate is NEW, different secret is NEW.
    app_file.write_text(
        f'K1 = "{secret_a}"\nK2 = "{secret_a}"\nK3 = "{secret_b}"\n',
        encoding="utf-8",
    )
    res_scan = runner.invoke(app, ["scan", str(tmp_path), "--format", "json", "--no-config"])
    assert res_scan.exit_code == 1
    report = json.loads(res_scan.stdout)
    assert report["summary"]["baselined_count"] == 1
    assert report["summary"]["total_findings"] == 2

    # Same-line column ordering for duplicates
    f_col2 = _make_finding(line_number=5, column=20, content=secret_a)
    f_col1 = _make_finding(line_number=5, column=4, content=secret_a)
    baseline = BaselineFile.from_findings([f_col1], caulk_version="0.9.0")
    outcome = apply_baseline([f_col2, f_col1], baseline)
    assert outcome.baselined_count == 1
    assert len(outcome.active_findings) == 1
    assert outcome.active_findings[0].column == 20


def test_baseline_stale_entries_reported_as_fixed(tmp_path: Path) -> None:
    secret_val = _fake_aws_key("F1I2X3E4D5S6E7C8")
    app_file = tmp_path / "app.py"
    app_file.write_text(f'AWS_KEY = "{secret_val}"\n', encoding="utf-8")
    assert runner.invoke(app, ["baseline", "create", str(tmp_path)]).exit_code == 0

    app_file.write_text("AWS_KEY = os.environ['AWS_KEY']\n", encoding="utf-8")
    res_scan = runner.invoke(app, ["scan", str(tmp_path), "--format", "json", "--no-config"])
    assert res_scan.exit_code == 0, res_scan.output
    report = json.loads(res_scan.stdout)
    assert report["summary"]["baselined_count"] == 0
    assert report["summary"]["baseline_fixed_count"] == 1
    assert report["summary"]["baseline_fixed"][0]["path"] == "app.py"
    assert report["summary"]["baseline_fixed"][0]["rule_id"] == "SEC002"


def test_baseline_severity_escalation_and_downgrade(tmp_path: Path) -> None:
    f_med = _make_finding(severity=Severity.MEDIUM, content="dynamic_query_1")
    baseline = BaselineFile.from_findings([f_med], caulk_version="0.9.0")

    # Current severity <= recorded -> baselined
    f_low = _make_finding(severity=Severity.LOW, content="dynamic_query_1")
    out_same_or_lower = apply_baseline([f_low], baseline)
    assert out_same_or_lower.baselined_count == 1
    assert out_same_or_lower.active_findings == []

    # Current severity > recorded -> NEW with "escalated since baseline"
    f_high = _make_finding(severity=Severity.HIGH, content="dynamic_query_1")
    out_escalated = apply_baseline([f_high], baseline)
    assert out_escalated.baselined_count == 0
    assert len(out_escalated.active_findings) == 1
    assert "escalated since baseline" in out_escalated.active_findings[0].classification.lower()


def test_content_never_leaks_in_any_output_format(tmp_path: Path) -> None:
    raw_secret = _fake_aws_key("L9E8A7K6C5H4E3C2")
    raw_sast_marker = "SELECT * FROM users WHERE id = "
    (tmp_path / "app.py").write_text(
        f'AWS_KEY = "{raw_secret}"\n'
        f"def get_user(uid, cursor):\n"
        f'    cursor.execute(f"{raw_sast_marker}{{uid}}")\n',
        encoding="utf-8",
    )

    result = CaulkScanner().scan(tmp_path)
    json_out = generate_json_report(result)
    sarif_out = generate_sarif_report(result)
    summary_out = generate_step_summary(json.loads(json_out))
    term_console = Console(record=True, width=120)
    render_terminal_report(result, console=term_console)
    term_out = term_console.export_text()

    for rendered in (json_out, sarif_out, summary_out, term_out):
        assert raw_secret not in rendered
        assert '"content"' not in rendered

    # Also verify baselined count and fixed entries appear in terminal and step summary
    assert runner.invoke(app, ["baseline", "create", str(tmp_path)]).exit_code == 0
    res_bl = CaulkScanner(baseline=load_baseline(tmp_path / ".caulk-baseline.json")).scan(tmp_path)
    bl_json = generate_json_report(res_bl)
    bl_summary = generate_step_summary(json.loads(bl_json))
    bl_console = Console(record=True, width=120)
    render_terminal_report(res_bl, console=bl_console)
    bl_term = bl_console.export_text()
    assert "Suppressed by baseline: 2" in bl_term
    assert "Suppressed by baseline:** 2" in bl_summary
    assert raw_secret not in bl_term
    assert raw_secret not in bl_summary


def test_baseline_integrity_validation_failures(tmp_path: Path) -> None:
    valid_salt = "a" * 64
    valid_fp = "b" * 64
    base_payload = {
        "schema_version": 1,
        "fingerprint_version": 1,
        "caulk_version": "0.9.0",
        "salt": valid_salt,
        "entries": [
            {
                "fingerprint": valid_fp,
                "rule_id": "SEC002",
                "path": "src/app.py",
                "severity": "HIGH",
                "caulk_version": "0.9.0",
            }
        ],
    }

    bad_cases = [
        ("corrupt_json", "{not json"),
        ("wrong_schema_version", {**base_payload, "schema_version": 2}),
        ("bool_schema_version", {**base_payload, "schema_version": True}),
        ("wrong_fp_version", {**base_payload, "fingerprint_version": 99}),
        ("bad_salt_length", {**base_payload, "salt": "abcd"}),
        (
            "missing_entries",
            {
                "schema_version": 1,
                "fingerprint_version": 1,
                "caulk_version": "0.9.0",
                "salt": valid_salt,
            },
        ),
        (
            "duplicate_fp",
            {
                **base_payload,
                "entries": [base_payload["entries"][0], base_payload["entries"][0]],
            },
        ),
        (
            "bad_severity",
            {
                **base_payload,
                "entries": [{**base_payload["entries"][0], "severity": "EXTREME"}],
            },
        ),
        (
            "absolute_path",
            {
                **base_payload,
                "entries": [{**base_payload["entries"][0], "path": "/etc/passwd"}],
            },
        ),
        (
            "traversal_path",
            {
                **base_payload,
                "entries": [{**base_payload["entries"][0], "path": "../secret.py"}],
            },
        ),
    ]

    (tmp_path / "clean.py").write_text("x = 1\n", encoding="utf-8")

    for name, payload in bad_cases:
        p = tmp_path / f"{name}.json"
        if isinstance(payload, str):
            p.write_text(payload, encoding="utf-8")
        else:
            p.write_text(json.dumps(payload), encoding="utf-8")

        res = runner.invoke(app, ["scan", str(tmp_path), "--baseline", str(p), "--no-config"])
        assert res.exit_code == 2, f"{name} unexpectedly exited {res.exit_code}: {res.output}"

    # Size cap check
    oversized = tmp_path / "oversized.json"
    oversized.write_bytes(b"{" + b" " * (MAX_BASELINE_FILE_BYTES + 10) + b"}")
    res_big = runner.invoke(
        app, ["scan", str(tmp_path), "--baseline", str(oversized), "--no-config"]
    )
    assert res_big.exit_code == 2


def test_incomplete_scan_refuses_baseline_create_and_keeps_scan_precedence(tmp_path: Path) -> None:
    secret_val = _fake_aws_key("I1N2C3O4M5P6L7E8")
    (tmp_path / "app.py").write_text(f'AWS_KEY = "{secret_val}"\n', encoding="utf-8")
    # Create an unreadable/oversized file to make scan incomplete
    (tmp_path / "huge.txt").write_bytes(b"A" * (6 * 1024 * 1024))

    res_create = runner.invoke(app, ["baseline", "create", str(tmp_path)])
    assert res_create.exit_code == 3
    assert not (tmp_path / ".caulk-baseline.json").exists()

    # Now create baseline without huge.txt, then re-add huge.txt
    (tmp_path / "huge.txt").unlink()
    assert runner.invoke(app, ["baseline", "create", str(tmp_path)]).exit_code == 0
    (tmp_path / "huge.txt").write_bytes(b"A" * (6 * 1024 * 1024))

    # All findings baselined + incomplete -> exit 3
    res_baselined_incomplete = runner.invoke(app, ["scan", str(tmp_path), "--no-config"])
    assert res_baselined_incomplete.exit_code == 3

    # New finding + incomplete -> exit 1 takes precedence
    new_secret = _fake_aws_key("N9E8W7F6I5N4D3I2")
    (tmp_path / "new.py").write_text(f'NEW_KEY = "{new_secret}"\n', encoding="utf-8")
    res_new_incomplete = runner.invoke(app, ["scan", str(tmp_path), "--no-config"])
    assert res_new_incomplete.exit_code == 1


def test_baseline_incomplete_scan_marks_skipped_file_not_verified(tmp_path: Path) -> None:
    secret_a = _fake_aws_key("S1K2I3P4P5E6D7A8")
    secret_b = _fake_aws_key("F1I2X3E4D5F6I7L8")
    (tmp_path / "skipped.py").write_text(f'SKIP_KEY = "{secret_a}"\n', encoding="utf-8")
    (tmp_path / "fixed.py").write_text(f'FIX_KEY = "{secret_b}"\n', encoding="utf-8")

    assert runner.invoke(app, ["baseline", "create", str(tmp_path)]).exit_code == 0

    # Fix fixed.py, and make skipped.py oversized so it is skipped (is_complete=False)
    (tmp_path / "fixed.py").write_text("FIX_KEY = os.environ['FIX_KEY']\n", encoding="utf-8")
    (tmp_path / "skipped.py").write_bytes(b"A" * (6 * 1024 * 1024))

    res = runner.invoke(app, ["scan", str(tmp_path), "--format", "json", "--no-config"])
    assert res.exit_code == 3
    report = json.loads(res.stdout)
    assert report["summary"]["is_complete"] is False
    assert report["summary"]["baseline_fixed_count"] == 1
    assert report["summary"]["baseline_fixed"][0]["path"] == "fixed.py"
    assert report["summary"]["baseline_unverified_count"] == 1
    unv = report["summary"]["baseline_unverified"][0]
    assert unv["path"] == "skipped.py"
    assert unv["status"] == "not verified (scan incomplete)"

    # Terminal and step summary must report "not verified (scan incomplete)"
    scan_res = CaulkScanner(baseline=load_baseline(tmp_path / ".caulk-baseline.json")).scan(
        tmp_path
    )
    term_console = Console(record=True, width=120)
    render_terminal_report(scan_res, console=term_console)
    assert "not verified (scan incomplete)" in term_console.export_text()
    step_md = generate_step_summary(report)
    assert "not verified (scan incomplete)" in step_md


def test_all_shipped_rules_populate_content_field(tmp_path: Path) -> None:
    vuln_fixtures = Path(__file__).parent / "fixtures" / "vulnerable"
    result = CaulkScanner().scan(vuln_fixtures)
    assert result.findings
    for finding in result.findings:
        assert finding.content, f"Rule {finding.rule_id} did not populate Finding.content"


def test_action_input_baseline_external_accepted_and_inside_checkout_rejected(
    tmp_path: Path,
) -> None:
    action_yml = (Path(__file__).resolve().parent.parent / "action.yml").read_text(encoding="utf-8")
    assert "INPUT_BASELINE:" in action_yml
    assert "baseline:" in action_yml

    repo = tmp_path / "repo"
    repo.mkdir()
    _init_git_repo(repo)
    secret_val = _fake_aws_key("E1X2T3E4R5N6A7L8")
    (repo / "app.py").write_text(f'APP_KEY = "{secret_val}"\n', encoding="utf-8")
    _git(repo, "add", "app.py")
    _git(repo, "commit", "-m", "initial")

    # External baseline outside the PR checkout is accepted
    ext_baseline = tmp_path / "external-baseline.json"
    assert (
        runner.invoke(
            app, ["baseline", "create", str(repo), "--output", str(ext_baseline)]
        ).exit_code
        == 0
    )

    temp_dir = tmp_path / "runner_temp"
    temp_dir.mkdir()
    base_env = {
        "INPUT_PATH": ".",
        "INPUT_SEVERITY_THRESHOLD": "HIGH",
        "INPUT_CHECK_VULNS": "false",
        "INPUT_SCAN_HISTORY": "false",
        "INPUT_PYTHON_VERSION": "3.12",
        "GITHUB_WORKSPACE": str(repo),
        "GITHUB_EVENT_NAME": "pull_request",
        "GITHUB_BASE_REF": "main",
        "RUNNER_TEMP": str(temp_dir),
    }
    assert run_action(environ={**base_env, "INPUT_BASELINE": str(ext_baseline)}) == 0

    # Baseline inside PR checkout is rejected with exit code 2
    inside_baseline = repo / "inside-baseline.json"
    inside_baseline.write_text(ext_baseline.read_text(encoding="utf-8"), encoding="utf-8")
    assert run_action(environ={**base_env, "INPUT_BASELINE": "inside-baseline.json"}) == 2


def test_action_pr_mode_base_has_no_baseline_pr_adds_baseline_still_fails(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_git_repo(repo)

    base_secret = _fake_aws_key("B1A2S3E4K5E6Y7H8")
    (repo / "base.py").write_text(f'BASE_KEY = "{base_secret}"\n', encoding="utf-8")
    _git(repo, "add", "base.py")
    _git(repo, "commit", "-m", "base without baseline")

    _git(repo, "checkout", "-b", "pr-branch")
    pr_secret = _fake_aws_key("P1R2S3E4C5R6E7T8")
    (repo / "pr_file.py").write_text(f'PR_KEY = "{pr_secret}"\n', encoding="utf-8")
    assert runner.invoke(app, ["baseline", "create", str(repo)]).exit_code == 0
    _git(repo, "add", "pr_file.py", ".caulk-baseline.json")
    _git(repo, "commit", "-m", "pr adds secret and self-baseline")

    temp_dir = tmp_path / "runner_temp"
    temp_dir.mkdir()
    env = {
        "INPUT_PATH": ".",
        "INPUT_SEVERITY_THRESHOLD": "HIGH",
        "INPUT_CHECK_VULNS": "false",
        "INPUT_SCAN_HISTORY": "false",
        "INPUT_PYTHON_VERSION": "3.12",
        "GITHUB_WORKSPACE": str(repo),
        "GITHUB_EVENT_NAME": "pull_request",
        "GITHUB_BASE_REF": "main",
        "RUNNER_TEMP": str(temp_dir),
    }
    assert run_action(environ=env) == 1


def test_action_pr_mode_base_has_baseline_pr_adds_entry_for_new_secret_still_fails(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_git_repo(repo)

    base_secret = _fake_aws_key("B1A2S3E4K5E6Y7H8")
    (repo / "base.py").write_text(f'BASE_KEY = "{base_secret}"\n', encoding="utf-8")
    assert runner.invoke(app, ["baseline", "create", str(repo)]).exit_code == 0
    _git(repo, "add", "base.py", ".caulk-baseline.json")
    _git(repo, "commit", "-m", "base with baseline")

    temp_dir = tmp_path / "runner_temp"
    temp_dir.mkdir()
    env = {
        "INPUT_PATH": ".",
        "INPUT_SEVERITY_THRESHOLD": "HIGH",
        "INPUT_CHECK_VULNS": "false",
        "INPUT_SCAN_HISTORY": "false",
        "INPUT_PYTHON_VERSION": "3.12",
        "GITHUB_WORKSPACE": str(repo),
        "GITHUB_EVENT_NAME": "pull_request",
        "GITHUB_BASE_REF": "main",
        "RUNNER_TEMP": str(temp_dir),
    }

    # PR branch adds a new secret AND updates .caulk-baseline.json to suppress it -> MUST FAIL (exit 1)
    _git(repo, "checkout", "-b", "pr-branch")
    pr_secret = _fake_aws_key("P1R2S3E4C5R6E7T8")
    (repo / "pr_file.py").write_text(f'PR_KEY = "{pr_secret}"\n', encoding="utf-8")
    assert runner.invoke(app, ["baseline", "create", str(repo)]).exit_code == 0
    _git(repo, "add", "pr_file.py", ".caulk-baseline.json")
    _git(repo, "commit", "-m", "pr adds secret and updates baseline")
    assert run_action(environ=env) == 1

    # Corrupt base baseline -> MUST FAIL with exit 2
    _git(repo, "checkout", "main")
    (repo / ".caulk-baseline.json").write_text("{corrupt", encoding="utf-8")
    _git(repo, "add", ".caulk-baseline.json")
    _git(repo, "commit", "-m", "corrupt base baseline")
    _git(repo, "checkout", "pr-branch")
    assert run_action(environ=env) == 2
