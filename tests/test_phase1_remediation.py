"""Regression tests for Phase 1 critical correctness and security fixes."""

from __future__ import annotations

import json
import subprocess
import urllib.error
from pathlib import Path
from unittest.mock import MagicMock, patch

from typer.testing import CliRunner

from caulk.cli import EXIT_EXECUTION_ERROR, app
from caulk.config import CaulkConfig
from caulk.discovery import DiscoveredFile, ProjectInventory
from caulk.history.scanner import GitHistoryScanner
from caulk.models import Confidence, Finding, FindingCategory, Severity
from caulk.redaction import redact_line, sanitize_evidence
from caulk.rules.advisories import OSVAdvisoryProvider, PackageDependency
from caulk.rules.base import Rule, ScanContext
from caulk.rules.python_sast import run_sast_analysis
from caulk.rules.secrets import HardcodedCredentialAssignmentRule


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)


def _init_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", str(repo)], check=True, capture_output=True, text=True)
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "user.email", "test@example.com")


# ---------------------------------------------------------------------------
# 1A: Fail-closed error handling
# ---------------------------------------------------------------------------


class _CrashingRule(Rule):
    rule_id = "TEST999"
    title = "Crashing Test Rule"
    description = "Always raises RuntimeError"
    severity = Severity.HIGH
    confidence = Confidence.HIGH
    category = FindingCategory.SECRET
    impact = "Test"
    remediation = "Test"

    def scan_file(self, file: DiscoveredFile, context: ScanContext) -> list[Finding]:
        raise RuntimeError("boom")


def test_rule_scan_project_records_diagnostic_on_exception(tmp_path: Path) -> None:
    target = tmp_path / "app.py"
    target.write_text("x = 1\n", encoding="utf-8")
    dfile = DiscoveredFile(path=target, rel_path="app.py", size_bytes=6)
    inv = ProjectInventory(root_path=tmp_path, files=[dfile])
    ctx = ScanContext(inventory=inv, config=CaulkConfig())

    findings = _CrashingRule().scan_project(ctx)
    assert findings == []
    assert any("TEST999" in d and "app.py" in d and "RuntimeError" in d for d in ctx.diagnostics)


def test_scan_context_read_text_records_diagnostic_on_io_error(tmp_path: Path) -> None:
    missing = tmp_path / "vanished.py"
    dfile = DiscoveredFile(path=missing, rel_path="vanished.py", size_bytes=10)
    inv = ProjectInventory(root_path=tmp_path, files=[dfile])
    ctx = ScanContext(inventory=inv, config=CaulkConfig())

    text = ctx.read_text(dfile)
    assert text == ""
    assert any("vanished.py" in d for d in ctx.diagnostics)


def test_cli_exits_with_3_when_rule_crashes(tmp_path: Path, monkeypatch) -> None:
    (tmp_path / "clean.py").write_text("print('ok')\n", encoding="utf-8")

    from caulk import scanner as scanner_mod

    monkeypatch.setattr(
        scanner_mod.registry,
        "filter_rules",
        lambda **kwargs: [_CrashingRule()],
    )
    runner = CliRunner()
    res = runner.invoke(app, ["scan", str(tmp_path), "--format", "json"])
    assert res.exit_code == EXIT_EXECUTION_ERROR
    data = json.loads(res.stdout)
    assert data["summary"]["is_complete"] is False
    assert len(data["errors"]) >= 1


def test_history_scanner_marks_incomplete_when_rule_fails(tmp_path: Path, monkeypatch) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo)
    (repo / "app.py").write_text("print('hello')\n", encoding="utf-8")
    _git(repo, "add", "app.py")
    _git(repo, "commit", "-m", "init")

    scanner = GitHistoryScanner(repo)
    scanner.content_rules = [_CrashingRule()]
    result = scanner.scan()

    assert result.summary.is_complete is False
    assert any("TEST999" in e for e in result.errors)


# ---------------------------------------------------------------------------
# 1B: OSV API response hydration, caching, retries, and error disclosure
# ---------------------------------------------------------------------------


@patch("urllib.request.urlopen")
def test_osv_hydrates_querybatch_stubs_and_caches(mock_urlopen) -> None:
    batch_payload = {
        "results": [
            {"vulns": [{"id": "GHSA-abc-1234", "modified": "2025-01-01T00:00:00Z"}]},
        ]
    }
    vuln_payload = {
        "id": "GHSA-abc-1234",
        "summary": "Remote code execution in demo package",
        "details": "Detailed advisory body.",
        "affected": [{"ranges": [{"events": [{"fixed": "2.0.1"}]}]}],
        "references": [{"url": "https://osv.dev/vulnerability/GHSA-abc-1234"}],
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
    }

    def fake_urlopen(req, timeout=6.0):
        resp = MagicMock()
        resp.__enter__.return_value = resp
        if req.full_url.endswith("/v1/querybatch"):
            resp.read.return_value = json.dumps(batch_payload).encode("utf-8")
        elif req.full_url.endswith("/v1/vulns/GHSA-abc-1234"):
            resp.read.return_value = json.dumps(vuln_payload).encode("utf-8")
        else:
            raise AssertionError(f"Unexpected URL: {req.full_url}")
        return resp

    mock_urlopen.side_effect = fake_urlopen

    provider = OSVAdvisoryProvider()
    deps = [
        PackageDependency("demo-pkg", "1.0.0", "PyPI", "requirements.txt"),
        PackageDependency("demo-pkg", "1.0.0", "PyPI", "sub/requirements.txt"),
    ]
    advisories, errors = provider.query(deps)
    assert errors == []
    assert len(advisories) == 2
    assert advisories[0].summary == "Remote code execution in demo package"
    assert advisories[0].fixed_versions == ["2.0.1"]
    assert advisories[0].severity == Severity.CRITICAL
    # 1 batch call + 1 hydration call (cached for the second manifest)
    assert mock_urlopen.call_count == 2


@patch("urllib.request.urlopen")
def test_osv_hydration_failure_surfaces_error_and_preserves_id(mock_urlopen) -> None:
    batch_payload = {
        "results": [
            {"vulns": [{"id": "GHSA-fail-9999", "modified": "2025-01-01T00:00:00Z"}]},
        ]
    }

    def fake_urlopen(req, timeout=6.0):
        if req.full_url.endswith("/v1/querybatch"):
            resp = MagicMock()
            resp.__enter__.return_value = resp
            resp.read.return_value = json.dumps(batch_payload).encode("utf-8")
            return resp
        raise urllib.error.URLError("network down")

    mock_urlopen.side_effect = fake_urlopen
    provider = OSVAdvisoryProvider()
    provider._RETRY_BACKOFF_SECONDS = 0.0
    deps = [PackageDependency("demo-pkg", "1.0.0", "PyPI", "requirements.txt")]

    advisories, errors = provider.query(deps)
    assert len(advisories) == 1
    assert advisories[0].advisory_id == "GHSA-fail-9999"
    assert "details unavailable" in advisories[0].summary
    assert any("GHSA-fail-9999" in e for e in errors)


# ---------------------------------------------------------------------------
# 1C: SEC007 prefixed, unquoted, YAML, and alpha/numeric secrets
# ---------------------------------------------------------------------------


def test_sec007_prefixed_and_yaml_and_unquoted_secrets(tmp_path: Path) -> None:
    rule = HardcodedCredentialAssignmentRule()

    py_content = (
        'db_password = "ProdDbPassword9876"\n'
        'admin_password = "AdminSecretValue123"\n'
        'jwt_secret = "JwtSigningSecretAlpha"\n'
        'aws_secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCY"\n'
        'stripe_api_key = "caulk_test_stripe_val_12345"\n'
        "password = user_supplied_password\n"  # unquoted Python variable reference -> must NOT match
    )
    py_file = tmp_path / "settings.py"
    py_file.write_text(py_content, encoding="utf-8")
    d_py = DiscoveredFile(py_file, "settings.py", len(py_content))

    env_content = "DB_PASSWORD=UnquotedEnvSecret9988\n"
    env_file = tmp_path / ".env"
    env_file.write_text(env_content, encoding="utf-8")
    d_env = DiscoveredFile(env_file, ".env", len(env_content))

    yml_content = "jwt_secret: YamlUnquotedJwtSecret77\ndb_password: ${DB_PASS}\n"
    yml_file = tmp_path / "config.yml"
    yml_file.write_text(yml_content, encoding="utf-8")
    d_yml = DiscoveredFile(yml_file, "config.yml", len(yml_content))

    inv = ProjectInventory(root_path=tmp_path, files=[d_py, d_env, d_yml])
    ctx = ScanContext(inventory=inv, config=CaulkConfig())

    py_findings = rule.scan_file(d_py, ctx)
    assert len(py_findings) == 5
    assert all("user_supplied_password" not in f.evidence for f in py_findings)

    env_findings = rule.scan_file(d_env, ctx)
    assert len(env_findings) == 1
    assert "UnquotedEnvSecret9988" not in env_findings[0].evidence

    yml_findings = rule.scan_file(d_yml, ctx)
    assert len(yml_findings) == 1
    assert "YamlUnquotedJwtSecret77" not in yml_findings[0].evidence


# ---------------------------------------------------------------------------
# 1D: SEC008 Git history cache key isolation
# ---------------------------------------------------------------------------


def test_history_sec008_identical_content_both_orders(tmp_path: Path) -> None:
    shared_content = "PORT=8080\nAPP_MODE=production\n"

    # Order 1: .env.example committed first, then .env with identical blob SHA
    repo1 = tmp_path / "repo_example_first"
    _init_repo(repo1)
    (repo1 / ".env.example").write_text(shared_content, encoding="utf-8")
    _git(repo1, "add", ".env.example")
    _git(repo1, "commit", "-m", "add example")
    (repo1 / ".env").write_text(shared_content, encoding="utf-8")
    _git(repo1, "add", ".env")
    _git(repo1, "commit", "-m", "add real env")

    res1 = GitHistoryScanner(repo1).scan()
    sec008_1 = [f for f in res1.findings if f.rule_id == "SEC008"]
    assert len(sec008_1) == 1
    assert sec008_1[0].file_path == ".env"

    # Order 2: .env committed first, then .env.example with identical blob SHA
    repo2 = tmp_path / "repo_env_first"
    _init_repo(repo2)
    (repo2 / ".env").write_text(shared_content, encoding="utf-8")
    _git(repo2, "add", ".env")
    _git(repo2, "commit", "-m", "add real env")
    (repo2 / ".env.example").write_text(shared_content, encoding="utf-8")
    _git(repo2, "add", ".env.example")
    _git(repo2, "commit", "-m", "add example")

    res2 = GitHistoryScanner(repo2).scan()
    sec008_2 = [f for f in res2.findings if f.rule_id == "SEC008"]
    assert len(sec008_2) == 1
    assert sec008_2[0].file_path == ".env"


# ---------------------------------------------------------------------------
# 1E: Python SAST dataflow fixes
# ---------------------------------------------------------------------------


def test_python_sast_dataflow_remediations(tmp_path: Path) -> None:
    code = """
import subprocess

def handler(request, cursor):
    # 1. BoolOp taint propagation
    uid = request.args.get("id") or "0"
    cursor.execute(f"SELECT * FROM users WHERE id = {uid}")

    # 2. SQL keyword split across variable + f-string
    prefix = "SELECT * FROM accounts"
    q = f"{prefix} WHERE owner = {uid}"
    task_runner_db_alias = cursor
    cursor.execute(q)

    # 3. Comprehension taint propagation
    ids = [x for x in request.args.getlist("ids")]
    cursor.execute("SELECT * FROM items WHERE id IN (" + ",".join(ids) + ")")

    # 4. shell=use_shell resolved from True
    cmd = request.form.get("cmd") or ""
    use_shell = True
    subprocess.run(f"echo {cmd}", shell=use_shell)

    # 5. if/else literal merge preserving SQL keyword from first branch
    if uid:
        dyn = f"SELECT name FROM users WHERE id = {uid}"
    else:
        dyn = f"id = {uid}"
    unknown_wrapper.execute(dyn)

class Service:
    def run(self, request, cursor):
        # 6. self.attr tracking
        self.user_id = request.args.get("id")
        cursor.execute(f"DELETE FROM sessions WHERE user_id = {self.user_id}")
"""
    f = tmp_path / "app.py"
    f.write_text(code, encoding="utf-8")
    dfile = DiscoveredFile(f, "app.py", len(code))
    inv = ProjectInventory(root_path=tmp_path, files=[dfile])
    ctx = ScanContext(inventory=inv, config=CaulkConfig())

    sql_findings, shell_findings = run_sast_analysis(dfile, ctx)
    assert len(sql_findings) == 5
    assert len(shell_findings) == 1


# ---------------------------------------------------------------------------
# 1F: Evidence redaction
# ---------------------------------------------------------------------------


def test_redaction_unquoted_yaml_env_and_private_keys() -> None:
    assert "RawSecret12345" not in redact_line("DB_PASSWORD=RawSecret12345")
    assert "YamlSecret9876" not in redact_line("jwt_secret: YamlSecret9876")
    assert "JsonSecret5555" not in redact_line('{"api_key": "JsonSecret5555"}')
    assert "sk_live_abcdef1234567890" not in redact_line("key = 'sk_live_abcdef1234567890'")

    pk = (
        "-----BEGIN "
        + "RSA PRIVATE KEY-----\n"
        + "MIIEowIBAAKCAQEASuperSensitiveBase64KeyBody\n"
        + "-----END "
        + "RSA PRIVATE KEY-----"
    )
    sanitized = sanitize_evidence(pk)
    assert "MIIEowIBAAKCAQEASuperSensitiveBase64KeyBody" not in sanitized
    assert "[REDACTED PRIVATE KEY MATERIAL]" in sanitized
