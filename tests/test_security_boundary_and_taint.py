"""Regression tests for Git subprocess boundary hardening, identifier normalization, and SAST taint."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from caulk.cli import app
from caulk.git_exec import build_git_command, build_git_env, resolve_git_executable
from caulk.history.scanner import GitHistoryScanner
from caulk.models import Confidence
from caulk.reporting.json_report import generate_json_report
from caulk.reporting.sarif import generate_sarif_report
from caulk.scanner import CaulkScanner


def _init_repo(repo: Path) -> None:
    subprocess.run(["git", "init", "-b", "main", str(repo)], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.name", "Audit"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.email", "audit@example.com"],
        check=True,
        capture_output=True,
    )


def test_git_hostile_config_cannot_execute_commands(tmp_path: Path) -> None:
    """Hostile repo-local core.fsmonitor, diff.external, and core.pager must not execute."""
    repo = tmp_path / "hostile_repo"
    repo.mkdir()
    _init_repo(repo)
    (repo / ".env").write_text("API_KEY=CommittedHostileEnvSecret99\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", ".env"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True
    )

    marker_fs = tmp_path / "fsmonitor_ran.txt"
    marker_diff = tmp_path / "diff_ran.txt"
    marker_pager = tmp_path / "pager_ran.txt"

    fs_cmd = (
        f"\"{sys.executable}\" -c \"import pathlib; pathlib.Path(r'{marker_fs}').write_text('1')\""
    )
    diff_cmd = f"\"{sys.executable}\" -c \"import pathlib; pathlib.Path(r'{marker_diff}').write_text('1')\""
    pager_cmd = f"\"{sys.executable}\" -c \"import pathlib; pathlib.Path(r'{marker_pager}').write_text('1')\""

    subprocess.run(
        ["git", "-C", str(repo), "config", "core.fsmonitor", fs_cmd],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(repo), "config", "diff.external", diff_cmd],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(repo), "config", "core.pager", pager_cmd],
        check=True,
        capture_output=True,
    )

    # Positive control: unhardened `git ls-files -z` must execute the core.fsmonitor marker
    subprocess.run(
        ["git", "-C", str(repo), "ls-files", "-z"],
        check=True,
        capture_output=True,
    )
    assert marker_fs.exists()
    marker_fs.unlink()

    fs_res = CaulkScanner().scan(repo)
    hist_res = GitHistoryScanner(repo).scan()

    assert not marker_fs.exists()
    assert not marker_diff.exists()
    assert not marker_pager.exists()
    assert any(f.rule_id == "SEC008" for f in fs_res.findings)
    assert any(f.rule_id == "SEC008" for f in hist_res.findings)

    cmd = build_git_command(repo, ["ls-files", "-z"])
    assert Path(cmd[0]).name.lower().startswith("git")
    assert "-c" in cmd
    assert "core.fsmonitor=false" in cmd
    assert "diff.external=" in cmd
    assert "--no-pager" in cmd


def test_git_env_sanitization_and_executable_resolution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """build_git_env strips dangerous Git vars, disables global/system config, and preserves PATH."""
    monkeypatch.setenv("GIT_EXEC_PATH", "/malicious/git-exec")
    monkeypatch.setenv("GIT_EXTERNAL_DIFF", "python -c 'raise SystemExit(1)'")
    monkeypatch.setenv("GIT_CONFIG_PARAMETERS", "'core.fsmonitor=evil'")
    monkeypatch.setenv("GIT_ASKPASS", "/malicious/askpass")
    monkeypatch.setenv("SSH_ASKPASS", "/malicious/ssh-askpass")
    monkeypatch.setenv("CAULK_KEEP_PLATFORM_VAR", "preserved_value")

    sanitized = build_git_env()
    for blocked in (
        "GIT_EXEC_PATH",
        "GIT_EXTERNAL_DIFF",
        "GIT_CONFIG_PARAMETERS",
        "GIT_ASKPASS",
        "SSH_ASKPASS",
    ):
        assert blocked not in sanitized

    assert sanitized["GIT_CONFIG_NOSYSTEM"] == "1"
    assert sanitized["GIT_CONFIG_GLOBAL"] == os.devnull
    assert sanitized["GIT_TERMINAL_PROMPT"] == "0"
    assert sanitized["CAULK_KEEP_PLATFORM_VAR"] == "preserved_value"
    assert "PATH" in sanitized or "Path" in sanitized
    assert Path(resolve_git_executable()).name.lower().startswith("git")

    # Verify CaulkScanner and GitHistoryScanner still work with those env vars poisoned
    repo = tmp_path / "env_repo"
    repo.mkdir()
    _init_repo(repo)
    (repo / ".env").write_text("API_KEY=CommittedEnvRepoSecret99\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", ".env"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True
    )

    fs_res = CaulkScanner().scan(repo)
    hist_res = GitHistoryScanner(repo).scan()
    assert any(f.rule_id == "SEC008" for f in fs_res.findings)
    assert any(f.rule_id == "SEC008" for f in hist_res.findings)


def test_prefixed_camelcase_secret_normalization_and_cli_redaction(tmp_path: Path) -> None:
    """Verify prefixed camelCase credentials are detected, FPs suppressed, and raw values redacted."""
    raw_secrets = [
        "DbPasswordValueForTest99!",
        "StripeApiKeyValueForTest99!",
        "OpenAiKeyValueForTest99!",
        "AwsSecretAccessValue99!",
        "DatabaseSecretKeyVal99!",
    ]
    code = f'''
dbPassword = "{raw_secrets[0]}"
stripeApiKey = "{raw_secrets[1]}"
openaiApiKey = "{raw_secrets[2]}"
awsSecretAccessKey = "{raw_secrets[3]}"
databaseSecretKey = "{raw_secrets[4]}"

# Negative / non-credential controls
publicKey = "PublicKeyMaterialForTestingOnly99!"
passwordHash = "pbkdf2_sha256$260000$saltsalt$hashedvalue99"
maxPasswordLength = "128_characters_minimum_policy"
tokenCount = "1024_tokens_per_minute_limit"
dbPasswordPlaceholder = "changeme"
'''
    (tmp_path / "app_secrets.py").write_text(code, encoding="utf-8")

    res = CaulkScanner().scan(tmp_path)
    sec007_lines = {f.line_number for f in res.findings if f.rule_id == "SEC007"}
    assert sec007_lines == {2, 3, 4, 5, 6}

    json_out = generate_json_report(res)
    sarif_out = json.dumps(generate_sarif_report(res))
    cli_res = CliRunner().invoke(
        app, ["scan", str(tmp_path), "--severity-threshold", "MEDIUM", "--format", "json"]
    )
    assert cli_res.exit_code == 1
    for secret in raw_secrets:
        assert secret not in json_out
        assert secret not in sarif_out
        assert secret not in cli_res.stdout


def test_sast_request_text_django_raw_return_propagation_and_numeric_casts(
    tmp_path: Path,
) -> None:
    """Verify text(q), User.objects.raw(request.GET[...]), helper returns, and int/float casts."""
    code = """
from sqlalchemy import text

def endpoint_text_var(request, session):
    q = request.args["q"]
    session.execute(text(q))

def endpoint_django_raw(request, User):
    User.objects.raw(request.GET["q"])

def build_query(value):
    return f"SELECT * FROM users WHERE id={value}"

def endpoint_ret_direct(request, cursor):
    cursor.execute(build_query(request.args["id"]))

def endpoint_ret_assigned(request, cursor):
    q = build_query(request.args["id"])
    cursor.execute(q)

def safe_helper_const(cursor):
    cursor.execute(build_query("123"))

def safe_numeric_int_percent(cursor, limit):
    cursor.execute("SELECT * FROM users LIMIT %d" % int(limit))

def safe_numeric_fstring_float(cursor, score):
    cursor.execute(f"SELECT * FROM users WHERE score > {float(score)}")

def safe_tainted_cast(request, cursor):
    uid = int(request.args["id"])
    cursor.execute(f"SELECT * FROM users WHERE id={uid}")

def unsafe_direct_percent(cursor, name):
    cursor.execute("SELECT * FROM users WHERE name='%s'" % name)

def unsafe_concat(cursor, name):
    cursor.execute("SELECT * FROM users WHERE name='" + name + "'")

def safe_parameterized(request, session, User, cursor, limit):
    session.execute(text("SELECT * FROM users WHERE id = :id"), {"id": request.args["id"]})
    User.objects.raw("SELECT * FROM auth_user WHERE name = %s", [request.GET["q"]])
    cursor.execute("SELECT * FROM users LIMIT %s", (int(limit),))
"""
    (tmp_path / "views.py").write_text(code, encoding="utf-8")
    res = CaulkScanner().scan(tmp_path)
    assert res.errors == []

    by_line = {f.line_number: f for f in res.findings if f.rule_id == "SAST001"}
    # Vulnerable lines
    assert {6, 9, 15, 19, 35, 38}.issubset(by_line.keys())
    assert by_line[6].confidence == Confidence.HIGH
    assert by_line[9].confidence == Confidence.HIGH
    assert by_line[15].confidence == Confidence.HIGH
    assert by_line[19].confidence == Confidence.HIGH

    # Safe lines must NOT be flagged
    assert set(by_line.keys()).isdisjoint({22, 25, 28, 32, 41, 42, 43})
