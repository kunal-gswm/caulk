"""Tests for Round 6 noise fixes, SAST004 local SafeLoader, SEC007 locales/Helm, and --allow-incomplete."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from rich.console import Console
from typer.testing import CliRunner

from caulk.action import run_action
from caulk.cli import app
from caulk.models import Severity
from caulk.reporting.summary import generate_step_summary
from caulk.reporting.terminal import render_terminal_report
from caulk.scanner import CaulkScanner

runner = CliRunner()


def test_provider_tokens_in_test_paths_capped_at_medium_and_src_stays_high_or_critical(
    tmp_path: Path,
) -> None:
    aws_key = "AKIA" + "Q7X9M2P4K8R1T3V5"
    slack_url = "https://hooks.slack.com/services/T11223344/B55667788/" + "xYz1234567890AbCdEf"
    openai_key = "sk-proj-" + "AbCdEfGhIjKlMnOpQrStUvWxYz123456"

    for rel in (
        "unittests/scans/kingfisher/fixture.json",
        "tools/ods/lint_test.go",
        "tests/tokens.py",
        "__tests__/tokens.ts",
    ):
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(
            f'AWS = "{aws_key}"\nSLACK = "{slack_url}"\nOPENAI = "{openai_key}"\n',
            encoding="utf-8",
        )

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "prod.py").write_text(
        f'AWS = "{aws_key}"\nSLACK = "{slack_url}"\nOPENAI = "{openai_key}"\n',
        encoding="utf-8",
    )

    res = CaulkScanner().scan(tmp_path)
    for rid, expected_prod in (
        ("SEC002", Severity.CRITICAL),
        ("SEC005", Severity.HIGH),
        ("SEC009", Severity.CRITICAL),
    ):
        hits = [f for f in res.findings if f.rule_id == rid]
        prod = [f for f in hits if f.file_path == "src/prod.py"]
        test_hits = [f for f in hits if f.file_path != "src/prod.py"]
        assert len(prod) == 1 and prod[0].severity == expected_prod
        assert len(test_hits) == 4
        assert all(f.severity == Severity.MEDIUM for f in test_hits)


def test_sast004_local_safeloader_subclass_vs_unsafe_loader(tmp_path: Path) -> None:
    (tmp_path / "loaders.py").write_text(
        "import yaml\n"
        "from yaml import SafeLoader, Loader\n\n"
        "class MySafeLoader(SafeLoader):\n"
        "    pass\n\n"
        "class DeepSafeLoader(MySafeLoader):\n"
        "    pass\n\n"
        "class MyUnsafeLoader(Loader):\n"
        "    pass\n\n"
        "def safe_parse(raw):\n"
        "    return yaml.load(raw, Loader=DeepSafeLoader)\n\n"
        "def safe_parse_pos(raw):\n"
        "    return yaml.load(raw, MySafeLoader)\n\n"
        "def unsafe_sub(raw):\n"
        "    return yaml.load(raw, Loader=MyUnsafeLoader)\n\n"
        "def unsafe_default(raw):\n"
        "    return yaml.load(raw)\n",
        encoding="utf-8",
    )

    res = CaulkScanner().scan(tmp_path)
    sast004 = [f for f in res.findings if f.rule_id == "SAST004"]
    lines = sorted(f.line_number for f in sast004 if f.line_number is not None)
    assert lines == [20, 23]


def test_sec007_skips_locales_empty_humanized_and_helm_refs(tmp_path: Path) -> None:
    # 1. Locale / translation files skipped
    loc_dir = tmp_path / "web" / "locales" / "en-US"
    loc_dir.mkdir(parents=True)
    (loc_dir / "auth.json").write_text(
        json.dumps({"password": "Enter your password here", "apiKey": "Create API Key"}),
        encoding="utf-8",
    )

    # 2. Humanized value matching key, empty value, and Helm existingSecret skipped
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "labels.ts").write_text(
        'const labels = {"password": "Password", "clientSecret": "Client Secret", "api_key": ""};\n'
        'const REAL_API_KEY = "prod_real_secret_value_9xQ2mK";\n',
        encoding="utf-8",
    )
    helm_dir = tmp_path / "helm"
    helm_dir.mkdir()
    (helm_dir / "values.yaml").write_text(
        'apiKey: ""\n'
        'existingSecret: "my-release-secret"\n'
        "auth:\n"
        '  existingSecretKey: "admin-password"\n',
        encoding="utf-8",
    )

    res = CaulkScanner().scan(tmp_path)
    sec007 = [f for f in res.findings if f.rule_id == "SEC007"]
    assert len(sec007) == 1
    assert sec007[0].file_path == "src/labels.ts"
    assert sec007[0].line_number == 2


def test_allow_incomplete_cli_pr_trust_and_aggregated_ast_output(tmp_path: Path) -> None:
    # 1. Multiple unparseable Python files -> full list in JSON, aggregated 1-line summary in terminal/step summary
    (tmp_path / "src").mkdir()
    for i in range(7):
        (tmp_path / "src" / f"bad_{i}.py").write_text("def broken(:\n", encoding="utf-8")

    # Strict default exits 3
    res_strict = runner.invoke(app, ["scan", str(tmp_path), "--format", "json", "--no-config"])
    assert res_strict.exit_code == 3
    report = json.loads(res_strict.stdout)
    assert report["summary"]["is_complete"] is False
    assert len(report["errors"]) == 7

    # Terminal and step summary aggregate to 1 line with count + first 5 paths
    scan_res = CaulkScanner().scan(tmp_path)
    term_con = Console(record=True, width=160)
    render_terminal_report(scan_res, console=term_con)
    term_text = term_con.export_text()
    assert "7 file(s)" in term_text
    assert "bad_0.py" in term_text
    assert "bad_4.py" in term_text
    assert "bad_6.py" not in term_text

    step_md = generate_step_summary(report)
    assert "7 file(s)" in step_md
    assert "bad_6.py" not in step_md

    # --allow-incomplete exits 0 when no findings breach threshold, while still reporting is_complete=false
    res_allow = runner.invoke(
        app, ["scan", str(tmp_path), "--allow-incomplete", "--no-config", "--format", "json"]
    )
    assert res_allow.exit_code == 0
    allow_report = json.loads(res_allow.stdout)
    assert allow_report["summary"]["is_complete"] is False

    # PR head .caulk.toml cannot enable allow_incomplete
    repo = tmp_path / "pr_repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-b", "main", str(repo)], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.email", "ci@example.com"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.name", "CI"], check=True, capture_output=True
    )
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "app.py"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "base"], check=True, capture_output=True
    )

    subprocess.run(
        ["git", "-C", str(repo), "checkout", "-b", "pr"], check=True, capture_output=True
    )
    (repo / "broken.py").write_text("def oops(:\n", encoding="utf-8")
    (repo / ".caulk.toml").write_text("[scanner]\nallow_incomplete = true\n", encoding="utf-8")
    subprocess.run(
        ["git", "-C", str(repo), "add", "broken.py", ".caulk.toml"], check=True, capture_output=True
    )
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "pr tries allow_incomplete"],
        check=True,
        capture_output=True,
    )

    tdir = tmp_path / "rtemp"
    tdir.mkdir()
    code = run_action(
        environ={
            "INPUT_PATH": ".",
            "INPUT_SEVERITY_THRESHOLD": "HIGH",
            "INPUT_CHECK_VULNS": "false",
            "INPUT_SCAN_HISTORY": "false",
            "INPUT_PYTHON_VERSION": "3.12",
            "GITHUB_WORKSPACE": str(repo),
            "GITHUB_EVENT_NAME": "pull_request",
            "GITHUB_BASE_REF": "main",
            "RUNNER_TEMP": str(tdir),
        }
    )
    assert code == 3
