"""Regression tests for v0.4.0 release-blocker fixes."""

from __future__ import annotations

import json
from io import StringIO
from pathlib import Path

from rich.console import Console

from caulk.config import CaulkConfig
from caulk.discovery import DiscoveredFile, ProjectInventory
from caulk.models import Severity
from caulk.redaction import redact_line
from caulk.reporting.sarif import generate_sarif_report
from caulk.reporting.summary import generate_step_summary
from caulk.reporting.terminal import render_terminal_report
from caulk.rules.base import ScanContext
from caulk.rules.python_sast import UnsafeDeserializationRule
from caulk.rules.secrets import HardcodedCredentialAssignmentRule
from caulk.scanner import CaulkScanner


def test_sec007_json_and_nested_json_objects(tmp_path: Path) -> None:
    json_content = json.dumps(
        {
            "admin_password": "JsonAdminPassword99",
            "auth": {
                "jwt_secret": "NestedJwtSecret8877",
                "db_password": "your_api_key_here",  # placeholder must remain suppressed
            },
        },
        indent=2,
    )
    single_dict = "{'api_key': 'SingleQuoteSecret12'}\n"

    f1 = tmp_path / "secrets.json"
    f1.write_text(json_content, encoding="utf-8")
    f2 = tmp_path / "dict.py"
    f2.write_text(single_dict, encoding="utf-8")

    d1 = DiscoveredFile(f1, "secrets.json", len(json_content))
    d2 = DiscoveredFile(f2, "dict.py", len(single_dict))
    ctx = ScanContext(
        inventory=ProjectInventory(root_path=tmp_path, files=[d1, d2]), config=CaulkConfig()
    )

    rule = HardcodedCredentialAssignmentRule()
    findings1 = rule.scan_file(d1, ctx)
    assert len(findings1) == 2
    assert all("JsonAdminPassword99" not in f.evidence for f in findings1)
    assert all("NestedJwtSecret8877" not in f.evidence for f in findings1)

    findings2 = rule.scan_file(d2, ctx)
    assert len(findings2) == 1
    assert "SingleQuoteSecret12" not in findings2[0].evidence


def test_sast004_positional_and_aliased_safeloader(tmp_path: Path) -> None:
    code = """
import yaml
import yaml as y
from yaml import SafeLoader as SL

def handle(raw_yaml):
    # Safe positional & keyword SafeLoader variants -> must NOT trigger
    a = yaml.load(raw_yaml, yaml.SafeLoader)
    b = yaml.load(raw_yaml, yaml.CSafeLoader)
    c = yaml.load(raw_yaml, yaml.BaseLoader)
    d = y.load(raw_yaml, SL)
    e = yaml.load(raw_yaml, Loader=yaml.SafeLoader)

    # Unsafe calls -> MUST trigger
    u1 = yaml.load(raw_yaml)
    u2 = yaml.load(raw_yaml, yaml.UnsafeLoader)
    u3 = y.load(raw_yaml, Loader=yaml.Loader)
    return a, b, c, d, e, u1, u2, u3
"""
    f = tmp_path / "yaml_test.py"
    f.write_text(code, encoding="utf-8")
    dfile = DiscoveredFile(f, "yaml_test.py", len(code))
    ctx = ScanContext(
        inventory=ProjectInventory(root_path=tmp_path, files=[dfile]), config=CaulkConfig()
    )

    findings = UnsafeDeserializationRule().scan_file(dfile, ctx)
    assert len(findings) == 3
    assert [x.line_number for x in findings] == [15, 16, 17]


def test_inline_suppression_cannot_be_spoofed_by_string_literals(tmp_path: Path) -> None:
    (tmp_path / "spoof.py").write_text(
        'DEBUG = True; msg = "# caulk: ignore CFG001"\n',
        encoding="utf-8",
    )
    (tmp_path / "docstring_spoof.py").write_text(
        'DEBUG = True; s = """\n# caulk: ignore CFG001\n"""\n',
        encoding="utf-8",
    )
    (tmp_path / "unrelated.py").write_text(
        "DEBUG = True  # enable debug for local testing\n",
        encoding="utf-8",
    )
    (tmp_path / "valid.py").write_text(
        "DEBUG = True  # caulk: ignore CFG001 - intentional dev toggle\n",
        encoding="utf-8",
    )

    result = CaulkScanner().scan(tmp_path)
    flagged_files = {f.file_path for f in result.findings if f.rule_id == "CFG001"}
    assert "spoof.py" in flagged_files
    assert "docstring_spoof.py" in flagged_files
    assert "unrelated.py" in flagged_files
    assert "valid.py" not in flagged_files


def test_redaction_preserves_variable_names_and_masks_across_all_outputs(tmp_path: Path) -> None:
    stripe = "sk_" + "live_" + "99887766554433221100aabbccdd"
    (tmp_path / "app.py").write_text(
        f'aws_secret_key = "MixedCaseAwsSecretKeyAlpha"\nstripe_api_key = "{stripe}"\n',
        encoding="utf-8",
    )
    (tmp_path / ".env").write_text("DB_PASSWORD=UnquotedEnvPass9988\n", encoding="utf-8")
    (tmp_path / "config.yml").write_text("jwt_secret: YamlJwtSecretValue123\n", encoding="utf-8")
    (tmp_path / "secrets.json").write_text(
        '{"admin_password": "JsonAdminPassword99"}\n', encoding="utf-8"
    )

    # Unit check on double-pass SEC007 evidence formatting
    sec007_ev = "Credential assignment 'aws_secret_key': aws_secret_key = \"Mi****************ha\""
    assert "aws_secret_key" in redact_line(sec007_ev)
    assert "aw**********ey" not in redact_line(sec007_ev)

    result = CaulkScanner().scan(tmp_path)
    sec007_findings = [f for f in result.findings if f.rule_id == "SEC007"]
    assert len(sec007_findings) == 5
    app_sec007 = next(f for f in sec007_findings if f.file_path == "app.py" and f.line_number == 1)
    assert "aws_secret_key" in app_sec007.evidence

    # Verify zero leaks across Terminal, JSON, SARIF, and Step Summary
    buf = StringIO()
    render_terminal_report(result, console=Console(file=buf, no_color=True, width=120))
    channels = [
        buf.getvalue(),
        result.to_json(),
        generate_sarif_report(result),
        generate_step_summary(result.to_dict(), threshold=Severity.HIGH),
    ]
    for secret in (
        "MixedCaseAwsSecretKeyAlpha",
        stripe,
        "UnquotedEnvPass9988",
        "YamlJwtSecretValue123",
        "JsonAdminPassword99",
    ):
        for ch in channels:
            assert secret not in ch
