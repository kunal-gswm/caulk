"""Tests for PR 1a: anchored finding_id, static rule metadata, explain/rules CLI, and output parity."""

from __future__ import annotations

import io
import json
import re
from dataclasses import replace
from pathlib import Path

from rich.console import Console
from typer.testing import CliRunner

from caulk.baseline import BaselineFile
from caulk.cli import app
from caulk.finding_id import assign_finding_ids, compute_finding_id_map
from caulk.models import Confidence, Finding, FindingCategory, Severity
from caulk.reporting.json_report import generate_json_report
from caulk.reporting.pdf_report import write_pdf_report
from caulk.reporting.sarif import generate_sarif_report
from caulk.reporting.terminal import render_terminal_report
from caulk.rule_metadata import ALL_RULE_METADATA, get_rule_metadata
from caulk.rules import registry
from caulk.scanner import CaulkScanner

FINDING_ID_RE = re.compile(r"^caulk1:[A-Z]+\d+:[0-9a-f]{16}$")


def _scan_ids(repo: Path) -> dict[tuple[str, str, int | None], str]:
    scanner = CaulkScanner()
    result = scanner.scan(repo)
    assigned = assign_finding_ids(result.findings, root_path=repo)
    return {(f.rule_id, f.file_path, f.line_number): fid for f, fid in assigned}


def test_finding_id_format_and_all_categories(tmp_path: Path) -> None:
    findings = [
        Finding(
            rule_id="SEC002",
            title="AWS Key",
            description="AWS key",
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            category=FindingCategory.SECRET,
            file_path="src/cfg.py",
            line_number=2,
            evidence="AKIA...",
            impact="High",
            remediation="Rotate",
            content="AKIA1234567890ABCDEF",
        ),
        Finding(
            rule_id="SAST003",
            title="Code Injection",
            description="eval",
            severity=Severity.MEDIUM,
            confidence=Confidence.MEDIUM,
            category=FindingCategory.SAST,
            file_path="src/app.py",
            line_number=3,
            evidence="eval(user_expr)",
            impact="RCE",
            remediation="Avoid eval",
            content="eval(user_expr)",
        ),
        Finding(
            rule_id="CFG003",
            title="Docker root",
            description="root user",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            category=FindingCategory.CONFIGURATION,
            file_path="Dockerfile",
            line_number=1,
            evidence="FROM python:3.12",
            impact="Root",
            remediation="Add USER",
            content="FROM python:3.12",
        ),
        Finding(
            rule_id="DEP001",
            title="Unpinned dep",
            description="unpinned",
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            category=FindingCategory.DEPENDENCY,
            file_path="requirements.txt",
            line_number=1,
            evidence="requests",
            impact="Supply chain",
            remediation="Pin",
            content="requests",
        ),
        Finding(
            rule_id="WEB006",
            title="Missing HSTS",
            description="No HSTS",
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            category=FindingCategory.WEB,
            file_path="https://example.test/login",
            line_number=None,
            evidence="Missing Strict-Transport-Security",
            impact="Downgrade",
            remediation="Add HSTS",
            content="GET https://example.test/login -> missing HSTS",
        ),
        Finding(
            rule_id="LOG003",
            title="Path traversal probe",
            description="traversal",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            category=FindingCategory.LOGS,
            file_path="access.log",
            line_number=10,
            evidence="GET /../../etc/passwd",
            impact="Recon",
            remediation="Block",
            content="GET /../../etc/passwd",
        ),
    ]
    assigned = assign_finding_ids(findings, root_path=tmp_path)
    assert len(assigned) == len(findings)
    for f, fid in assigned:
        assert FINDING_ID_RE.match(fid), f"Bad format for {f.rule_id}: {fid}"
        assert fid.startswith(f"caulk1:{f.rule_id}:")


def test_prop1_fix_a_preserves_distinguishable_b(tmp_path: Path) -> None:
    app_py = tmp_path / "app.py"
    # Synthetic non-secret test values with distinct variable names
    app_py.write_text(
        "def load_keys():\n"
        '    API_KEY = "aK9mPx2qR7vL4nW8zT3yB6"\n'
        '    SECRET_KEY = "xN4pQw8rM2vK7jL5tY9cZ1"\n'
        "    a = eval(user_a)\n"
        "    b = eval(user_b)\n"
        "    return a, b\n",
        encoding="utf-8",
    )
    before = _scan_ids(tmp_path)
    sec_before = [(ln, fid) for (rid, _, ln), fid in before.items() if rid == "SEC007"]
    sast_before = [(ln, fid) for (rid, _, ln), fid in before.items() if rid == "SAST003"]
    assert len(sec_before) == 2
    assert len(sast_before) == 2
    sec_b_id = dict(sec_before)[3]
    sast_b_id = dict(sast_before)[5]

    # Fix A (remove API_KEY and eval(user_a))
    app_py.write_text(
        "def load_keys():\n"
        '    SECRET_KEY = "xN4pQw8rM2vK7jL5tY9cZ1"\n'
        "    b = eval(user_b)\n"
        "    return b\n",
        encoding="utf-8",
    )
    after = _scan_ids(tmp_path)
    sec_after = [fid for (rid, _, _), fid in after.items() if rid == "SEC007"]
    sast_after = [fid for (rid, _, _), fid in after.items() if rid == "SAST003"]
    assert sec_after == [sec_b_id]
    assert sast_after == [sast_b_id]


def test_prop2_line_shift_invariance(tmp_path: Path) -> None:
    app_py = tmp_path / "app.py"
    app_py.write_text(
        "def handler(x):\n    return eval(x)\n",
        encoding="utf-8",
    )
    id_before = next(iter(_scan_ids(tmp_path).values()))

    app_py.write_text(
        "# comment 1\n# comment 2\n\n\ndef handler(x):\n    # inner comment\n    return eval(x)\n",
        encoding="utf-8",
    )
    id_after = next(iter(_scan_ids(tmp_path).values()))
    assert id_before == id_after


def test_prop3_determinism_under_shuffled_order(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("def f(x):\n    return eval(x)\n", encoding="utf-8")
    (tmp_path / "b.py").write_text("def g(y):\n    return exec(y)\n", encoding="utf-8")
    result = CaulkScanner().scan(tmp_path)
    forward = compute_finding_id_map(result.findings, root_path=tmp_path)
    reversed_findings = list(reversed(result.findings))
    backward = compute_finding_id_map(reversed_findings, root_path=tmp_path)
    assert forward == backward


def test_prop4_cross_platform_path_invariance(tmp_path: Path) -> None:
    f_win = Finding(
        rule_id="SAST003",
        title="Code Injection",
        description="eval",
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        category=FindingCategory.SAST,
        file_path=r"pkg\sub\mod.py",
        line_number=1,
        evidence="eval(x)",
        impact="RCE",
        remediation="Avoid",
        content="eval(x)",
    )
    f_posix = replace(f_win, file_path="pkg/sub/mod.py")
    id_win = assign_finding_ids([f_win], root_path=tmp_path)[0][1]
    id_posix = assign_finding_ids([f_posix], root_path=tmp_path)[0][1]
    assert id_win == id_posix


def test_prop5_no_secret_material_or_salt_dependency(tmp_path: Path) -> None:
    f1 = Finding(
        rule_id="SEC009",
        title="Provider token",
        description="Stripe test token",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=FindingCategory.SECRET,
        file_path="src/pay.py",
        line_number=1,
        evidence="sk_test_***",
        impact="Leak",
        remediation="Rotate",
        content="sk_test_" + "AAAA1111BBBB2222CCCC3333",
    )
    f2 = replace(f1, content="sk_test_" + "ZZZZ9999YYYY8888XXXX7777")
    id1 = assign_finding_ids([f1], root_path=tmp_path)[0][1]
    id2 = assign_finding_ids([f2], root_path=tmp_path)[0][1]
    assert id1 == id2


def test_prop6_baseline_independence(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        'API_PASSWORD = "synthetic_password_value_999"\n',
        encoding="utf-8",
    )
    ids_without = _scan_ids(tmp_path)

    res = CaulkScanner().scan(tmp_path)
    bf = BaselineFile.from_findings(res.findings, salt="00" * 32)
    (tmp_path / ".caulk-baseline.json").write_text(json.dumps(bf.to_dict()), encoding="utf-8")
    ids_with_salt_a = _scan_ids(tmp_path)

    bf2 = BaselineFile.from_findings(res.findings, salt="ff" * 32)
    (tmp_path / ".caulk-baseline.json").write_text(json.dumps(bf2.to_dict()), encoding="utf-8")
    ids_with_salt_b = _scan_ids(tmp_path)

    assert ids_without == ids_with_salt_a == ids_with_salt_b


def test_prop7_duplicate_occurrence_uniqueness(tmp_path: Path) -> None:
    app_py = tmp_path / "app.py"
    app_py.write_text(
        "def dup(x):\n    a = eval(x)\n    b = eval(x)\n    return a, b\n",
        encoding="utf-8",
    )
    ids = list(_scan_ids(tmp_path).values())
    assert len(ids) == 2
    assert len(set(ids)) == 2


def test_prop8_anchor_change_sensitivity(tmp_path: Path) -> None:
    app_py = tmp_path / "app.py"
    app_py.write_text("def func_a(x):\n    return eval(x)\n", encoding="utf-8")
    id_a = next(iter(_scan_ids(tmp_path).values()))

    app_py.write_text("def func_b(x):\n    return eval(x)\n", encoding="utf-8")
    id_b = next(iter(_scan_ids(tmp_path).values()))
    assert id_a != id_b


def test_prop9_rule_id_separation(tmp_path: Path) -> None:
    f1 = Finding(
        rule_id="SEC005",
        title="Slack",
        description="Slack",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        category=FindingCategory.SECRET,
        file_path="src/s.py",
        line_number=1,
        evidence="xoxb-...",
        impact="Leak",
        remediation="Rotate",
        content="xoxb-" + "1111111111-2222222222-AAAAAAAAAAAAAAAAAAAAAAAA",
    )
    f2 = replace(f1, rule_id="SEC009")
    assigned = assign_finding_ids([f1, f2], root_path=tmp_path)
    assert assigned[0][1] != assigned[1][1]


def test_prop10_severity_calibration_stability(tmp_path: Path) -> None:
    f_high = Finding(
        rule_id="SAST003",
        title="Code Injection",
        description="eval",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=FindingCategory.SAST,
        file_path="src/app.py",
        line_number=5,
        evidence="eval(x)",
        impact="RCE",
        remediation="Avoid",
        content="eval(x)",
    )
    f_low = replace(f_high, severity=Severity.LOW, confidence=Confidence.LOW)
    assert (
        assign_finding_ids([f_high], root_path=tmp_path)[0][1]
        == assign_finding_ids([f_low], root_path=tmp_path)[0][1]
    )


def test_prop11_format_consistency_across_subsets(tmp_path: Path) -> None:
    f_high = Finding(
        rule_id="SAST001",
        title="SQLi",
        description="SQLi",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=FindingCategory.SAST,
        file_path="src/db.py",
        line_number=10,
        evidence="cursor.execute(q)",
        impact="SQLi",
        remediation="Parameterize",
        content="cursor.execute(q)",
    )
    f_low = Finding(
        rule_id="DEP001",
        title="Unpinned",
        description="Unpinned",
        severity=Severity.LOW,
        confidence=Confidence.HIGH,
        category=FindingCategory.DEPENDENCY,
        file_path="requirements.txt",
        line_number=1,
        evidence="flask",
        impact="Supply chain",
        remediation="Pin",
        content="flask",
    )
    all_ids = {
        (f.rule_id, f.file_path, f.line_number): fid
        for f, fid in assign_finding_ids([f_high, f_low], root_path=tmp_path)
    }
    subset_ids = {
        (f.rule_id, f.file_path, f.line_number): fid
        for f, fid in assign_finding_ids([f_high], root_path=tmp_path)
    }
    key = (f_high.rule_id, f_high.file_path, f_high.line_number)
    assert subset_ids[key] == all_ids[key]


def test_static_rule_metadata_covers_all_rules() -> None:
    registered_ids = {r.rule_id for r in registry.all_rules()}
    assert registered_ids.issubset(ALL_RULE_METADATA.keys())
    for rid in registered_ids:
        meta = get_rule_metadata(rid)
        assert meta is not None
        assert meta.why.strip()
        assert len(meta.triage_hints) >= 1
        assert all(h.strip() for h in meta.triage_hints)
        assert meta.fix_hint.strip()
    # Non-registry rules must also be covered
    for extra in ("DEP003", "WEB001", "WEB022", "LOG001", "LOG007"):
        meta = get_rule_metadata(extra)
        assert meta is not None, f"Missing metadata for {extra}"
        assert meta.why.strip()
        assert meta.triage_hints
        assert meta.fix_hint.strip()


def test_cli_rules_json_and_explain() -> None:
    runner = CliRunner()
    res_rules = runner.invoke(app, ["rules", "--format", "json"])
    assert res_rules.exit_code == 0, res_rules.output
    data = json.loads(res_rules.output)
    assert len(data) == len(registry.all_rules())
    for item in data:
        assert "why" in item and isinstance(item["why"], str) and item["why"]
        assert "triage_hints" in item and isinstance(item["triage_hints"], list)
        assert "fix_hint" in item and isinstance(item["fix_hint"], str) and item["fix_hint"]

    res_explain = runner.invoke(app, ["explain", "SAST001"])
    assert res_explain.exit_code == 0, res_explain.output
    assert "SAST001" in res_explain.output
    assert "Why" in res_explain.output or "why" in res_explain.output.lower()

    res_explain_json = runner.invoke(app, ["explain", "DEP003", "--format", "json"])
    assert res_explain_json.exit_code == 0, res_explain_json.output
    exp_data = json.loads(res_explain_json.output)
    assert exp_data["rule_id"] == "DEP003"
    assert exp_data["why"]
    assert exp_data["triage_hints"]
    assert exp_data["fix_hint"]

    res_bad = runner.invoke(app, ["explain", "NOPE999"])
    assert res_bad.exit_code == 2


def test_existing_output_formats_unchanged_no_finding_id(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("def f(x):\n    return eval(x)\n", encoding="utf-8")
    result = CaulkScanner().scan(tmp_path)

    json_text = generate_json_report(result)
    assert "finding_id" not in json_text
    sarif_text = generate_sarif_report(result)
    assert "finding_id" not in sarif_text
    buf = io.StringIO()
    render_terminal_report(result, console=Console(file=buf, force_terminal=False))
    term_text = buf.getvalue()
    assert "finding_id" not in term_text
    assert "caulk1:" not in term_text
    pdf_path = tmp_path / "report.pdf"
    write_pdf_report(result, pdf_path)
    assert b"caulk1:" not in pdf_path.read_bytes()

    runner = CliRunner()
    # Exit 0 on clean/below-threshold scan, 1 on threshold breach, 2 on bad CLI usage, 3 on missing path
    res_zero = runner.invoke(
        app, ["scan", str(tmp_path), "--offline", "--severity-threshold", "CRITICAL"]
    )
    assert res_zero.exit_code == 0
    res_one = runner.invoke(
        app, ["scan", str(tmp_path), "--offline", "--severity-threshold", "MEDIUM"]
    )
    assert res_one.exit_code == 1
    res_two = runner.invoke(app, ["scan", str(tmp_path), "--format", "invalid_fmt"])
    assert res_two.exit_code == 2
    (tmp_path / "broken.py").write_text("def broken(:\n", encoding="utf-8")
    res_three = runner.invoke(
        app, ["scan", str(tmp_path), "--offline", "--severity-threshold", "CRITICAL"]
    )
    assert res_three.exit_code == 3


def test_hierarchical_key_path_anchor_yaml_json_toml(tmp_path: Path) -> None:
    # YAML: same leaf key under two parent sections must get distinct finding_ids
    yaml_file = tmp_path / "config.yml"
    yaml_file.write_text(
        "services:\n"
        "  alpha:\n"
        '    api_key: "aK9mPx2qR7vL4nW8zT3yB6"\n'
        "  beta:\n"
        '    api_key: "xN4pQw8rM2vK7jL5tY9cZ1"\n',
        encoding="utf-8",
    )
    # JSON: same leaf key under two parent objects
    json_file = tmp_path / "settings.json"
    json_file.write_text(
        "{\n"
        '  "primary": {\n'
        '    "password": "mQ8zK2pL9xR4vN7tY3wB5"\n'
        "  },\n"
        '  "secondary": {\n'
        '    "password": "jP5vT9nL3kW7xR2qM8yC4"\n'
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    # TOML: same leaf key under two [tables]
    toml_file = tmp_path / "app.toml"
    toml_file.write_text(
        "[auth]\n"
        'secret_key = "rT7yN2pK9vM4xQ8wL3jB6"\n\n'
        "[payments]\n"
        'secret_key = "bV4nM8kQ2pL7xR9tY3wC5"\n',
        encoding="utf-8",
    )

    ids = _scan_ids(tmp_path)
    yaml_ids = [
        fid for (rid, fp, _), fid in ids.items() if rid == "SEC007" and fp.endswith("config.yml")
    ]
    json_ids = [
        fid for (rid, fp, _), fid in ids.items() if rid == "SEC007" and fp.endswith("settings.json")
    ]
    toml_ids = [
        fid for (rid, fp, _), fid in ids.items() if rid == "SEC007" and fp.endswith("app.toml")
    ]
    assert len(yaml_ids) == 2 and len(set(yaml_ids)) == 2
    assert len(json_ids) == 2 and len(set(json_ids)) == 2
    assert len(toml_ids) == 2 and len(set(toml_ids)) == 2

    # Verify they don't collapse even when values are in the same length bucket:
    # if leaf-only anchor were used, both would have identical base tuples and differ ONLY by occurrence_index,
    # so removing the first one would shift the second one's ID!
    b_yaml_before = ids[("SEC007", "config.yml", 5)]
    b_json_before = ids[("SEC007", "settings.json", 6)]
    b_toml_before = ids[("SEC007", "app.toml", 5)]

    yaml_file.write_text(
        'services:\n  beta:\n    api_key: "xN4pQw8rM2vK7jL5tY9cZ1"\n',
        encoding="utf-8",
    )
    json_file.write_text(
        '{\n  "secondary": {\n    "password": "jP5vT9nL3kW7xR2qM8yC4"\n  }\n}\n',
        encoding="utf-8",
    )
    toml_file.write_text(
        '[payments]\nsecret_key = "bV4nM8kQ2pL7xR9tY3wC5"\n',
        encoding="utf-8",
    )

    ids_after = _scan_ids(tmp_path)
    assert ids_after[("SEC007", "config.yml", 3)] == b_yaml_before
    assert ids_after[("SEC007", "settings.json", 3)] == b_json_before
    assert ids_after[("SEC007", "app.toml", 2)] == b_toml_before


def test_list_insertion_does_not_shift_unrelated_or_index_anchors(tmp_path: Path) -> None:
    yaml_file = tmp_path / "pipeline.yml"
    yaml_file.write_text(
        "endpoints:\n"
        "  - name: first\n"
        '    api_key: "kQ9mPx2qR7vL4nW8zT3yB6"\n'
        "other:\n"
        '  db_password: "pN4vQw8rM2vK7jL5tY9cZ1"\n',
        encoding="utf-8",
    )
    before = _scan_ids(tmp_path)
    list_item_id_before = before[("SEC007", "pipeline.yml", 3)]
    other_id_before = before[("SEC007", "pipeline.yml", 5)]

    # Insert a new non-secret list item before the existing one
    yaml_file.write_text(
        "endpoints:\n"
        "  - name: inserted\n"
        "    enabled: true\n"
        "  - name: first\n"
        '    api_key: "kQ9mPx2qR7vL4nW8zT3yB6"\n'
        "other:\n"
        '  db_password: "pN4vQw8rM2vK7jL5tY9cZ1"\n',
        encoding="utf-8",
    )
    after = _scan_ids(tmp_path)
    assert after[("SEC007", "pipeline.yml", 5)] == list_item_id_before
    assert after[("SEC007", "pipeline.yml", 7)] == other_id_before
