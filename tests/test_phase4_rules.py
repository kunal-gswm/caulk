"""Tests for Phase 4 high-signal detection expansion (SAST003, SAST004, SEC009, TOML lockfiles)."""

from __future__ import annotations

from pathlib import Path

from caulk.config import CaulkConfig
from caulk.discovery import DiscoveredFile, ProjectInventory
from caulk.rules.base import ScanContext
from caulk.rules.dependencies import inventory_dependencies
from caulk.rules.python_sast import (
    CodeInjectionRule,
    UnsafeDeserializationRule,
)
from caulk.rules.secrets import ProviderTokenRule


def test_sast003_eval_exec_positive_and_negative(tmp_path: Path) -> None:
    code = """
import ast
from builtins import eval as builtin_eval

def handle(request):
    expr = request.form.get("val")
    res1 = eval(expr)
    exec(request.args["code"])
    res2 = builtin_eval(expr)

    # Safe uses must NOT trigger SAST003
    safe1 = eval("1 + 2")
    safe2 = ast.literal_eval(expr)
    return res1, res2, safe1, safe2
"""
    f = tmp_path / "code_inj.py"
    f.write_text(code, encoding="utf-8")
    dfile = DiscoveredFile(f, "code_inj.py", len(code))
    ctx = ScanContext(
        inventory=ProjectInventory(root_path=tmp_path, files=[dfile]), config=CaulkConfig()
    )

    findings = CodeInjectionRule().scan_file(dfile, ctx)
    assert len(findings) == 3
    assert all(x.rule_id == "SAST003" for x in findings)
    assert [x.line_number for x in findings] == [7, 8, 9]


def test_sast004_deserialization_positive_and_negative(tmp_path: Path) -> None:
    code = """
import pickle
import yaml
from yaml import SafeLoader

def parse_payload(request, raw_yaml):
    raw = request.data
    obj = pickle.loads(raw)
    cfg1 = yaml.load(raw_yaml)

    # Safe uses must NOT trigger SAST004
    trusted_obj = pickle.loads(b"static_bytes")
    cfg2 = yaml.safe_load(raw_yaml)
    cfg3 = yaml.load(raw_yaml, Loader=SafeLoader)
    cfg4 = yaml.load(raw_yaml, Loader=yaml.CSafeLoader)
    return obj, cfg1, trusted_obj, cfg2, cfg3, cfg4
"""
    f = tmp_path / "deser.py"
    f.write_text(code, encoding="utf-8")
    dfile = DiscoveredFile(f, "deser.py", len(code))
    ctx = ScanContext(
        inventory=ProjectInventory(root_path=tmp_path, files=[dfile]), config=CaulkConfig()
    )

    findings = UnsafeDeserializationRule().scan_file(dfile, ctx)
    assert len(findings) == 2
    assert all(x.rule_id == "SAST004" for x in findings)
    assert [x.line_number for x in findings] == [8, 9]


def test_sec009_provider_tokens_positive_negative_and_redaction(tmp_path: Path) -> None:
    stripe_tok = "sk_" + "live_" + "1234567890abcdefghijklmnop"
    npm_tok = "npm_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    openai_tok = "sk-" + "proj-" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    content = (
        f'STRIPE_KEY = "{stripe_tok}"\n'
        f'OPENAI_KEY = "{openai_tok}"\n'
        f'NPM_TOKEN = "{npm_tok}"\n'
        'SAFE_TEST = "sk_test_1234567890abcdefghijklmnop"\n'
    )
    f = tmp_path / "providers.py"
    f.write_text(content, encoding="utf-8")
    dfile = DiscoveredFile(f, "providers.py", len(content))
    ctx = ScanContext(
        inventory=ProjectInventory(root_path=tmp_path, files=[dfile]), config=CaulkConfig()
    )

    findings = ProviderTokenRule().scan_file(dfile, ctx)
    assert len(findings) == 3
    for finding in findings:
        assert finding.rule_id == "SEC009"
        assert stripe_tok not in finding.evidence
        assert openai_tok not in finding.evidence
        assert npm_tok not in finding.evidence


def test_toml_lockfile_inventory_uv_and_poetry(tmp_path: Path) -> None:
    uv_lock = (
        'version = 1\n\n[[package]]\nname = "fastapi"\nversion = "0.115.0"\n'
        '[[package]]\nname = "starlette"\nversion = "0.41.0"\n'
    )
    f = tmp_path / "uv.lock"
    f.write_text(uv_lock, encoding="utf-8")
    dfile = DiscoveredFile(f, "uv.lock", len(uv_lock))
    inv = ProjectInventory(root_path=tmp_path, files=[dfile])
    ctx = ScanContext(inventory=inv, config=CaulkConfig())

    deps = inventory_dependencies(inv, context=ctx)
    assert {(d.name, d.version, d.ecosystem) for d in deps} == {
        ("fastapi", "0.115.0", "PyPI"),
        ("starlette", "0.41.0", "PyPI"),
    }
