"""Tests for SAST003 non-constant eval/exec/compile advisory detection."""

from __future__ import annotations

from pathlib import Path

from caulk.config import CaulkConfig
from caulk.discovery import DiscoveredFile, ProjectInventory
from caulk.models import Confidence, Severity
from caulk.rules.base import ScanContext
from caulk.rules.python_sast import CodeInjectionRule
from caulk.scanner import CaulkScanner


def _scan_code_rule(tmp_path: Path, rel_path: str, code: str) -> list:
    target = tmp_path / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(code, encoding="utf-8")
    dfile = DiscoveredFile(target, rel_path, len(code))
    ctx = ScanContext(
        inventory=ProjectInventory(root_path=tmp_path, files=[dfile]),
        config=CaulkConfig(),
    )
    return CodeInjectionRule().scan_file(dfile, ctx)


def test_sast003_nonconstant_param_fstring_concat_compile_are_medium(tmp_path: Path) -> None:
    code = """
def run_dynamic(expr: str, code_str: str, name: str):
    r1 = eval(expr)
    exec(f"x = {code_str}")
    r2 = eval("val_" + name)
    r3 = compile(expr, "<string>", "eval")
    r4 = eval("a = {}".format(name))
    return r1, r2, r3, r4
"""
    findings = _scan_code_rule(tmp_path, "src/app.py", code)
    assert len(findings) == 5
    assert [f.line_number for f in findings] == [3, 4, 5, 6, 7]
    for finding in findings:
        assert finding.rule_id == "SAST003"
        assert finding.severity == Severity.MEDIUM
        assert finding.confidence == Confidence.MEDIUM


def test_sast003_tainted_web_input_stays_critical(tmp_path: Path) -> None:
    code = """
from flask import request

def endpoint():
    expr = request.args.get("expr", "")
    return eval(expr)
"""
    findings = _scan_code_rule(tmp_path, "src/views.py", code)
    assert len(findings) == 1
    assert findings[0].rule_id == "SAST003"
    assert findings[0].severity == Severity.CRITICAL
    assert findings[0].confidence == Confidence.HIGH


def test_sast003_constant_and_literal_eval_emit_nothing(tmp_path: Path) -> None:
    code = """
import ast

def safe_calls(expr: str):
    a = eval("1 + 2")
    exec("x = 1")
    b = compile("x + 1", "<string>", "eval")
    c = ast.literal_eval(expr)
    return a, b, c
"""
    findings = _scan_code_rule(tmp_path, "src/safe.py", code)
    assert findings == []


def test_sast003_nonconstant_downgrades_under_tests_path(tmp_path: Path) -> None:
    code = """
def helper(expr: str):
    return eval(expr)
"""
    src_dir = tmp_path / "tests"
    src_dir.mkdir(parents=True, exist_ok=True)
    (src_dir / "test_eval.py").write_text(code, encoding="utf-8")

    result = CaulkScanner(check_vulns=False).scan(tmp_path)
    sast003 = [f for f in result.findings if f.rule_id == "SAST003"]
    assert len(sast003) == 1
    assert sast003[0].severity == Severity.LOW
    assert sast003[0].confidence == Confidence.LOW


def test_sast003_module_rebound_compile_eval_exec_ignored(tmp_path: Path) -> None:
    def_compile = """
def compile(pattern, flags=0):
    return pattern

def run(expr: str):
    return compile(expr)
"""
    re_compile = """
from re import compile

def match(pat: str):
    return compile(pat)
"""
    assign_eval_class_exec = """
eval = lambda x: x

class exec:
    def __init__(self, v):
        self.v = v

def run(x: str):
    return eval(x), exec(x)
"""
    builtin_compile = """
def run(expr: str):
    return compile(expr, "<string>", "eval")
"""
    assert _scan_code_rule(tmp_path, "src/rebound_def.py", def_compile) == []
    assert _scan_code_rule(tmp_path, "src/rebound_re.py", re_compile) == []
    assert _scan_code_rule(tmp_path, "src/rebound_assign_cls.py", assign_eval_class_exec) == []

    findings = _scan_code_rule(tmp_path, "src/builtin_compile.py", builtin_compile)
    assert len(findings) == 1
    assert findings[0].rule_id == "SAST003"
    assert findings[0].severity == Severity.MEDIUM


def test_sast003_nested_exec_compile_emits_single_finding(tmp_path: Path) -> None:
    code = """
from flask import request

def load_cfg(source: str, path: str):
    ns = {}
    exec(compile(source, path, "exec"), ns)
    return ns

def run_req():
    return eval(compile(request.args.get("x", ""), "<string>", "eval"))
"""
    findings = _scan_code_rule(tmp_path, "src/loader.py", code)
    assert len(findings) == 2
    assert [(f.line_number, f.severity) for f in findings] == [
        (6, Severity.MEDIUM),
        (10, Severity.CRITICAL),
    ]


def test_sast003_lib_and_libs_downgrade_advisory_only_keep_tainted_critical(
    tmp_path: Path,
) -> None:
    nontainted = """
def run(expr: str):
    return eval(expr)
"""
    tainted = """
from flask import request

def ep():
    return eval(request.args.get("x", ""))
"""
    (tmp_path / "lib" / "pkg").mkdir(parents=True)
    (tmp_path / "libs" / "pkg").mkdir(parents=True)
    (tmp_path / "lib" / "pkg" / "adv.py").write_text(nontainted, encoding="utf-8")
    (tmp_path / "libs" / "pkg" / "adv2.py").write_text(nontainted, encoding="utf-8")
    (tmp_path / "lib" / "pkg" / "tainted.py").write_text(tainted, encoding="utf-8")

    result = CaulkScanner(check_vulns=False).scan(tmp_path)
    by_path = {f.file_path.replace("\\", "/"): f for f in result.findings if f.rule_id == "SAST003"}
    assert len(by_path) == 3
    assert by_path["lib/pkg/adv.py"].severity == Severity.LOW
    assert by_path["lib/pkg/adv.py"].confidence == Confidence.LOW
    assert by_path["libs/pkg/adv2.py"].severity == Severity.LOW
    assert by_path["libs/pkg/adv2.py"].confidence == Confidence.LOW
    assert by_path["lib/pkg/tainted.py"].severity == Severity.CRITICAL
    assert by_path["lib/pkg/tainted.py"].confidence == Confidence.HIGH
