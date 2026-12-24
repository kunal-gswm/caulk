"""Regression tests for recall gaps identified in the 0.8.0 head-to-head evaluation."""

from __future__ import annotations

import pathlib

from caulk.models import Severity
from caulk.scanner import CaulkScanner


def _scan_text(tmp_path: pathlib.Path, rel_path: str, content: str):
    fpath = tmp_path / rel_path
    fpath.parent.mkdir(parents=True, exist_ok=True)
    fpath.write_text(content, encoding="utf-8")
    return CaulkScanner().scan(tmp_path).findings


# 1. Slack tokens (xoxb-, xoxp-, xoxa-, xoxr-, xapp-)
def test_sec005_detects_slack_api_tokens(tmp_path: pathlib.Path) -> None:
    for prefix in ("xoxb", "xoxp", "xoxa", "xoxr"):
        sub = tmp_path / prefix
        token = "-".join([prefix, "918273645012", "837465910283", "kLmNpQrStUvWxYz9a8b7c6d5e4"])
        findings = _scan_text(sub, "src/notify.py", f'SLACK_TOKEN = "{token}"\n')
        sec5 = [f for f in findings if f.rule_id == "SEC005"]
        assert len(sec5) == 1, f"Expected SEC005 for {prefix}"
        assert sec5[0].severity == Severity.CRITICAL
        assert token not in sec5[0].evidence

    xapp_tok = "-".join(
        ["xapp", "1", "A0918273645", "9182736450123", "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d"]
    )
    xapp_findings = _scan_text(tmp_path / "xapp", "src/app.py", f'APP_TOKEN = "{xapp_tok}"\n')
    sec5_xapp = [f for f in xapp_findings if f.rule_id == "SEC005"]
    assert len(sec5_xapp) == 1
    assert sec5_xapp[0].severity == Severity.CRITICAL
    assert xapp_tok not in sec5_xapp[0].evidence


def test_sec005_skips_slack_placeholders_and_caps_test_paths(tmp_path: pathlib.Path) -> None:
    ph_findings = _scan_text(
        tmp_path / "ph",
        "src/docs.py",
        'A = "' + "xox" + 'b-your-slack-token"\n'
        'B = "' + "xox" + 'b-fake-differential-do-not-echo"\n'
        'C = "' + "xox" + 'p-user-token-12345"\n'
        'D = "' + "xox" + 'b-unit-test-canary-do-not-echo"\n'
        'E = "' + "xapp" + '-not-a-real-app-token"\n',
    )
    assert not [f for f in ph_findings if f.rule_id == "SEC005"]

    tok = "-".join(["xox" + "b", "918273645012", "837465910283", "kLmNpQrStUvWxYz9a8b7c6d5e4"])
    test_findings = _scan_text(tmp_path / "t", "tests/test_slack.py", f'TOKEN = "{tok}"\n')
    sec5 = [f for f in test_findings if f.rule_id == "SEC005"]
    assert len(sec5) == 1
    assert sec5[0].severity == Severity.MEDIUM


# 2. SAST002 parameter taint + shlex.quote sanitization
def test_sast002_param_taint_and_sanitization(tmp_path: pathlib.Path) -> None:
    vuln = _scan_text(
        tmp_path / "vuln",
        "app.py",
        "import os\ndef run_host(host):\n    return os.system('ping -c 1 ' + host)\n",
    )
    sast2 = [f for f in vuln if f.rule_id == "SAST002"]
    assert len(sast2) == 1
    assert sast2[0].severity == Severity.MEDIUM

    const_f = _scan_text(
        tmp_path / "const",
        "app.py",
        "import os\ndef list_dir():\n    return os.system('ls -la')\n",
    )
    assert not [f for f in const_f if f.rule_id == "SAST002"]

    sanitized = _scan_text(
        tmp_path / "safe",
        "app.py",
        "import os, shlex\ndef run_host(host):\n    return os.system('ping -c 1 ' + shlex.quote(host))\n",
    )
    assert not [f for f in sanitized if f.rule_id == "SAST002"]


# 3. SAST004 pickle/marshal non-constant vs tainted vs literal
def test_sast004_pickle_and_marshal_tiers(tmp_path: pathlib.Path) -> None:
    non_const = _scan_text(
        tmp_path / "nc",
        "loader.py",
        "import pickle\ndef load_blob(data: bytes):\n    return pickle.loads(data)\n",
    )
    s4_nc = [f for f in non_const if f.rule_id == "SAST004"]
    assert len(s4_nc) == 1
    assert s4_nc[0].severity == Severity.MEDIUM

    tainted = _scan_text(
        tmp_path / "tainted",
        "views.py",
        "import pickle\nfrom flask import Flask, request\napp = Flask(__name__)\n"
        "@app.route('/load')\ndef ep():\n    return pickle.loads(request.data)\n",
    )
    s4_t = [f for f in tainted if f.rule_id == "SAST004"]
    assert len(s4_t) == 1
    assert s4_t[0].severity == Severity.HIGH

    const_b = _scan_text(
        tmp_path / "const",
        "const.py",
        "import pickle, marshal\nA = pickle.loads(b'\\x80\\x04N.')\nB = marshal.loads(b'N')\n",
    )
    assert not [f for f in const_b if f.rule_id == "SAST004"]


# 4. SEC007 locale skip restricted to translation files
def test_sec007_locale_skip_restricted_to_translation_files(tmp_path: pathlib.Path) -> None:
    py_findings = _scan_text(
        tmp_path / "py",
        "i18n/config.py",
        'API_KEY = "' + "sk" + "_live_" + '9xK2mP4qR7vT1wZ8yB3nC6jH"\n',
    )
    assert [f for f in py_findings if f.rule_id == "SEC007"]

    json_findings = _scan_text(
        tmp_path / "js",
        "locales/en.json",
        '{\n  "password": "Password"\n}\n',
    )
    assert not [f for f in json_findings if f.rule_id == "SEC007"]

    yml_ui = _scan_text(
        tmp_path / "yml_ui",
        "translations/en.yml",
        "password: Password\n",
    )
    assert not [f for f in yml_ui if f.rule_id == "SEC007"]
