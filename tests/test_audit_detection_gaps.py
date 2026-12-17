"""Regression tests and reproducible benchmark corpus for the security detection audit."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from caulk.history.scanner import GitHistoryScanner
from caulk.models import Confidence, Severity
from caulk.reporting.json_report import generate_json_report
from caulk.reporting.sarif import generate_sarif_report
from caulk.scanner import CaulkScanner


def _init_git_repo(repo: Path) -> None:
    subprocess.run(["git", "init", "-b", "main", str(repo)], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.name", "Audit Tester"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.email", "audit@example.com"],
        check=True,
        capture_output=True,
    )


def test_python_sast_parameter_framework_and_sqlalchemy_text(tmp_path: Path) -> None:
    """Verify SAST001 detects parameter SQL, Flask/FastAPI params, SQLAlchemy text(), and helpers."""
    code = """
from flask import Flask, request
from fastapi import FastAPI, Query
from sqlalchemy import text

app = Flask(__name__)
fapi = FastAPI()

def get_user_param(cursor, name):
    cursor.execute("SELECT * FROM users WHERE name='" + name + "'")

@app.route("/users/<name>")
def get_user_flask(name):
    cursor.execute(f"SELECT * FROM users WHERE name='{name}'")

def find_sqla(session, user_id):
    session.execute(text(f"SELECT * FROM users WHERE id={user_id}"))

def helper_sql(cursor, q):
    cursor.execute(f"SELECT * FROM items WHERE q='{q}'")

@app.route("/search")
def search():
    term = request.args.get("q")
    helper_sql(None, term)

@fapi.get("/items/{item_id}")
def read_item(item_id: str, cursor=None, q: str = Query("")):
    cursor.execute(f"SELECT * FROM items WHERE id={item_id} AND q='{q}'")

def safe_parameterized(cursor, session, name):
    cursor.execute("SELECT * FROM users WHERE name = %s", (name,))
    cursor.execute("SELECT * FROM users WHERE name = ?", [name])
    session.execute(text("SELECT * FROM users WHERE name = :name"), {"name": name})

def safe_reassigned_param(cursor, name):
    name = "alice"
    cursor.execute("SELECT * FROM users WHERE name='" + name + "'")

def safe_opaque_query_param(cursor, query_var):
    cursor.execute(query_var)
"""
    (tmp_path / "app.py").write_text(code, encoding="utf-8")
    result = CaulkScanner().scan(tmp_path)
    assert result.errors == []

    sast_lines = {f.line_number for f in result.findings if f.rule_id == "SAST001"}
    # Vulnerable lines: 10, 14, 17, 20, 29
    assert {10, 14, 17, 20, 29}.issubset(sast_lines)
    # Safe lines: 32, 33, 34, 38, 41
    assert sast_lines.isdisjoint({32, 33, 34, 38, 41})

    by_line = {f.line_number: f for f in result.findings if f.rule_id == "SAST001"}
    assert by_line[10].confidence == Confidence.MEDIUM
    assert by_line[14].confidence == Confidence.HIGH
    assert by_line[20].confidence == Confidence.HIGH
    assert by_line[29].confidence == Confidence.HIGH


def test_secret_detection_and_redaction_for_camel_case_uris_and_ai_keys(tmp_path: Path) -> None:
    """Verify SEC002/SEC006/SEC007/SEC009 detection and full redaction across JSON and SARIF."""
    raw_secrets = [
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY99",
        "AKIAIOSFODNN7EXAMPLE",
        "MyCamelApiKeyValueForTesting99!",
        "MySuperSecretKeyValueForTesting99!",
        "ClientSecretValueForTesting12345!",
        "ApiKeyValueForTesting987654321!",
        "SuperSecretPass99",
        "PgSecretPass99",
        "sk-proj-abcdefghijklmnopqrstuvwxyz1234567890ABCDEFGHIJKLMNOPQRST",
        "sk-ant-api03-abcdefghijklmnopqrstuvwxyz1234567890ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    ]
    code = f'''
AWS_SECRET_ACCESS_KEY = "{raw_secrets[0]}"
AWS_ACCESS_KEY_ID = "{raw_secrets[1]}"
apiKey = "{raw_secrets[2]}"
secretKey = "{raw_secrets[3]}"
clientSecret = "{raw_secrets[4]}"
api_key = "{raw_secrets[5]}"
MONGO_URI = "mongodb+srv://admin:{raw_secrets[6]}@cluster0.example.net/db"
PG_URI = "postgresql+psycopg2://dbuser:{raw_secrets[7]}@db.example.com:5432/app"
OPENAI_KEY = "{raw_secrets[8]}"
ANTHROPIC_KEY = "{raw_secrets[9]}"
PLACEHOLDER_1 = "your-api-key-here"
AWS_SECRET_ACCESS_KEY_EMPTY = "changeme"
'''
    (tmp_path / "creds.py").write_text(code, encoding="utf-8")
    result = CaulkScanner().scan(tmp_path)
    rule_ids = {f.rule_id for f in result.findings}
    assert {"SEC002", "SEC006", "SEC007", "SEC009"}.issubset(rule_ids)

    lines = {f.line_number for f in result.findings}
    assert set(range(2, 12)).issubset(lines)
    assert 12 not in lines
    assert 13 not in lines

    json_payload = generate_json_report(result)
    sarif_payload = json.dumps(generate_sarif_report(result))
    for secret in raw_secrets:
        assert secret not in json_payload
        assert secret not in sarif_payload


def test_sec008_git_tracking_ignored_untracked_non_git_and_history(tmp_path: Path) -> None:
    """Verify SEC008 distinguishes git-tracked, git-ignored, untracked, non-git, and history."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_git_repo(repo)
    (repo / ".gitignore").write_text(".env.ignored\n", encoding="utf-8")
    (repo / ".env").write_text("SECRET_TOKEN=CommittedEnvSecretValue99\n", encoding="utf-8")
    (repo / ".env.example").write_text("SECRET_TOKEN=changeme\n", encoding="utf-8")
    (repo / ".env.deleted").write_text("SECRET_TOKEN=DeletedEnvSecretValue99\n", encoding="utf-8")
    subprocess.run(
        ["git", "-C", str(repo), "add", ".gitignore", ".env", ".env.example", ".env.deleted"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True
    )
    subprocess.run(["git", "-C", str(repo), "rm", ".env.deleted"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "rm deleted"], check=True, capture_output=True
    )

    (repo / ".env.ignored").write_text("SECRET_TOKEN=IgnoredEnvSecretValue99\n", encoding="utf-8")
    (repo / ".env.local").write_text("SECRET_TOKEN=LocalUntrackedSecret99\n", encoding="utf-8")
    (repo / ".env.production").write_text("SECRET_TOKEN=ProdUntrackedSecret99\n", encoding="utf-8")

    result = CaulkScanner().scan(repo)
    sec008 = {f.file_path: f for f in result.findings if f.rule_id == "SEC008"}
    assert ".env" in sec008
    assert sec008[".env"].severity == Severity.HIGH
    assert sec008[".env"].confidence == Confidence.CONFIRMED
    assert "Git-tracked" in sec008[".env"].evidence

    assert ".env.ignored" not in sec008
    assert ".env.example" not in sec008

    assert ".env.local" in sec008
    assert sec008[".env.local"].severity == Severity.MEDIUM
    assert "Untracked" in sec008[".env.local"].title

    assert ".env.production" in sec008
    assert sec008[".env.production"].severity == Severity.MEDIUM

    # History scanner still detects deleted .env.deleted in git history
    hist_result = GitHistoryScanner(repo).scan()
    hist_files = {f.file_path for f in hist_result.findings if f.rule_id == "SEC008"}
    assert ".env.deleted" in hist_files

    # Non-Git directory must NOT claim file is committed
    non_git = tmp_path / "non_git"
    non_git.mkdir()
    (non_git / ".env").write_text("SECRET_TOKEN=LocalOnlySecret99\n", encoding="utf-8")
    with patch(
        "caulk.rules.secrets.subprocess.run",
        return_value=subprocess.CompletedProcess(["git"], 128, stdout="", stderr="not a git repo"),
    ):
        non_git_res = CaulkScanner().scan(non_git)
    non_git_sec008 = [f for f in non_git_res.findings if f.rule_id == "SEC008"]
    assert len(non_git_sec008) == 1
    assert non_git_sec008[0].confidence == Confidence.LOW
    assert "Committed" not in non_git_sec008[0].title

    # Git unavailable fallback must NOT claim file is committed
    with patch("caulk.rules.secrets.subprocess.run", side_effect=OSError("git not found")):
        err_res = CaulkScanner().scan(repo)
    err_sec008 = {f.file_path: f for f in err_res.findings if f.rule_id == "SEC008"}
    assert err_sec008[".env"].confidence == Confidence.LOW
    assert "Committed" not in err_sec008[".env"].title


@pytest.mark.parametrize("case_type", ["benchmark"])
def test_reproducible_security_benchmark_corpus(tmp_path: Path, case_type: str) -> None:
    """Reproducible 42-case benchmark corpus (21 positive, 21 negative) measuring precision/recall."""
    assert case_type == "benchmark"

    positive_cases: list[tuple[str, str, str]] = [
        # Python SAST positive (9)
        (
            "pos_01.py",
            'def f(c, n):\n    c.execute("SELECT * FROM u WHERE n=\'" + n + "\'")\n',
            "SAST001",
        ),
        (
            "pos_02.py",
            'from flask import Flask\napp = Flask(__name__)\n@app.route("/u/<n>")\ndef f(c, n):\n    c.execute(f"SELECT * FROM u WHERE n=\'{n}\'")\n',
            "SAST001",
        ),
        (
            "pos_03.py",
            'from sqlalchemy import text\ndef f(s, uid):\n    s.execute(text(f"DELETE FROM u WHERE id={uid}"))\n',
            "SAST001",
        ),
        (
            "pos_04.py",
            'from flask import request\ndef h(c, q):\n    c.execute("SELECT * FROM i WHERE q=\'" + q + "\'")\ndef r(c):\n    h(c, request.args.get("q"))\n',
            "SAST001",
        ),
        (
            "pos_05.py",
            'from fastapi import FastAPI, Query\napp = FastAPI()\n@app.get("/x/{pid}")\ndef r(pid: str, c=None, q: str = Query("")):\n    c.execute(f"SELECT * FROM x WHERE id={pid} AND q=\'{q}\'")\n',
            "SAST001",
        ),
        (
            "pos_06.py",
            'from flask import request\nimport subprocess\ndef r():\n    subprocess.run("echo " + request.args.get("x"), shell=True)\n',
            "SAST002",
        ),
        (
            "pos_07.py",
            "from flask import request\nimport os\ndef r():\n    os.system(f\"ls {request.form['d']}\")\n",
            "SAST002",
        ),
        (
            "pos_08.py",
            'from flask import request\ndef r():\n    eval(request.args.get("expr"))\n',
            "SAST003",
        ),
        (
            "pos_09.py",
            "from flask import request\nimport pickle\ndef r():\n    return pickle.loads(request.data)\n",
            "SAST004",
        ),
        # Secret detection positive (10)
        (
            "pos_10.py",
            'AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY99"\n',
            "SEC007",
        ),
        ("pos_11.py", 'AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"\n', "SEC002"),
        ("pos_12.py", 'apiKey = "MyCamelApiKeyValueForTesting99!"\n', "SEC007"),
        ("pos_13.py", 'secretKey = "MySuperSecretKeyValueForTesting99!"\n', "SEC007"),
        ("pos_14.py", 'clientSecret = "ClientSecretValueForTesting12345!"\n', "SEC007"),
        ("pos_15.py", 'api_key = "ApiKeyValueForTesting987654321!"\n', "SEC007"),
        (
            "pos_16.py",
            'MONGO = "mongodb+srv://admin:SuperSecretPass99@cluster0.example.net/db"\n',
            "SEC006",
        ),
        (
            "pos_17.py",
            'PG = "postgresql+psycopg2://dbuser:PgSecretPass99@db.example.com:5432/app"\n',
            "SEC006",
        ),
        (
            "pos_18.py",
            'OAI = "sk-proj-abcdefghijklmnopqrstuvwxyz1234567890ABCDEFGHIJKLMNOPQRST"\n',
            "SEC009",
        ),
        (
            "pos_19.py",
            'ANT = "sk-ant-api03-abcdefghijklmnopqrstuvwxyz1234567890ABCDEFGHIJKLMNOPQRSTUVWXYZ"\n',
            "SEC009",
        ),
        # Config & Git-tracked env positive (2)
        ("pos_20.py", "DEBUG = True\n", "CFG001"),
        ("pos_21_git/.env", "DB_PASS=CommittedEnvSecretValue99\n", "SEC008"),
    ]

    negative_cases: list[tuple[str, str]] = [
        # Python SAST safe (9)
        ("neg_01.py", 'def f(c, n):\n    c.execute("SELECT * FROM u WHERE n = %s", (n,))\n'),
        ("neg_02.py", 'def f(c, n):\n    c.execute("SELECT * FROM u WHERE n = ?", [n])\n'),
        (
            "neg_03.py",
            'from sqlalchemy import text\ndef f(s, uid):\n    s.execute(text("SELECT * FROM u WHERE id = :id"), {"id": uid})\n',
        ),
        (
            "neg_04.py",
            'def f(c, name):\n    name = "alice"\n    c.execute("SELECT * FROM u WHERE n=\'" + name + "\'")\n',
        ),
        ("neg_05.py", "def f(c, q):\n    c.execute(q)\n"),
        (
            "neg_06.py",
            'import subprocess\ndef f(arg):\n    subprocess.run(["echo", arg], shell=False)\n',
        ),
        ("neg_07.py", "import ast\ndef f(s):\n    return ast.literal_eval(s)\n"),
        ("neg_08.py", "import yaml\ndef f(s):\n    return yaml.load(s, yaml.SafeLoader)\n"),
        ("neg_09.py", "import json\ndef f(s):\n    return json.loads(s)\n"),
        # Secret detection safe / placeholders (10)
        ("neg_10.py", 'AWS_SECRET_ACCESS_KEY = "changeme"\n'),
        ("neg_11.py", 'AWS_ACCESS_KEY_ID = "AKIA0000000000000000"\n'),
        ("neg_12.py", 'apiKey = "your-api-key-here"\n'),
        ("neg_13.py", 'secretKey = "${MY_SECRET_KEY}"\n'),
        ("neg_14.py", 'clientSecret = "<CLIENT_SECRET>"\n'),
        ("neg_15.py", 'api_key = "placeholder"\n'),
        ("neg_16.py", 'MONGO = "mongodb+srv://admin:password@localhost/db"\n'),
        ("neg_17.py", 'PG = "postgresql+psycopg2://postgres:postgres@127.0.0.1:5432/app"\n'),
        ("neg_18.py", 'OPENAI_ENV = "process.env.OPENAI_API_KEY"\n'),
        ("neg_19.py", 'DOC_URL = "https://example.com/docs/api-key"\n'),
        # Config & Git-ignored / example env safe (2)
        ("neg_20.py", "DEBUG = False\n"),
        ("neg_21_git/.env.ignored", "DB_PASS=IgnoredLocalEnvSecret99\n"),
    ]

    tp = fp = fn = tn = 0

    for rel, content, expected_rule in positive_cases:
        case_dir = tmp_path / rel.replace("/", "_").replace(".", "_")
        case_dir.mkdir(parents=True, exist_ok=True)
        if rel.startswith("pos_21_git/"):
            _init_git_repo(case_dir)
            (case_dir / ".env").write_text(content, encoding="utf-8")
            subprocess.run(
                ["git", "-C", str(case_dir), "add", ".env"], check=True, capture_output=True
            )
            subprocess.run(
                ["git", "-C", str(case_dir), "commit", "-m", "c"], check=True, capture_output=True
            )
        else:
            (case_dir / Path(rel).name).write_text(content, encoding="utf-8")
        res = CaulkScanner().scan(case_dir)
        found_rules = {f.rule_id for f in res.findings}
        if expected_rule in found_rules:
            tp += 1
        else:
            fn += 1

    for rel, content in negative_cases:
        case_dir = tmp_path / rel.replace("/", "_").replace(".", "_")
        case_dir.mkdir(parents=True, exist_ok=True)
        if rel.startswith("neg_21_git/"):
            _init_git_repo(case_dir)
            (case_dir / ".gitignore").write_text(".env.ignored\n", encoding="utf-8")
            subprocess.run(
                ["git", "-C", str(case_dir), "add", ".gitignore"], check=True, capture_output=True
            )
            subprocess.run(
                ["git", "-C", str(case_dir), "commit", "-m", "gi"], check=True, capture_output=True
            )
            (case_dir / ".env.ignored").write_text(content, encoding="utf-8")
        else:
            (case_dir / Path(rel).name).write_text(content, encoding="utf-8")
        res = CaulkScanner().scan(case_dir)
        if res.findings:
            fp += 1
            pytest.fail(f"Unexpected FP on {rel}: {res.findings}")
        else:
            tn += 1

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    assert (tp, fp, fn, tn) == (21, 0, 0, 21)
    assert precision == 1.0
    assert recall == 1.0


def test_sec008_all_seven_scenarios_and_git_caching(tmp_path: Path) -> None:
    """Test all 7 SEC008 scenarios plus O(1) Git subprocess caching per scan."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_git_repo(repo)
    (repo / ".gitignore").write_text(".env.ignored\n", encoding="utf-8")
    (repo / ".env").write_text("SECRET_TOKEN=CommittedEnvSecretValue99\n", encoding="utf-8")
    (repo / ".env.hist_ignored").write_text("SECRET_TOKEN=HistIgnoredSecret99\n", encoding="utf-8")
    (repo / ".env.hist_deleted").write_text("SECRET_TOKEN=HistDeletedSecret99\n", encoding="utf-8")
    subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "add",
            ".gitignore",
            ".env",
            ".env.hist_ignored",
            ".env.hist_deleted",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True
    )
    subprocess.run(
        ["git", "-C", str(repo), "rm", ".env.hist_ignored", ".env.hist_deleted"],
        check=True,
        capture_output=True,
    )
    (repo / ".gitignore").write_text(".env.ignored\n.env.hist_ignored\n", encoding="utf-8")
    subprocess.run(
        ["git", "-C", str(repo), "add", ".gitignore"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "remove historical envs"],
        check=True,
        capture_output=True,
    )

    # Working tree: untracked ignored + untracked non-ignored + multiple .env.* for caching check
    (repo / ".env.ignored").write_text("SECRET_TOKEN=IgnoredEnvSecretValue99\n", encoding="utf-8")
    (repo / ".env.local").write_text("SECRET_TOKEN=LocalUntrackedSecret99\n", encoding="utf-8")
    (repo / ".env.production").write_text("SECRET_TOKEN=ProdUntrackedSecret99\n", encoding="utf-8")
    (repo / ".env.staging").write_text("SECRET_TOKEN=StagingUntrackedSecret99\n", encoding="utf-8")

    real_run = subprocess.run
    with patch("caulk.rules.secrets.subprocess.run", wraps=real_run) as spy_run:
        fs_res = CaulkScanner().scan(repo)
        # 5 .env* files in repo -> at most 3 git commands total (cached per ScanContext)
        assert spy_run.call_count <= 3

    sec008_fs = {f.file_path: f for f in fs_res.findings if f.rule_id == "SEC008"}
    assert sec008_fs[".env"].severity == Severity.HIGH
    assert sec008_fs[".env"].confidence == Confidence.CONFIRMED
    assert ".env.ignored" not in sec008_fs
    assert sec008_fs[".env.local"].severity == Severity.MEDIUM
    assert "Untracked" in sec008_fs[".env.local"].title

    # History scan: both deleted-and-ignored and deleted-not-ignored must be HIGH/CONFIRMED history findings
    hist_res = GitHistoryScanner(repo).scan()
    hist_sec008 = {f.file_path: f for f in hist_res.findings if f.rule_id == "SEC008"}
    assert ".env.hist_ignored" in hist_sec008
    assert hist_sec008[".env.hist_ignored"].severity == Severity.HIGH
    assert hist_sec008[".env.hist_ignored"].confidence == Confidence.CONFIRMED
    assert "Git history" in hist_sec008[".env.hist_ignored"].evidence
    assert ".env.hist_deleted" in hist_sec008
    assert hist_sec008[".env.hist_deleted"].severity == Severity.HIGH
    assert "Untracked" not in hist_sec008[".env.hist_deleted"].title


def test_sast_annassign_namedexpr_4hop_class_isolation_and_non_http_decorators(
    tmp_path: Path,
) -> None:
    """Verify AnnAssign, NamedExpr, 4-hop helpers, class isolation, recursion, and decorator scoping."""
    code = """
from flask import Flask, request
import subprocess

app = Flask(__name__)

# AnnAssign & NamedExpr SQL parameter flows
def ann_and_walrus(cursor, name):
    q: str = "SELECT * FROM users WHERE name='" + name + "'"
    cursor.execute(q)
    if (stmt := f"DELETE FROM users WHERE name='{name}'"):
        cursor.execute(stmt)

def safe_ann_param(cursor, name):
    q: str = "SELECT * FROM users WHERE name = %s"
    cursor.execute(q, (name,))

# 4-function helper chain (route -> h1 -> h2 -> h3 -> h4)
def h4(cursor, val):
    cursor.execute(f"SELECT * FROM t WHERE a={val}")
    subprocess.run(val, shell=True)

def h3(cursor, val):
    h4(cursor, val)

def h2(cursor, val):
    h3(cursor, val)

def h1(cursor, val):
    h2(cursor, val)

@app.route("/chain")
def chain_route(cursor):
    h1(cursor, request.args.get("v"))

# Mutual recursion converges cleanly
def rec_a(cursor, x, depth):
    if depth > 0:
        rec_b(cursor, x, depth - 1)

def rec_b(cursor, x, depth):
    if depth > 0:
        rec_a(cursor, x, depth - 1)
    cursor.execute(f"SELECT * FROM r WHERE x={x}")

# Duplicate method names in separate classes must not leak taint across classes
class SafeProcessor:
    def process(self, cursor, val):
        subprocess.run(val, shell=False)

class VulnProcessor:
    def process(self, cursor, val):
        subprocess.run(val, shell=True)

@app.route("/proc")
def proc_route(cursor):
    sp = SafeProcessor()
    sp.process(cursor, request.args.get("x"))

# Non-HTTP decorator with {param} / <param> must not taint parameter
def cli_command(tpl):
    return lambda fn: fn

@cli_command("{target}")
def non_web_cmd(target):
    subprocess.run(target, shell=True)
"""
    (tmp_path / "sast_adv.py").write_text(code, encoding="utf-8")
    res = CaulkScanner().scan(tmp_path)
    assert res.errors == []

    by_rule_line = {(f.rule_id, f.line_number): f for f in res.findings}
    assert ("SAST001", 10) in by_rule_line
    assert ("SAST001", 12) in by_rule_line
    assert ("SAST001", 16) not in by_rule_line
    assert by_rule_line[("SAST001", 20)].confidence == Confidence.HIGH
    assert by_rule_line[("SAST002", 21)].confidence == Confidence.HIGH
    # VulnProcessor.process must NOT be tainted by SafeProcessor().process(...)
    assert ("SAST002", 52) not in by_rule_line
    # Non-HTTP decorator must NOT taint target
    assert ("SAST002", 65) not in by_rule_line


def test_sec006_ipv4_ipv6_localhost_and_remote_hosts(tmp_path: Path) -> None:
    """Verify SEC006 suppresses IPv4/IPv6 localhost dummy URIs while catching remote IPv4/IPv6."""
    code = """
LOCAL_V4 = "postgresql+psycopg2://postgres:postgres@127.0.0.1:5432/app"
LOCAL_V6_PORT = "postgresql+psycopg2://postgres:postgres@[::1]:5432/app"
LOCAL_V6 = "mongodb+srv://admin:password@[::1]/app"
REMOTE_V6 = "postgresql+psycopg2://dbuser:RealSecret99@[2001:db8::1]:5432/app"
REMOTE_V4 = "mongodb+srv://admin:RealSecret99@db.example.net/app"
"""
    (tmp_path / "uris.py").write_text(code, encoding="utf-8")
    res = CaulkScanner().scan(tmp_path)
    sec006_lines = {f.line_number for f in res.findings if f.rule_id == "SEC006"}
    assert sec006_lines == {5, 6}
    for f in res.findings:
        assert "RealSecret99" not in f.evidence
