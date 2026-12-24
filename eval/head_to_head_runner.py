"""Head-to-head comparison runner for Caulk 0.8.0 vs. established scanners.

Measurement-only harness. Never executes code from scanned repositories,
never uses provider API verification (trufflehog runs with --no-verification),
and never writes secret values or raw code snippets to logs or output JSON.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import random
import secrets
import string
import subprocess
import tempfile
import time
from collections import Counter, defaultdict
from typing import Any


def _sha256_16(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:16]


def _norm_path(raw_path: str, repo_root: pathlib.Path) -> str:
    p = raw_path.replace("\\", "/")
    root_str = repo_root.resolve().as_posix().rstrip("/")
    if p.startswith(root_str + "/"):
        p = p[len(root_str) + 1 :]
    elif p.startswith("./"):
        p = p[2:]
    return p.lstrip("/")


def _run_cmd(
    cmd: list[str],
    *,
    cwd: pathlib.Path | None = None,
    timeout: int = 600,
) -> tuple[int, str, str, float]:
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            cwd=cwd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr, round(time.monotonic() - t0, 3)
    except subprocess.TimeoutExpired:
        return -1, "", f"TIMEOUT after {timeout}s", round(time.monotonic() - t0, 3)
    except FileNotFoundError as exc:
        return -2, "", f"NOT_FOUND: {exc}", round(time.monotonic() - t0, 3)


def _tool_versions() -> dict[str, str]:
    versions: dict[str, str] = {}
    cmds = {
        "caulk": ["caulk-security", "--version"],
        "gitleaks": ["gitleaks", "version"],
        "trufflehog": ["trufflehog", "--version"],
        "detect-secrets": ["detect-secrets", "--version"],
        "bandit": ["bandit", "--version"],
        "semgrep": ["semgrep", "--version"],
        "pip-audit": ["pip-audit", "--version"],
        "osv-scanner": ["osv-scanner", "--version"],
        "npm": ["npm", "--version"],
    }
    for name, cmd in cmds.items():
        rc, out, err, _ = _run_cmd(cmd, timeout=30)
        text = (out or err).strip().splitlines()
        versions[name] = text[0].strip() if text else f"rc={rc}"
    return versions


def _map_caulk_category(rule_id: str, cat: str) -> str:
    if rule_id.startswith("SEC") or cat == "secret":
        return "secrets"
    if rule_id.startswith("SAST") or cat in {"sast", "injection", "code"}:
        return "sast"
    if rule_id.startswith("DEP") or cat == "dependency":
        return "dependency"
    if rule_id.startswith("NPM"):
        return "npm_hygiene"
    if rule_id.startswith("CFG"):
        return "config"
    return cat or "other"


def _run_caulk_offline(
    repo_dir: pathlib.Path, out_dir: pathlib.Path
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    out_file = out_dir / "caulk_offline.json"
    rc, _, err, dur = _run_cmd(
        [
            "caulk-security",
            "scan",
            str(repo_dir),
            "--no-config",
            "--offline",
            "--format",
            "json",
            "--output",
            str(out_file),
        ],
        timeout=600,
    )
    meta: dict[str, Any] = {"rc": rc, "runtime_s": dur, "is_complete": None, "error": None}
    findings: list[dict[str, Any]] = []
    if not out_file.exists():
        meta["error"] = (err or f"missing output rc={rc}")[:300]
        return meta, findings
    data = json.loads(out_file.read_text(encoding="utf-8", errors="replace"))
    meta["is_complete"] = data.get("is_complete")
    meta["files_scanned"] = data.get("files_scanned")
    meta["files_skipped"] = data.get("files_skipped")
    for f in data.get("findings", []):
        rule_id = str(f.get("rule_id", ""))
        cat = _map_caulk_category(rule_id, str(f.get("category", "")))
        path = _norm_path(str(f.get("file_path") or f.get("path") or ""), repo_dir)
        line = int(f.get("line_number") or f.get("line") or 0)
        findings.append(
            {
                "tool": "caulk",
                "category": cat,
                "rule_id": rule_id,
                "severity": str(f.get("severity", "UNKNOWN")).upper(),
                "path": path,
                "line": line,
                "loc_key": _sha256_16(f"{cat}:{path}:{line}"),
            }
        )
    return meta, findings


def _run_caulk_deps(
    repo_dir: pathlib.Path, out_dir: pathlib.Path
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    out_file = out_dir / "caulk_deps.json"
    rc, _, err, dur = _run_cmd(
        [
            "caulk-security",
            "scan",
            str(repo_dir),
            "--no-config",
            "--check-vulns",
            "--category",
            "dependency",
            "--format",
            "json",
            "--output",
            str(out_file),
        ],
        timeout=300,
    )
    meta: dict[str, Any] = {"rc": rc, "runtime_s": dur, "is_complete": None, "error": None}
    findings: list[dict[str, Any]] = []
    if not out_file.exists():
        meta["error"] = (err or f"missing output rc={rc}")[:300]
        return meta, findings
    data = json.loads(out_file.read_text(encoding="utf-8", errors="replace"))
    meta["is_complete"] = data.get("is_complete")
    for f in data.get("findings", []):
        rule_id = str(f.get("rule_id", ""))
        path = _norm_path(str(f.get("file_path") or f.get("path") or ""), repo_dir)
        line = int(f.get("line_number") or f.get("line") or 0)
        findings.append(
            {
                "tool": "caulk_deps",
                "category": "dependency",
                "rule_id": rule_id,
                "severity": str(f.get("severity", "UNKNOWN")).upper(),
                "path": path,
                "line": line,
                "loc_key": _sha256_16(f"dependency:{path}:{line}"),
            }
        )
    return meta, findings


def _run_gitleaks(
    repo_dir: pathlib.Path, out_dir: pathlib.Path
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    out_file = out_dir / "gitleaks.json"
    rc, _, err, dur = _run_cmd(
        [
            "gitleaks",
            "dir",
            str(repo_dir),
            "--no-banner",
            "--report-format",
            "json",
            "--report-path",
            str(out_file),
        ],
        timeout=600,
    )
    meta: dict[str, Any] = {"rc": rc, "runtime_s": dur, "error": None}
    findings: list[dict[str, Any]] = []
    if not out_file.exists():
        meta["error"] = (err or f"missing output rc={rc}")[:300]
        return meta, findings
    raw = out_file.read_text(encoding="utf-8", errors="replace").strip()
    items = json.loads(raw) if raw else []
    for item in items:
        path = _norm_path(str(item.get("File", "")), repo_dir)
        line = int(item.get("StartLine") or 0)
        findings.append(
            {
                "tool": "gitleaks",
                "category": "secrets",
                "rule_id": str(item.get("RuleID", "")),
                "severity": "HIGH",
                "path": path,
                "line": line,
                "loc_key": _sha256_16(f"secrets:{path}:{line}"),
            }
        )
    return meta, findings


def _run_trufflehog(repo_dir: pathlib.Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    rc, out, err, dur = _run_cmd(
        ["trufflehog", "filesystem", str(repo_dir), "--no-verification", "--json"],
        timeout=600,
    )
    meta: dict[str, Any] = {"rc": rc, "runtime_s": dur, "error": None}
    findings: list[dict[str, Any]] = []
    if rc not in (0, 183) and not out.strip():
        meta["error"] = (err or f"rc={rc}")[:300]
        return meta, findings
    for line_str in out.splitlines():
        line_str = line_str.strip()
        if not line_str or not line_str.startswith("{"):
            continue
        try:
            obj = json.loads(line_str)
        except json.JSONDecodeError:
            continue
        fs_meta = obj.get("SourceMetadata", {}).get("Data", {}).get("Filesystem", {})
        path = _norm_path(str(fs_meta.get("file", "")), repo_dir)
        line = int(fs_meta.get("line") or 0)
        detector = str(obj.get("DetectorName") or obj.get("DetectorType") or "unknown")
        findings.append(
            {
                "tool": "trufflehog",
                "category": "secrets",
                "rule_id": detector,
                "severity": "HIGH" if obj.get("Verified") else "MEDIUM",
                "path": path,
                "line": line,
                "loc_key": _sha256_16(f"secrets:{path}:{line}"),
            }
        )
    return meta, findings


def _run_detect_secrets(repo_dir: pathlib.Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    rc, out, err, dur = _run_cmd(
        ["detect-secrets", "scan", "--all-files"],
        cwd=repo_dir,
        timeout=600,
    )
    meta: dict[str, Any] = {"rc": rc, "runtime_s": dur, "error": None}
    findings: list[dict[str, Any]] = []
    if not out.strip():
        meta["error"] = (err or f"rc={rc}")[:300]
        return meta, findings
    try:
        data = json.loads(out)
    except json.JSONDecodeError as exc:
        meta["error"] = f"JSONDecodeError: {exc}"
        return meta, findings
    results = data.get("results", {})
    for raw_path, items in results.items():
        path = _norm_path(str(raw_path), repo_dir)
        for item in items:
            line = int(item.get("line_number") or 0)
            findings.append(
                {
                    "tool": "detect-secrets",
                    "category": "secrets",
                    "rule_id": str(item.get("type", "")),
                    "severity": "MEDIUM",
                    "path": path,
                    "line": line,
                    "loc_key": _sha256_16(f"secrets:{path}:{line}"),
                }
            )
    return meta, findings


def _run_bandit(
    repo_dir: pathlib.Path, out_dir: pathlib.Path
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    out_file = out_dir / "bandit.json"
    rc, _, err, dur = _run_cmd(
        ["bandit", "-r", str(repo_dir), "-f", "json", "-q", "-o", str(out_file)],
        timeout=600,
    )
    meta: dict[str, Any] = {"rc": rc, "runtime_s": dur, "error": None}
    findings: list[dict[str, Any]] = []
    if not out_file.exists():
        meta["error"] = (err or f"missing output rc={rc}")[:300]
        return meta, findings
    data = json.loads(out_file.read_text(encoding="utf-8", errors="replace"))
    meta["errors_count"] = len(data.get("errors", []))
    for item in data.get("results", []):
        path = _norm_path(str(item.get("filename", "")), repo_dir)
        line = int(item.get("line_number") or 0)
        findings.append(
            {
                "tool": "bandit",
                "category": "sast",
                "rule_id": str(item.get("test_id", "")),
                "severity": str(item.get("issue_severity", "UNKNOWN")).upper(),
                "path": path,
                "line": line,
                "loc_key": _sha256_16(f"sast:{path}:{line}"),
            }
        )
    return meta, findings


def _run_semgrep(
    repo_dir: pathlib.Path, out_dir: pathlib.Path
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    out_file = out_dir / "semgrep.json"
    rc, _, err, dur = _run_cmd(
        [
            "semgrep",
            "scan",
            "--config",
            "p/python",
            "--config",
            "p/secrets",
            "--json",
            "--quiet",
            "--output",
            str(out_file),
            str(repo_dir),
        ],
        timeout=900,
    )
    meta: dict[str, Any] = {"rc": rc, "runtime_s": dur, "error": None}
    findings: list[dict[str, Any]] = []
    if not out_file.exists():
        meta["error"] = (err or f"missing output rc={rc}")[:300]
        return meta, findings
    data = json.loads(out_file.read_text(encoding="utf-8", errors="replace"))
    meta["errors_count"] = len(data.get("errors", []))
    for item in data.get("results", []):
        check_id = str(item.get("check_id", ""))
        cat = "secrets" if "secrets" in check_id.lower() else "sast"
        path = _norm_path(str(item.get("path", "")), repo_dir)
        line = int(item.get("start", {}).get("line") or 0)
        sev = str(item.get("extra", {}).get("severity", "WARNING")).upper()
        findings.append(
            {
                "tool": "semgrep",
                "category": cat,
                "rule_id": check_id,
                "severity": sev,
                "path": path,
                "line": line,
                "loc_key": _sha256_16(f"{cat}:{path}:{line}"),
            }
        )
    return meta, findings


def _run_osv_scanner(
    repo_dir: pathlib.Path, out_dir: pathlib.Path
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    out_file = out_dir / "osv.json"
    rc, out, err, dur = _run_cmd(
        [
            "osv-scanner",
            "scan",
            "--recursive",
            "--format=json",
            f"--output={out_file}",
            str(repo_dir),
        ],
        timeout=300,
    )
    meta: dict[str, Any] = {"rc": rc, "runtime_s": dur, "error": None}
    findings: list[dict[str, Any]] = []
    if not out_file.exists():
        if rc == 128:
            # osv-scanner returns 128 when no lockfiles/manifests are found
            meta["note"] = "no_lockfiles"
            return meta, findings
        meta["error"] = (err or out or f"rc={rc}")[:300]
        return meta, findings
    data = json.loads(out_file.read_text(encoding="utf-8", errors="replace"))
    for res in data.get("results", []):
        src_path = _norm_path(str(res.get("source", {}).get("path", "")), repo_dir)
        for pkg in res.get("packages", []):
            pkg_name = pkg.get("package", {}).get("name", "")
            for vuln in pkg.get("vulnerabilities", []):
                vid = str(vuln.get("id", ""))
                findings.append(
                    {
                        "tool": "osv-scanner",
                        "category": "dependency",
                        "rule_id": f"{vid}:{pkg_name}",
                        "severity": "HIGH",
                        "path": src_path,
                        "line": 0,
                        "loc_key": _sha256_16(f"dependency:{src_path}:{pkg_name}:{vid}"),
                    }
                )
    return meta, findings


def _run_pip_audit(repo_dir: pathlib.Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    req_files = sorted(repo_dir.glob("requirements*.txt"))
    if not req_files:
        return {"rc": 0, "runtime_s": 0.0, "note": "no_requirements_txt"}, []
    t0 = time.monotonic()
    findings: list[dict[str, Any]] = []
    errors: list[str] = []
    last_rc = 0
    for req in req_files[:5]:
        rc, out, err, _ = _run_cmd(["pip-audit", "-r", str(req), "-f", "json"], timeout=180)
        last_rc = rc
        if not out.strip():
            errors.append(f"{req.name}: {(err or f'rc={rc}')[:120]}")
            continue
        try:
            data = json.loads(out)
        except json.JSONDecodeError:
            errors.append(f"{req.name}: invalid json")
            continue
        rel_req = _norm_path(str(req), repo_dir)
        for dep in data.get("dependencies", []):
            pkg = dep.get("name", "")
            for vuln in dep.get("vulns", []):
                vid = str(vuln.get("id", ""))
                findings.append(
                    {
                        "tool": "pip-audit",
                        "category": "dependency",
                        "rule_id": f"{vid}:{pkg}",
                        "severity": "HIGH",
                        "path": rel_req,
                        "line": 0,
                        "loc_key": _sha256_16(f"dependency:{rel_req}:{pkg}:{vid}"),
                    }
                )
    return {
        "rc": last_rc,
        "runtime_s": round(time.monotonic() - t0, 3),
        "error": "; ".join(errors) if errors else None,
    }, findings


def _run_npm_audit(repo_dir: pathlib.Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    lock = repo_dir / "package-lock.json"
    if not lock.exists():
        lock = repo_dir / "npm-shrinkwrap.json"
    if not lock.exists():
        return {"rc": 0, "runtime_s": 0.0, "note": "no_package_lock"}, []
    rc, out, err, dur = _run_cmd(
        ["npm", "audit", "--package-lock-only", "--json"],
        cwd=repo_dir,
        timeout=180,
    )
    meta: dict[str, Any] = {"rc": rc, "runtime_s": dur, "error": None}
    findings: list[dict[str, Any]] = []
    if not out.strip():
        meta["error"] = (err or f"rc={rc}")[:300]
        return meta, findings
    try:
        data = json.loads(out)
    except json.JSONDecodeError as exc:
        meta["error"] = f"JSONDecodeError: {exc}"
        return meta, findings
    vulns = data.get("vulnerabilities", {})
    for pkg_name, info in vulns.items():
        if isinstance(info, dict):
            sev = str(info.get("severity", "moderate")).upper()
            findings.append(
                {
                    "tool": "npm_audit",
                    "category": "dependency",
                    "rule_id": f"npm:{pkg_name}",
                    "severity": sev,
                    "path": lock.name,
                    "line": 0,
                    "loc_key": _sha256_16(f"dependency:{lock.name}:{pkg_name}"),
                }
            )
    return meta, findings


def scan_real_repo(repo: str, sha: str, stack: str, out_path: pathlib.Path) -> None:
    with tempfile.TemporaryDirectory(prefix="caulk-h2h-") as tmp_str:
        tmp = pathlib.Path(tmp_str)
        repo_dir = tmp / "repo"
        out_dir = tmp / "out"
        repo_dir.mkdir()
        out_dir.mkdir()

        _run_cmd(["git", "init"], cwd=repo_dir, timeout=60)
        _run_cmd(
            ["git", "remote", "add", "origin", f"https://github.com/{repo}.git"],
            cwd=repo_dir,
            timeout=60,
        )
        rc_f, _, err_f, _ = _run_cmd(
            ["git", "fetch", "--depth", "1", "origin", sha], cwd=repo_dir, timeout=300
        )
        if rc_f != 0:
            out_path.write_text(
                json.dumps(
                    {"repo": repo, "sha": sha, "stack": stack, "clone_error": err_f[:300]}, indent=2
                ),
                encoding="utf-8",
            )
            return
        _run_cmd(["git", "checkout", "FETCH_HEAD"], cwd=repo_dir, timeout=120)

        tool_meta: dict[str, Any] = {}
        all_findings: list[dict[str, Any]] = []

        for name, fn in [
            ("caulk", lambda: _run_caulk_offline(repo_dir, out_dir)),
            ("caulk_deps", lambda: _run_caulk_deps(repo_dir, out_dir)),
            ("gitleaks", lambda: _run_gitleaks(repo_dir, out_dir)),
            ("trufflehog", lambda: _run_trufflehog(repo_dir)),
            ("detect-secrets", lambda: _run_detect_secrets(repo_dir)),
            ("bandit", lambda: _run_bandit(repo_dir, out_dir)),
            ("semgrep", lambda: _run_semgrep(repo_dir, out_dir)),
            ("osv-scanner", lambda: _run_osv_scanner(repo_dir, out_dir)),
            ("pip-audit", lambda: _run_pip_audit(repo_dir)),
            ("npm_audit", lambda: _run_npm_audit(repo_dir)),
        ]:
            meta, f_list = fn()
            sev_counts = dict(Counter(f["severity"] for f in f_list))
            cat_counts = dict(Counter(f["category"] for f in f_list))
            meta["total_findings"] = len(f_list)
            meta["severity_counts"] = sev_counts
            meta["category_counts"] = cat_counts
            tool_meta[name] = meta
            all_findings.extend(f_list)

        report = {
            "repo": repo,
            "sha": sha,
            "stack": stack,
            "tool_versions": _tool_versions(),
            "tools": tool_meta,
            "findings": all_findings,
        }
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")


def _rand_str(rng: secrets.SystemRandom, n: int) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(rng.choice(alphabet) for _ in range(n))


def _plant_round1_secrets(
    root: pathlib.Path, val_rng: secrets.SystemRandom
) -> list[tuple[str, str]]:
    """Plant synthetic Round 1 secret corpus (no real secrets)."""
    planted: list[tuple[str, str]] = []
    (root / "src").mkdir(parents=True, exist_ok=True)
    (root / ".github" / "workflows").mkdir(parents=True, exist_ok=True)
    (root / "docs").mkdir(parents=True, exist_ok=True)
    (root / "tests").mkdir(parents=True, exist_ok=True)

    aws_suffix = "".join(val_rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(16))
    gh_tok = "ghp_" + _rand_str(val_rng, 36)
    pem_body = _rand_str(val_rng, 64)
    db_pw = _rand_str(val_rng, 16) + "9!"
    api_key = "sk_live_" + _rand_str(val_rng, 24)
    slack_id_1 = "".join(val_rng.choice(string.digits) for _ in range(12))
    slack_id_2 = "".join(val_rng.choice(string.digits) for _ in range(12))
    slack_tok = f"xoxb-{slack_id_1}-{slack_id_2}-{_rand_str(val_rng, 24)}"
    slack_tok_non_realistic_alnum = (
        "xoxb-"
        + _rand_str(val_rng, 12)
        + "-"
        + _rand_str(val_rng, 12)
        + "-"
        + _rand_str(val_rng, 24)
    )

    cases = [
        ("aws_key", "src/aws_cfg.py", f'AWS_ACCESS_KEY_ID = "AKIA{aws_suffix}"\n'),
        ("github_token", "src/gh_cfg.py", f'GITHUB_TOKEN = "{gh_tok}"\n'),
        (
            "pem_private_key",
            "src/key.pem",
            f"-----BEGIN RSA PRIVATE KEY-----\n{pem_body}\n-----END RSA PRIVATE KEY-----\n",
        ),
        (
            "db_url",
            "src/db.py",
            f'DATABASE_URL = "postgres://svc_user:{db_pw}@db.internal.example:5432/prod"\n',
        ),
        (
            "annotated_settings",
            "src/settings.py",
            f'class Settings:\n    API_KEY: str = "{api_key}"\n',
        ),
        ("slack_token", "src/notify.py", f'SLACK_TOKEN = "{slack_tok}"\n'),
        (
            "slack_token_non_realistic_alnum",
            "src/notify_non_realistic_shape.py",
            f'# non-realistic shape (alphanumeric ID segments)\nNON_REALISTIC_SLACK = "{slack_tok_non_realistic_alnum}"\n',
        ),
        ("ci_workflow_secret", ".github/workflows/ci.yml", f'env:\n  DEPLOY_TOKEN: "{gh_tok}"\n'),
        (
            "docs_db_url",
            "docs/README.md",
            f"Connect: `postgres://app:{db_pw}@db.example.org/app`\n",
        ),
        ("test_secret", "tests/test_auth.py", f'TEST_KEY = "AKIA{aws_suffix}"\n'),
    ]
    for kind, rel, content in cases:
        p = root / rel
        p.write_text(content, encoding="utf-8")
        planted.append((kind, rel))
    return planted


def _plant_sast_cases(root: pathlib.Path) -> list[tuple[str, str]]:
    """Plant 10 synthetic Python SAST cases."""
    sast_dir = root / "sast_cases"
    sast_dir.mkdir(parents=True, exist_ok=True)
    cases = [
        (
            "sqli_fstring",
            "sast_cases/sqli_fstring.py",
            "import sqlite3\nfrom flask import Flask, request\napp = Flask(__name__)\n@app.route('/u')\ndef u():\n    uid = request.args.get('id')\n    conn = sqlite3.connect(':memory:')\n    return conn.execute(f'SELECT * FROM users WHERE id = {uid}').fetchall()\n",
        ),
        (
            "sqli_percent",
            "sast_cases/sqli_percent.py",
            "import sqlite3\nfrom flask import Flask, request\napp = Flask(__name__)\n@app.route('/u')\ndef u():\n    name = request.args.get('name')\n    conn = sqlite3.connect(':memory:')\n    return conn.execute('SELECT * FROM users WHERE name = %s' % name).fetchall()\n",
        ),
        (
            "sqli_format",
            "sast_cases/sqli_format.py",
            "import sqlite3\nfrom flask import Flask, request\napp = Flask(__name__)\n@app.route('/u')\ndef u():\n    name = request.args.get('name')\n    conn = sqlite3.connect(':memory:')\n    return conn.execute('SELECT * FROM users WHERE name = {}'.format(name)).fetchall()\n",
        ),
        (
            "sqli_concat",
            "sast_cases/sqli_concat.py",
            "import sqlite3\ndef find(uid):\n    conn = sqlite3.connect(':memory:')\n    q = 'SELECT * FROM users WHERE id = ' + uid\n    return conn.execute(q).fetchall()\n",
        ),
        (
            "sqli_sqlalchemy_text",
            "sast_cases/sqli_sa.py",
            "from sqlalchemy import text\nfrom fastapi import FastAPI\napp = FastAPI()\n@app.get('/u')\ndef u(session, uid: str):\n    return session.execute(text(f'SELECT * FROM users WHERE id = {uid}')).fetchall()\n",
        ),
        (
            "cmd_subprocess_shell",
            "sast_cases/cmd_subproc.py",
            "import subprocess\nfrom flask import Flask, request\napp = Flask(__name__)\n@app.route('/ping')\ndef ping():\n    host = request.args.get('host', 'localhost')\n    return subprocess.check_output(f'ping -c 1 {host}', shell=True)\n",
        ),
        (
            "cmd_os_system",
            "sast_cases/cmd_ossys.py",
            "import os\ndef run_host(host):\n    return os.system('ping -c 1 ' + host)\n",
        ),
        (
            "unsafe_yaml",
            "sast_cases/unsafe_yaml.py",
            "import yaml\ndef load_cfg(raw: str):\n    return yaml.load(raw, Loader=yaml.Loader)\n",
        ),
        (
            "unsafe_pickle",
            "sast_cases/unsafe_pickle.py",
            "import pickle\ndef load_blob(data: bytes):\n    return pickle.loads(data)\n",
        ),
        (
            "unsafe_eval",
            "sast_cases/unsafe_eval.py",
            "from flask import Flask, request\napp = Flask(__name__)\n@app.route('/calc')\ndef calc():\n    expr = request.args.get('expr', '1+1')\n    return str(eval(expr))\n",
        ),
    ]
    for _, rel, content in cases:
        (root / rel).write_text(content, encoding="utf-8")
    return [(k, r) for k, r, _ in cases]


def run_synthetic_recall(out_path: pathlib.Path) -> None:
    from eval.recall_round2_generator import REPOS as R2_REPOS
    from eval.recall_round2_generator import build_planted_cases

    val_rng = secrets.SystemRandom()
    loc_rng = random.Random(2026)

    with tempfile.TemporaryDirectory(prefix="caulk-recall-") as tmp_str:
        tmp = pathlib.Path(tmp_str)
        out_dir = tmp / "out"
        out_dir.mkdir()

        # 1. Round 2 planted secrets across 5 repo copies (40 secrets)
        r2_planted: list[tuple[str, str]] = []
        r2_findings_by_tool: dict[str, set[str]] = defaultdict(set)
        for idx, (slug, url, sha) in enumerate(R2_REPOS):
            rdir = tmp / f"r2_{slug}"
            rdir.mkdir()
            _run_cmd(["git", "init"], cwd=rdir, timeout=60)
            _run_cmd(["git", "remote", "add", "origin", url], cwd=rdir, timeout=60)
            _run_cmd(["git", "fetch", "--depth", "1", "origin", sha], cwd=rdir, timeout=300)
            _run_cmd(["git", "checkout", "FETCH_HEAD"], cwd=rdir, timeout=120)
            planted = build_planted_cases(rdir, loc_rng, val_rng, idx)
            for kind, rel, _ in planted:
                r2_planted.append((kind, f"{slug}/{rel}"))
            for tname, fn in [
                ("caulk", lambda d=rdir: _run_caulk_offline(d, out_dir)),
                ("gitleaks", lambda d=rdir: _run_gitleaks(d, out_dir)),
                ("trufflehog", lambda d=rdir: _run_trufflehog(d)),
                ("detect-secrets", lambda d=rdir: _run_detect_secrets(d)),
                ("semgrep", lambda d=rdir: _run_semgrep(d, out_dir)),
            ]:
                _, flist = fn()
                for f in flist:
                    if f["category"] == "secrets":
                        r2_findings_by_tool[tname].add(f"{slug}/{f['path']}")

        r2_summary: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        for kind, key in r2_planted:
            r2_summary["planted"][kind] += 1
            for tname in ("caulk", "gitleaks", "trufflehog", "detect-secrets", "semgrep"):
                if key in r2_findings_by_tool[tname]:
                    r2_summary[tname][kind] += 1

        # 2. Round 1 synthetic secrets (9 cases) + 10 SAST cases in a clean directory
        r1_dir = tmp / "r1_and_sast"
        r1_dir.mkdir()
        r1_planted = _plant_round1_secrets(r1_dir, val_rng)
        sast_planted = _plant_sast_cases(r1_dir)

        r1_hits: dict[str, set[str]] = defaultdict(set)
        sast_hits: dict[str, set[str]] = defaultdict(set)
        for tname, fn in [
            ("caulk", lambda: _run_caulk_offline(r1_dir, out_dir)),
            ("gitleaks", lambda: _run_gitleaks(r1_dir, out_dir)),
            ("trufflehog", lambda: _run_trufflehog(r1_dir)),
            ("detect-secrets", lambda: _run_detect_secrets(r1_dir)),
            ("bandit", lambda: _run_bandit(r1_dir, out_dir)),
            ("semgrep", lambda: _run_semgrep(r1_dir, out_dir)),
        ]:
            _, flist = fn()
            for f in flist:
                if f["category"] == "secrets":
                    r1_hits[tname].add(f["path"])
                if f["category"] == "sast":
                    sast_hits[tname].add(f["path"])

        r1_summary: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        for kind, rel in r1_planted:
            r1_summary["planted"][kind] += 1
            for tname in ("caulk", "gitleaks", "trufflehog", "detect-secrets", "semgrep"):
                if rel in r1_hits[tname]:
                    r1_summary[tname][kind] += 1

        sast_summary: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        for kind, rel in sast_planted:
            sast_summary["planted"][kind] += 1
            for tname in ("caulk", "bandit", "semgrep"):
                if rel in sast_hits[tname]:
                    sast_summary[tname][kind] += 1

        result = {
            "tool_versions": _tool_versions(),
            "round2_40_secrets": {k: dict(v) for k, v in r2_summary.items()},
            "round1_secrets": {k: dict(v) for k, v in r1_summary.items()},
            "sast_10_cases": {k: dict(v) for k, v in sast_summary.items()},
        }
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(result, indent=2), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_repo = sub.add_parser("repo")
    p_repo.add_argument("--repo", required=True)
    p_repo.add_argument("--sha", required=True)
    p_repo.add_argument("--stack", required=True)
    p_repo.add_argument("--output", type=pathlib.Path, required=True)

    p_rec = sub.add_parser("recall")
    p_rec.add_argument("--output", type=pathlib.Path, required=True)

    args = parser.parse_args()
    if args.cmd == "repo":
        scan_real_repo(args.repo, args.sha, args.stack, args.output)
    else:
        run_synthetic_recall(args.output)


if __name__ == "__main__":
    main()
