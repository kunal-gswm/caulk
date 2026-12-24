"""Tests for scoped scans (--files, --staged, --since) per RFC §3 & §11."""

from __future__ import annotations

import json
import os
import secrets
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from caulk.cli import app
from caulk.finding_id import assign_finding_ids
from caulk.scanner import CaulkScanner

runner = CliRunner()


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(
        ["git", *args],
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
        env={
            **os.environ,
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.com",
        },
    )


def _init_git_repo(root: Path) -> None:
    _git(root, "init")
    _git(root, "config", "user.email", "test@example.com")
    _git(root, "config", "user.name", "Test")


def test_scoped_files_agent_output_and_exit_codes(tmp_path: Path) -> None:
    """--files emits scope=partial, mode=files, whole_repo_inspected=false, scoped summary, and exit 0 when clean."""
    (tmp_path / "clean.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "dirty.py").write_text("def f(x):\n    return eval(x)\n", encoding="utf-8")

    res_clean = runner.invoke(
        app, ["scan", str(tmp_path), "--files", "clean.py", "--format", "agent"]
    )
    assert res_clean.exit_code == 0, res_clean.output
    data_clean = json.loads(res_clean.output)
    assert data_clean["scope"] == "partial"
    assert data_clean["scope_details"] == {
        "mode": "files",
        "files_inspected": 1,
        "untrusted": {
            "paths": ["clean.py"],
            "base_ref": None,
        },
    }
    assert data_clean["whole_repo_inspected"] is False
    assert data_clean["scope_fully_inspected"] is True
    assert "scope" in data_clean["summary"].lower()
    assert "whole repository was not inspected" in data_clean["summary"].lower()

    res_dirty = runner.invoke(
        app,
        [
            "scan",
            str(tmp_path),
            "--files",
            "dirty.py",
            "--format",
            "agent",
            "--severity-threshold",
            "MEDIUM",
        ],
    )
    assert res_dirty.exit_code == 1
    data_dirty = json.loads(res_dirty.output)
    assert data_dirty["scope"] == "partial"
    assert data_dirty["whole_repo_inspected"] is False
    assert data_dirty["counts"]["medium"] >= 1


def test_scoped_files_path_safety_and_symlink_outside_root(tmp_path: Path) -> None:
    """--files rejects traversal and outside absolute paths; symlink outside root is check_not_run."""
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text("x = 1\n", encoding="utf-8")
    (repo / "ok.py").write_text("x = 1\n", encoding="utf-8")

    # Traversal rejected
    res_trav = runner.invoke(
        app, ["scan", str(repo), "--files", "../outside.py", "--format", "agent"]
    )
    assert res_trav.exit_code == 2

    # Absolute path outside root rejected
    res_abs = runner.invoke(app, ["scan", str(repo), "--files", str(outside), "--format", "agent"])
    assert res_abs.exit_code == 2

    # Mutually exclusive flags rejected
    res_mutex = runner.invoke(
        app, ["scan", str(repo), "--files", "ok.py", "--staged", "--format", "agent"]
    )
    assert res_mutex.exit_code == 2

    # Symlink pointing outside root -> check_not_run (affects completeness)
    link_path = repo / "escape.py"
    try:
        link_path.symlink_to(outside)
    except OSError:
        pytest.skip("Symlinks require elevated privileges on Windows")

    res_sym = runner.invoke(app, ["scan", str(repo), "--files", "escape.py", "--format", "agent"])
    assert res_sym.exit_code == 3
    data = json.loads(res_sym.output)
    assert data["scope"] == "partial"
    assert data["scope_fully_inspected"] is False
    assert data["whole_repo_inspected"] is False
    assert any(
        nc["category"] == "check_not_run" and nc["affects_scope_completeness"] is True
        for nc in data["not_checked"]
    )


def test_scoped_staged_uses_index_blob_not_working_tree(tmp_path: Path) -> None:
    """--staged scans index blob: unstaged secret in partially staged file is not reported."""
    _init_git_repo(tmp_path)
    app_py = tmp_path / "app.py"
    app_py.write_text("x = 1\n", encoding="utf-8")
    _git(tmp_path, "add", "app.py")
    _git(tmp_path, "commit", "-m", "init")

    # Stage a clean change
    app_py.write_text("x = 2\n", encoding="utf-8")
    _git(tmp_path, "add", "app.py")

    # Now add an unstaged secret in working tree only
    tok = f"ghp_{secrets.token_hex(18)}"
    app_py.write_text(f'x = 2\ntoken = "{tok}"\n', encoding="utf-8")

    res = runner.invoke(app, ["scan", str(tmp_path), "--staged", "--format", "agent"])
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["scope"] == "partial"
    assert data["scope_details"]["mode"] == "staged"
    assert data["scope_details"]["untrusted"]["paths"] == ["app.py"]
    assert data["whole_repo_inspected"] is False
    assert data["findings"] == []

    # Now stage the secret -> must be found
    _git(tmp_path, "add", "app.py")
    res2 = runner.invoke(app, ["scan", str(tmp_path), "--staged", "--format", "agent"])
    assert res2.exit_code == 1
    data2 = json.loads(res2.output)
    assert len(data2["findings"]) >= 1
    assert tok not in res2.output


def test_scoped_git_deletions_renames_binary_and_since(tmp_path: Path) -> None:
    """--staged and --since handle deletions, renames, and binary files cleanly."""
    _init_git_repo(tmp_path)
    (tmp_path / "keep.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "old_name.py").write_text("y = 2\n", encoding="utf-8")
    (tmp_path / "to_delete.py").write_text("z = 3\n", encoding="utf-8")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "base")

    # Delete one, rename one, add binary
    (tmp_path / "to_delete.py").unlink()
    (tmp_path / "old_name.py").rename(tmp_path / "new_name.py")
    (tmp_path / "new_name.py").write_text("def g(a):\n    return eval(a)\n", encoding="utf-8")
    (tmp_path / "blob.bin").write_bytes(b"\x00\x01\x02\x03")
    _git(tmp_path, "add", "-A")
    _git(
        tmp_path,
        "update-index",
        "--add",
        "--cacheinfo",
        "160000,0123456789abcdef0123456789abcdef01234567,submod",
    )

    res_staged = runner.invoke(
        app,
        ["scan", str(tmp_path), "--staged", "--format", "agent", "--severity-threshold", "MEDIUM"],
    )
    assert res_staged.exit_code == 1
    d_staged = json.loads(res_staged.output)
    assert d_staged["scope_details"]["mode"] == "staged"
    assert "new_name.py" in d_staged["scope_details"]["untrusted"]["paths"]
    assert "to_delete.py" not in d_staged["scope_details"]["untrusted"]["paths"]
    assert any(nc["category"] == "unsupported_type" for nc in d_staged["not_checked"])
    assert any(
        nc["category"] == "check_not_run" and nc["reason"] == "submodule_skipped"
        for nc in d_staged["not_checked"]
    )

    _git(tmp_path, "commit", "-m", "head")
    res_since = runner.invoke(
        app,
        [
            "scan",
            str(tmp_path),
            "--since",
            "HEAD~1",
            "--format",
            "agent",
            "--severity-threshold",
            "MEDIUM",
        ],
    )
    assert res_since.exit_code == 1
    d_since = json.loads(res_since.output)
    assert d_since["scope"] == "partial"
    assert d_since["scope_details"]["mode"] == "since"
    assert d_since["scope_details"]["untrusted"]["base_ref"] == "HEAD~1"
    assert d_since["whole_repo_inspected"] is False


def test_scoped_cross_file_dep002_checks_sibling_lockfile(tmp_path: Path) -> None:
    """DEP002 checks sibling lockfile read-only on disk in scoped mode."""
    (tmp_path / "package.json").write_text(
        '{"name": "demo", "dependencies": {"lodash": "^4.17.21"}}\n', encoding="utf-8"
    )
    (tmp_path / "package-lock.json").write_text(
        '{"name": "demo", "lockfileVersion": 3, "packages": {}}\n', encoding="utf-8"
    )

    res = runner.invoke(
        app,
        ["scan", str(tmp_path), "--files", "package.json", "--format", "agent", "--include-low"],
    )
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert not any(f["rule_id"] == "DEP002" for f in data["findings"])
    assert data["scope_fully_inspected"] is True


def test_scoped_staged_package_json_dep002_and_missing_lockfile(tmp_path: Path) -> None:
    """Staged package.json with flagged dep and no sibling lockfile emits DEP002 and stays complete."""
    _init_git_repo(tmp_path)
    pkg = tmp_path / "package.json"
    pkg.write_text('{"name": "demo", "dependencies": {"lodash": "*"}}\n', encoding="utf-8")
    _git(tmp_path, "add", "package.json")

    res = runner.invoke(
        app,
        [
            "scan",
            str(tmp_path),
            "--staged",
            "--format",
            "agent",
            "--include-low",
            "--severity-threshold",
            "INFO",
        ],
    )
    assert res.exit_code == 1, res.output
    data = json.loads(res.output)
    assert any(f["rule_id"] == "DEP002" for f in data["findings"])
    assert data["scope_fully_inspected"] is True


def test_scoped_since_edge_cases_and_files_inspected(tmp_path: Path) -> None:
    """--since rejects unsafe/missing refs, fails on shallow missing merge-base, and reports 0 files on HEAD."""
    _init_git_repo(tmp_path)
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8", newline="\n")
    _git(tmp_path, "add", "a.py")
    _git(tmp_path, "commit", "-m", "c1")

    # --files matching no file -> exit 2
    res_no_file = runner.invoke(
        app, ["scan", str(tmp_path), "--files", "does_not_exist.py", "--format", "agent"]
    )
    assert res_no_file.exit_code == 2

    for bad_ref in ("--output=evil", "-n", "HEAD main", "HEAD\n--help"):
        res_bad = runner.invoke(
            app, ["scan", str(tmp_path), "--since", bad_ref, "--format", "agent"]
        )
        assert res_bad.exit_code == 2, f"Expected exit 2 for {bad_ref!r}, got {res_bad.exit_code}"

    res_missing = runner.invoke(
        app, ["scan", str(tmp_path), "--since", "nonexistent-branch-xyz", "--format", "agent"]
    )
    assert res_missing.exit_code == 2

    res_head = runner.invoke(app, ["scan", str(tmp_path), "--since", "HEAD", "--format", "agent"])
    assert res_head.exit_code == 0, res_head.output
    d_head = json.loads(res_head.output)
    assert d_head["scope_details"]["files_inspected"] == 0
    assert "no files" in d_head["summary"].lower()

    res_empty_staged = runner.invoke(app, ["scan", str(tmp_path), "--staged", "--format", "agent"])
    assert res_empty_staged.exit_code == 0, res_empty_staged.output
    d_staged = json.loads(res_empty_staged.output)
    assert d_staged["scope_details"]["files_inspected"] == 0
    assert "no files" in d_staged["summary"].lower()

    remote_repo = tmp_path / "remote"
    remote_repo.mkdir()
    _init_git_repo(remote_repo)
    (remote_repo / "f.py").write_text("x = 1\n", encoding="utf-8")
    _git(remote_repo, "add", "f.py")
    _git(remote_repo, "commit", "-m", "r1")
    _git(remote_repo, "checkout", "-b", "other")
    (remote_repo / "g.py").write_text("y = 2\n", encoding="utf-8")
    _git(remote_repo, "add", "g.py")
    _git(remote_repo, "commit", "-m", "r2")
    _git(remote_repo, "checkout", "-b", "main_branch")
    (remote_repo / "h.py").write_text("z = 3\n", encoding="utf-8")
    _git(remote_repo, "add", "h.py")
    _git(remote_repo, "commit", "-m", "r3")

    shallow = tmp_path / "shallow"
    subprocess.run(
        ["git", "clone", "--depth=1", "--no-single-branch", remote_repo.as_uri(), str(shallow)],
        check=True,
        capture_output=True,
        text=True,
    )
    _git(shallow, "checkout", "--orphan", "orphan_branch")
    (shallow / "o.py").write_text("o = 1\n", encoding="utf-8")
    _git(shallow, "add", "o.py")
    _git(shallow, "commit", "-m", "orphan")
    res_shallow = runner.invoke(
        app, ["scan", str(shallow), "--since", "origin/other", "--format", "agent"]
    )
    assert res_shallow.exit_code == 3, res_shallow.output


def test_scoped_baseline_out_of_scope_is_not_verified_never_fixed(tmp_path: Path) -> None:
    """Out-of-scope baseline entries are reported as not verified, never fixed."""
    tok = f"ghp_{secrets.token_hex(18)}"
    (tmp_path / "a.py").write_text(f'token = "{tok}"\n', encoding="utf-8")
    (tmp_path / "b.py").write_text("x = 1\n", encoding="utf-8")

    res_create = runner.invoke(app, ["baseline", "create", str(tmp_path)])
    assert res_create.exit_code == 0, res_create.output

    res_scoped = runner.invoke(app, ["scan", str(tmp_path), "--files", "b.py", "--format", "json"])
    assert res_scoped.exit_code == 0, res_scoped.output
    payload = json.loads(res_scoped.output)
    assert payload["summary"]["baseline_fixed_count"] == 0
    assert payload["summary"]["baseline_unverified_count"] == 1
    assert "not verified" in payload["summary"]["baseline_unverified"][0]["status"]


def test_scoped_finding_id_parity_and_full_scan_unchanged(tmp_path: Path) -> None:
    """finding_id in scoped mode equals finding_id in full mode; full scan output is unchanged."""
    (tmp_path / "a.py").write_text("def fn(x):\n    return eval(x)\n", encoding="utf-8")
    (tmp_path / "b.py").write_text("def g(y):\n    return exec(y)\n", encoding="utf-8")

    full_res = CaulkScanner().scan(tmp_path)
    full_ids = assign_finding_ids(full_res.findings, root_path=tmp_path)

    scoped_res = CaulkScanner().scan(tmp_path, scope_mode="files", scope_paths=["a.py"])
    scoped_ids = assign_finding_ids(scoped_res.findings, root_path=tmp_path)

    assert len(scoped_ids) >= 1
    for f, fid in scoped_ids:
        matching = [
            full_fid
            for full_f, full_fid in full_ids
            if full_f.file_path == f.file_path
            and full_f.line_number == f.line_number
            and full_f.rule_id == f.rule_id
        ]
        assert matching == [fid]

    # Full scan --format agent output has scope=full, mode=full
    cli_full = runner.invoke(
        app, ["scan", str(tmp_path), "--format", "agent", "--severity-threshold", "MEDIUM"]
    )
    assert cli_full.exit_code == 1
    d_full = json.loads(cli_full.output)
    assert d_full["scope"] == "full"
    assert d_full["scope_details"] == {
        "mode": "full",
        "files_inspected": 2,
        "untrusted": {
            "paths": [],
            "base_ref": None,
        },
    }
