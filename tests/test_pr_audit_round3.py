"""Regression tests for PR audit round 3 items 1-5."""

from __future__ import annotations

import subprocess
from pathlib import Path

from caulk.config import CaulkConfig
from caulk.discovery import DiscoveredFile, discover_project, is_binary_content
from caulk.rules.base import ScanContext
from caulk.rules.configuration import DockerfileSecretExposureRule
from caulk.scanner import CaulkScanner


def _init_git_repo(repo: Path) -> None:
    subprocess.run(["git", "init", "-b", "main", str(repo)], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.name", "Test"], check=True, capture_output=True
    )
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.email", "test@example.com"],
        check=True,
        capture_output=True,
    )


def test_pr_base_ignore_honored_and_pr_added_ignore_rejected(tmp_path: Path) -> None:
    """Item 1: Ignore already on base branch is honoured; ignore added by PR is not."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_git_repo(repo)
    (repo / "legacy.py").write_text("DEBUG = True  # caulk: ignore CFG001\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "base"], check=True, capture_output=True
    )

    subprocess.run(
        ["git", "-C", str(repo), "checkout", "-b", "pr-branch"], check=True, capture_output=True
    )
    (repo / "pr_vuln.py").write_text("DEBUG = True  # caulk: ignore CFG001\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "pr"], check=True, capture_output=True)

    res = CaulkScanner(pr_base_ref="main").scan(repo)
    flagged_files = {f.file_path for f in res.findings if f.rule_id == "CFG001"}
    assert "legacy.py" not in flagged_files
    assert "pr_vuln.py" in flagged_files
    assert res.summary.inline_suppressions == 1


def test_pr_added_lines_unicode_spaces_and_plus_plus_content(tmp_path: Path) -> None:
    """Item 2: Non-ASCII filenames, spaces in filenames, and '++ ' lines diff accurately."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_git_repo(repo)
    (repo / "clean.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "base"], check=True, capture_output=True
    )

    subprocess.run(
        ["git", "-C", str(repo), "checkout", "-b", "pr-branch"], check=True, capture_output=True
    )
    (repo / "é.py").write_text("DEBUG = True  # caulk: ignore CFG001\n", encoding="utf-8")
    (repo / "name with spaces.py").write_text(
        "DEBUG = True  # caulk: ignore CFG001\n", encoding="utf-8"
    )
    (repo / "plus_plus.py").write_text(
        '++ "header"\nDEBUG = True  # caulk: ignore CFG001\n', encoding="utf-8"
    )
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "pr files"], check=True, capture_output=True
    )

    res = CaulkScanner(pr_base_ref="main").scan(repo)
    flagged_files = {f.file_path for f in res.findings if f.rule_id == "CFG001"}
    assert "é.py" in flagged_files
    assert "name with spaces.py" in flagged_files
    assert "plus_plus.py" in flagged_files
    assert res.summary.inline_suppressions == 0


def test_pr_ignore_comment_added_above_existing_line_not_trusted(tmp_path: Path) -> None:
    """Item 3: An ignore comment added above an existing line must not suppress it."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_git_repo(repo)
    (repo / "existing.py").write_text("DEBUG = True\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "base"], check=True, capture_output=True
    )

    subprocess.run(
        ["git", "-C", str(repo), "checkout", "-b", "pr-branch"], check=True, capture_output=True
    )
    (repo / "existing.py").write_text("# caulk: ignore CFG001\nDEBUG = True\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "add ignore above"],
        check=True,
        capture_output=True,
    )

    res = CaulkScanner(pr_base_ref="main").scan(repo)
    cfg = [f for f in res.findings if f.rule_id == "CFG001" and f.file_path == "existing.py"]
    assert len(cfg) == 1
    assert cfg[0].line_number == 2
    assert res.summary.inline_suppressions == 0


def test_requests_logo_ai_recognized_as_binary(tmp_path: Path) -> None:
    """Item 4: Oversized %!PS-Adobe- / %PDF- assets skip as binary; NUL-byte check only for is_binary_content."""
    header = b"%!PS-Adobe-3.0\n%%Creator: Adobe Illustrator(R) 17.0\n"
    assert is_binary_content(header) is False

    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    ai_file = tmp_path / "requests-logo.ai"
    ai_file.write_bytes(header + b"0" * 2_200_000)

    inv = discover_project(tmp_path)
    skipped = {s.rel_path: s.reason for s in inv.skipped}
    assert skipped.get("requests-logo.ai") == "binary_file"

    res = CaulkScanner().scan(tmp_path)
    assert res.summary.is_complete is True
    assert res.errors == []


def test_secrets_in_binary_named_and_pdf_prefixed_files_within_limit(tmp_path: Path) -> None:
    """Files within size limit are never skipped by extension or %PDF- header; only NUL-byte check applies."""
    (tmp_path / "keys.bin").write_text(
        'AWS_ACCESS_KEY_ID = "AKIAFAKEKEY987654321"\n', encoding="utf-8"
    )
    (tmp_path / ".env.db").write_text("DB_PASSWORD=SuperSecretDbPass99\n", encoding="utf-8")
    (tmp_path / "config.pdf").write_text(
        'AWS_ACCESS_KEY_ID = "AKIAFAKEKEY987654321"\n', encoding="utf-8"
    )
    (tmp_path / ".env").write_text(
        '%PDF-1.4\nAWS_ACCESS_KEY_ID = "AKIAFAKEKEY987654321"\n', encoding="utf-8"
    )

    res = CaulkScanner().scan(tmp_path)
    flagged_files = {f.file_path for f in res.findings}
    assert "keys.bin" in flagged_files
    assert ".env.db" in flagged_files
    assert "config.pdf" in flagged_files
    assert ".env" in flagged_files


def test_oversized_non_binary_file_marks_scan_incomplete(tmp_path: Path) -> None:
    """Oversized text files without NUL bytes or %PDF-/%!PS-Adobe- mark scan incomplete."""
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "huge.txt").write_bytes(b"A" * 2_200_000)

    res = CaulkScanner().scan(tmp_path)
    assert res.summary.is_complete is False
    assert any("huge.txt" in err and "file_too_large_" in err for err in res.errors)


def test_cfg004_dotted_prefix_env_and_safe_examples(tmp_path: Path) -> None:
    """Item 5: CFG004 must catch `COPY my.app.env` and still allow `.env.example`."""
    df = tmp_path / "Dockerfile"
    df.write_text(
        "\n".join(
            [
                "FROM python:3.12-slim",
                "COPY my.app.env /app/my.app.env",
                "COPY .env.example /app/.env.example",
                "COPY id_rsa.pub /root/.ssh/id_rsa.pub",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    inv = discover_project(tmp_path)
    ctx = ScanContext(inventory=inv, config=CaulkConfig())
    rule = DockerfileSecretExposureRule()
    dfile = DiscoveredFile(path=df, rel_path="Dockerfile", size_bytes=df.stat().st_size)
    findings = rule.scan_file(dfile, ctx)

    assert [f.line_number for f in findings] == [2]
