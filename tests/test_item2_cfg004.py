"""Regression tests for Item 2: CFG004 Dockerfile COPY/ADD .env detection."""

from __future__ import annotations

from pathlib import Path

from caulk.scanner import CaulkScanner


def test_cfg004_detects_env_copy_and_add_variants_and_skips_example(tmp_path: Path) -> None:
    """CFG004 must catch .env, ./.env, .env.production, and id_rsa, while skipping .env.example."""
    (tmp_path / "Dockerfile").write_text(
        """FROM python:3.12-slim
USER app
COPY .env /app/config
COPY .env /app/.env
ADD ./.env .
COPY .env.production .
COPY id_rsa /home/app/.ssh/id_rsa
COPY .env.example /app/.env.example
""",
        encoding="utf-8",
    )
    res = CaulkScanner().scan(tmp_path)
    cfg004_lines = {f.line_number for f in res.findings if f.rule_id == "CFG004"}
    assert cfg004_lines == {3, 4, 5, 6, 7}
    assert 8 not in cfg004_lines
