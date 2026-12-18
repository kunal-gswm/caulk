"""Regression tests for SEC007 scanning .ipynb notebook cells and Dockerfile ENV assignments."""

from __future__ import annotations

import json
from pathlib import Path

from caulk.scanner import CaulkScanner


def test_sec007_detects_secrets_in_ipynb_cells_and_dockerfile_env(tmp_path: Path) -> None:
    """SEC007 must detect hardcoded secrets in .ipynb cell sources and Dockerfile ENV lines."""
    nb = {
        "cells": [
            {
                "cell_type": "code",
                "source": [
                    'API_KEY = "sk_live_9xK2mP7qR4vW8zB3nL6y"\n',
                    'TEST_SECRET = "changeme"\n',
                ],
            }
        ],
        "nbformat": 4,
        "nbformat_minor": 5,
    }
    (tmp_path / "notebook.ipynb").write_text(json.dumps(nb, indent=2) + "\n", encoding="utf-8")

    (tmp_path / "Dockerfile.prod").write_text(
        "\n".join(
            [
                "FROM python:3.12-slim",
                "ENV API_KEY=dkr_9xK2mP7qR4vW8zB3nL6y",
                "ENV DB_PASSWORD=${DB_PASSWORD}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    res = CaulkScanner().scan(tmp_path)
    sec007 = [f for f in res.findings if f.rule_id == "SEC007"]
    assert sorted((f.file_path, f.line_number) for f in sec007) == [
        ("Dockerfile.prod", 2),
        ("notebook.ipynb", 6),
    ]
