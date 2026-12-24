"""Tests for eval/head_to_head_runner.py planted Slack token cases."""

from __future__ import annotations

import pathlib
import re
import secrets
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from caulk.models import Severity
from caulk.scanner import CaulkScanner
from eval.head_to_head_runner import _plant_round1_secrets


def test_head_to_head_plants_realistic_slack_token_and_nonrealistic_negative(
    tmp_path: pathlib.Path,
) -> None:
    planted = _plant_round1_secrets(tmp_path, secrets.SystemRandom())
    by_name = {name: rel for name, rel in planted}

    assert "slack_token" in by_name
    assert "slack_token_non_realistic_alnum" in by_name

    realistic_text = (tmp_path / by_name["slack_token"]).read_text(encoding="utf-8")
    assert re.search(r"xoxb-\d{10,13}-\d{10,13}-[A-Za-z0-9]{24}", realistic_text)

    non_realistic_text = (tmp_path / by_name["slack_token_non_realistic_alnum"]).read_text(
        encoding="utf-8"
    )
    assert re.search(r"xoxb-[A-Za-z0-9]{12}-[A-Za-z0-9]{12}-[A-Za-z0-9]{24}", non_realistic_text)

    res = CaulkScanner(check_vulns=False).scan(tmp_path)
    slack_hits = [
        f
        for f in res.findings
        if f.rule_id in {"SEC005", "SEC009"} and f.file_path == by_name["slack_token"]
    ]
    assert len(slack_hits) == 1
    assert slack_hits[0].rule_id == "SEC005"
    assert slack_hits[0].severity == Severity.CRITICAL

    neg_hits = [
        f
        for f in res.findings
        if f.rule_id in {"SEC005", "SEC009"}
        and f.file_path == by_name["slack_token_non_realistic_alnum"]
    ]
    assert neg_hits == []
