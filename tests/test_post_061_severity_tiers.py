from __future__ import annotations

import subprocess
from pathlib import Path

from caulk.models import Confidence, Severity
from caulk.scanner import CaulkScanner


def test_sec004_sec006_sec007_sec008_capped_at_medium(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        "\n".join(
            [
                'GOOGLE_KEY = "AIzaSyDsA2wgQIw-bVgwODNMIF482gVRn5xdANU"',
                'DB_URL = "postgresql://appuser:R3alP4ssw0rd99!@db.example.com:5432/prod"',
                'APP_PASSWORD = "RealSecretValue99!"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / ".env").write_text('API_PASSWORD="RealEnvPassword99!"\n', encoding="utf-8")
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "add", ".env"], cwd=tmp_path, check=True)

    summary = CaulkScanner().scan(tmp_path)
    by_rule = {f.rule_id: f for f in summary.findings}

    for rule_id in ("SEC004", "SEC006", "SEC007", "SEC008"):
        assert rule_id in by_rule, f"Missing expected finding for {rule_id}"
        assert by_rule[rule_id].severity == Severity.MEDIUM
        assert by_rule[rule_id].confidence == Confidence.MEDIUM


def test_format_based_secret_rules_remain_critical_or_high(tmp_path: Path) -> None:
    slack_hook = (
        "https://hooks.slack.com/services/"
        + "T9A2B3C4D/"
        + "B9E8F7G6H/"
        + "xK2mP7qR4vW8zB3nL6yT9uS1"
    )
    stripe_key = "sk_live_" + "12345678901234567890asdf"
    (tmp_path / "keys.py").write_text(
        "\n".join(
            [
                'AWS_KEY = "AKIA' + '1234567890ABCDEF"',
                'GH_TOKEN = "ghp_' + '1234567890abcdefghijklmnopqrstuvwxyz"',
                f'SLACK_HOOK = "{slack_hook}"',
                f'STRIPE_KEY = "{stripe_key}"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    summary = CaulkScanner().scan(tmp_path)
    by_rule = {f.rule_id: f for f in summary.findings}

    assert by_rule["SEC002"].severity == Severity.CRITICAL
    assert by_rule["SEC003"].severity == Severity.CRITICAL
    assert by_rule["SEC005"].severity == Severity.HIGH
    assert by_rule["SEC009"].severity == Severity.CRITICAL
