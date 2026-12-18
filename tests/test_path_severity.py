"""Tests for centralized non-production path severity/confidence downgrading on secret rules."""

from __future__ import annotations

from pathlib import Path

from caulk.models import Confidence, Severity
from caulk.scanner import CaulkScanner


def test_secret_rules_downgrade_non_production_paths_to_low_and_preserve_production(
    tmp_path: Path,
) -> None:
    """SEC001, SEC002, SEC005, SEC006, SEC007, SEC008 become LOW/LOW in non-prod paths."""
    # Real-looking synthetic secret in tests/ must still be reported, at LOW/LOW
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_keys.py").write_text(
        'API_KEY = "real_looking_synthetic_key_998877"\n',
        encoding="utf-8",
    )

    # SEC001 in fixtures/
    (tmp_path / "fixtures").mkdir()
    (tmp_path / "fixtures" / "key.pem").write_text(
        "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n-----END PRIVATE KEY-----\n",
        encoding="utf-8",
    )

    # SEC002 in examples/ (AWS AKIA + 16 chars)
    (tmp_path / "examples").mkdir()
    (tmp_path / "examples" / "demo.py").write_text(
        'AWS_ACCESS_KEY_ID = "AKIA1234567890ABCDEF"\n',
        encoding="utf-8",
    )

    # SEC005 in samples/ (Slack webhook URL)
    (tmp_path / "samples").mkdir()
    (tmp_path / "samples" / "webhook.py").write_text(
        'WEBHOOK = "https://hooks.slack.com/services/T99999999/B99999999/synthetic9988776655"\n',
        encoding="utf-8",
    )

    # SEC006 in docs/ and docker-compose.yml
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "config.yml").write_text(
        "database_url: postgres://admin:RealPass99@db.prod.internal:5432/app\n",
        encoding="utf-8",
    )
    (tmp_path / "docker-compose.yml").write_text(
        "services:\n  db:\n    environment:\n      DATABASE_URL: postgres://admin:RealPass99@db:5432/app\n",
        encoding="utf-8",
    )

    # SEC007 in CI (.github/workflows/)
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    (tmp_path / ".github" / "workflows" / "test.yml").write_text(
        'env:\n  API_KEY: "ci_real_looking_val_998877"\n',
        encoding="utf-8",
    )

    # SEC008 in .env.dev
    (tmp_path / ".env.dev").write_text(
        "DEV_API_KEY=dev_synthetic_secret_123456\n",
        encoding="utf-8",
    )

    # Production paths must remain unchanged (HIGH / CRITICAL)
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "config.py").write_text(
        'API_KEY = "prod_synthetic_secret_123456"\n',
        encoding="utf-8",
    )
    (tmp_path / ".env").write_text(
        "PROD_KEY=prod_env_synthetic_123456\n",
        encoding="utf-8",
    )

    res = CaulkScanner().scan(tmp_path)
    by_file: dict[str, list] = {}
    for f in res.findings:
        by_file.setdefault(f.file_path.replace("\\", "/"), []).append(f)

    # Non-prod paths: reported, and all SECRET findings are LOW/LOW
    for rel_path, expected_rule in [
        ("tests/test_keys.py", "SEC007"),
        ("fixtures/key.pem", "SEC001"),
        ("examples/demo.py", "SEC002"),
        ("samples/webhook.py", "SEC005"),
        ("docs/config.yml", "SEC006"),
        ("docker-compose.yml", "SEC006"),
        (".github/workflows/test.yml", "SEC007"),
        (".env.dev", "SEC008"),
    ]:
        matches = [f for f in by_file.get(rel_path, []) if f.rule_id == expected_rule]
        assert matches, f"Expected {expected_rule} finding in {rel_path}"
        for m in matches:
            assert m.severity == Severity.LOW, f"{rel_path} {m.rule_id} severity was {m.severity}"
            assert m.confidence == Confidence.LOW, (
                f"{rel_path} {m.rule_id} confidence was {m.confidence}"
            )

    # Production paths: unchanged
    prod_cfg = [f for f in by_file["src/config.py"] if f.rule_id == "SEC007"]
    assert prod_cfg and prod_cfg[0].severity == Severity.HIGH
    prod_env = [f for f in by_file[".env"] if f.rule_id == "SEC008"]
    assert prod_env and prod_env[0].severity == Severity.MEDIUM
