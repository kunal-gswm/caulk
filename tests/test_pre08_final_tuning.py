from __future__ import annotations

from pathlib import Path

from caulk.config import CaulkConfig
from caulk.models import Confidence, Severity
from caulk.scanner import CaulkScanner


def test_oversized_data_and_vendored_files_are_notices_while_source_is_incomplete(
    tmp_path: Path,
) -> None:
    cfg = CaulkConfig(max_file_size_bytes=128, exclude_patterns=[])
    (tmp_path / "src").mkdir()
    (tmp_path / "vendor").mkdir()
    (tmp_path / "assets").mkdir()

    # Data extensions -> notice, scan stays complete
    for name in (
        "dump.json",
        "map.geojson",
        "regions.topojson",
        "events.jsonl",
        "records.ndjson",
        "schema.sql",
        "rows.csv",
        "feed.xml",
        "fr.po",
        "diagram.svg",
        "pkg.lock",
        "app.js.map",
    ):
        (tmp_path / "assets" / name).write_text("x" * 300 + "\n", encoding="utf-8")

    # Vendored / minified paths -> notice, scan stays complete
    (tmp_path / "vendor" / "lib.py").write_text("x = 1\n" * 60, encoding="utf-8")
    (tmp_path / "assets" / "app.min.js").write_text("var a=1;\n" * 40, encoding="utf-8")
    (tmp_path / "assets" / "app.bundle.js").write_text("var b=2;\n" * 40, encoding="utf-8")

    # Keep one valid source file so scan has files to inspect
    (tmp_path / "src" / "ok.py").write_text("x = 1\n", encoding="utf-8")

    res_ok = CaulkScanner(config=cfg).scan(tmp_path)
    assert res_ok.summary.is_complete is True
    assert res_ok.errors == []
    assert any("dump.json" in c for c in res_ok.summary.checks_not_performed)
    assert any("map.geojson" in c for c in res_ok.summary.checks_not_performed)
    assert any("regions.topojson" in c for c in res_ok.summary.checks_not_performed)
    assert any("events.jsonl" in c for c in res_ok.summary.checks_not_performed)
    assert any("records.ndjson" in c for c in res_ok.summary.checks_not_performed)
    assert any("app.min.js" in c for c in res_ok.summary.checks_not_performed)

    # Oversized source/config extensions -> still mark scan incomplete
    for src_name in (
        "big.py",
        "big.js",
        "big.ts",
        ".env",
        "big.yaml",
        "big.toml",
        "big.ini",
        "big.cfg",
    ):
        sub_dir = tmp_path / f"sub_{src_name.replace('.', '_')}"
        sub_dir.mkdir()
        (sub_dir / src_name).write_text("k = 1\n" * 60, encoding="utf-8")
        res_bad = CaulkScanner(config=cfg).scan(sub_dir)
        assert res_bad.summary.is_complete is False, f"Expected incomplete for {src_name}"
        assert any(src_name in e for e in res_bad.errors)


def test_jinja_templated_python_file_is_notice_while_real_syntax_error_is_incomplete(
    tmp_path: Path,
) -> None:
    (tmp_path / "templates").mkdir()
    (tmp_path / "templates" / "actor.py").write_text(
        "class {{ class_name }}:\n    {% if extra %}pass{% endif %}\n",
        encoding="utf-8",
    )
    res_jinja = CaulkScanner().scan(tmp_path)
    assert res_jinja.summary.is_complete is True
    assert res_jinja.errors == []
    assert any("actor.py" in c for c in res_jinja.summary.checks_not_performed)

    # Real syntax error without Jinja markers -> still incomplete
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "broken.py").write_text("def broken(:\n    pass\n", encoding="utf-8")
    res_broken = CaulkScanner().scan(tmp_path)
    assert res_broken.summary.is_complete is False
    assert any("broken.py" in e for e in res_broken.errors)


def test_sec001_minified_vendored_low_and_docs_provider_tokens_medium(tmp_path: Path) -> None:
    pem = (
        "-----BEGIN PRIVATE KEY-----\n"
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n"
        "-----END PRIVATE KEY-----\n"
    )
    aws = "AKIA9988776655443322"
    gh = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"
    slack = "https://hooks.slack.com/services/T99999999/B99999999/synthetic9988776655"
    openai = "sk-proj-synthetic1234567890abcdefghijklmnopqrstuvwxyz1234567890ab"

    for rel in (
        "static/app.min.js",
        "static/crypto.bundle.js",
        "vendor/lib.js",
        "vendors/lib.js",
        "third_party/lib.js",
    ):
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(f'const k = "{pem.strip()}";\n', encoding="utf-8")

    for rel in ("docs/guide.md", "doc/tutorial.md"):
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(
            f'AWS="{aws}"\nGH="{gh}"\nSLACK="{slack}"\nOPENAI="{openai}"\n',
            encoding="utf-8",
        )

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "prod.py").write_text(
        f'PEM = """{pem}"""\nAWS = "{aws}"\nGH = "{gh}"\nSLACK = "{slack}"\nOPENAI = "{openai}"\n',
        encoding="utf-8",
    )

    res = CaulkScanner(config=CaulkConfig(exclude_patterns=[])).scan(tmp_path)
    by_path: dict[str, list] = {}
    for f in res.findings:
        by_path.setdefault(f.file_path.replace("\\", "/"), []).append(f)

    for rel in (
        "static/app.min.js",
        "static/crypto.bundle.js",
        "vendor/lib.js",
        "vendors/lib.js",
        "third_party/lib.js",
    ):
        sec001 = [f for f in by_path.get(rel, []) if f.rule_id == "SEC001"]
        assert sec001, f"Expected SEC001 in {rel}"
        assert all(f.severity == Severity.LOW and f.confidence == Confidence.LOW for f in sec001)

    for rel in ("docs/guide.md", "doc/tutorial.md"):
        for rid in ("SEC002", "SEC003", "SEC005", "SEC009"):
            matches = [f for f in by_path.get(rel, []) if f.rule_id == rid]
            assert matches, f"Expected {rid} in {rel}"
            assert all(f.severity == Severity.MEDIUM for f in matches), f"{rel} {rid} not MEDIUM"

    prod = by_path["src/prod.py"]
    for rid, expected in (
        ("SEC001", Severity.CRITICAL),
        ("SEC002", Severity.CRITICAL),
        ("SEC003", Severity.CRITICAL),
        ("SEC005", Severity.HIGH),
        ("SEC009", Severity.CRITICAL),
    ):
        matches = [f for f in prod if f.rule_id == rid]
        assert matches and all(f.severity == expected for f in matches), (
            f"src/prod.py {rid} changed"
        )
