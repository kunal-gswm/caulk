"""Tests for SEC005 vs SEC009 Slack rule ownership and single-finding guarantees."""

from __future__ import annotations

import random
import string
from pathlib import Path

from caulk.baseline import assign_baseline_fingerprints
from caulk.models import Confidence, Severity
from caulk.scanner import CaulkScanner


def _make_synthetic_slack_tokens(seed: int = 777) -> dict[str, str]:
    rng = random.Random(seed)
    d1 = "".join(rng.choices(string.digits, k=12))
    d2 = "".join(rng.choices(string.digits, k=12))
    al24 = "".join(rng.choices(string.ascii_letters + string.digits, k=24))
    al16 = "".join(rng.choices(string.ascii_letters + string.digits, k=16))
    return {
        "xoxb": "-".join(["xox" + "b", d1, d2, al24]),
        "xoxp": "-".join(["xox" + "p", d1, d2, d1, al24]),
        "xoxa": "-".join(["xox" + "a", d1, d2, al24]),
        "xoxr": "-".join(["xox" + "r", d1, d2, al24]),
        "xapp": "-".join(["xapp", "1", "A0123BC", d1, al24]),
        "webhook": f"https://hooks.slack.com/services/T{al16[:9]}/B{al16[:9]}/{al24}",
    }


def test_each_synthetic_slack_shape_yields_one_sec005_finding(tmp_path: Path) -> None:
    tokens = _make_synthetic_slack_tokens()
    for name, tok in tokens.items():
        subdir = tmp_path / f"case_{name}" / "src"
        subdir.mkdir(parents=True, exist_ok=True)
        (subdir / "cfg.py").write_text(f'TOKEN = "{tok}"\n', encoding="utf-8")

        result = CaulkScanner(check_vulns=False).scan(tmp_path / f"case_{name}")
        sec_findings = [f for f in result.findings if f.rule_id in {"SEC005", "SEC009"}]
        assert len(sec_findings) == 1, f"{name} produced {sec_findings}"
        assert sec_findings[0].rule_id == "SEC005"
        expected_sev = Severity.HIGH if name == "webhook" else Severity.CRITICAL
        assert sec_findings[0].severity == expected_sev
        assert sec_findings[0].confidence == Confidence.HIGH


def test_slack_placeholders_yield_no_findings(tmp_path: Path) -> None:
    content = (
        'A = "' + "xox" + 'b-your-slack-token"\n'
        'B = "' + "xox" + 'b-fake-token-value-123456"\n'
        'C = "' + "xox" + 'p-user-token-12345"\n'
        'D = "' + "xox" + 'b-unit-test-canary-value"\n'
    )
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "example.py").write_text(content, encoding="utf-8")

    result = CaulkScanner(check_vulns=False).scan(tmp_path)
    sec_findings = [f for f in result.findings if f.rule_id in {"SEC005", "SEC009"}]
    assert sec_findings == []


def test_slack_tokens_in_test_and_doc_paths_cap_at_medium(tmp_path: Path) -> None:
    tok = _make_synthetic_slack_tokens(seed=888)["xoxb"]
    (tmp_path / "tests").mkdir()
    (tmp_path / "docs").mkdir()
    (tmp_path / "tests" / "test_slack.py").write_text(f'TOK = "{tok}"\n', encoding="utf-8")
    (tmp_path / "docs" / "guide.md").write_text(f"TOK={tok}\n", encoding="utf-8")

    result = CaulkScanner(check_vulns=False).scan(tmp_path)
    sec_findings = [f for f in result.findings if f.rule_id in {"SEC005", "SEC009"}]
    assert len(sec_findings) == 2
    for finding in sec_findings:
        assert finding.rule_id == "SEC005"
        assert finding.severity == Severity.MEDIUM
        assert finding.confidence == Confidence.LOW


def test_non_slack_provider_tokens_reported_once_by_sec009_and_baselines_stable(
    tmp_path: Path,
) -> None:
    stripe_tok = "sk_" + "live_" + "9876543210abcdefghijklmnop"
    npm_tok = "npm_" + "ZYXWVUTSRQPONMLKJIHGFEDCBA0123456789"
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "keys.py").write_text(
        f'STRIPE = "{stripe_tok}"\nNPM = "{npm_tok}"\n',
        encoding="utf-8",
    )

    result1 = CaulkScanner(check_vulns=False).scan(tmp_path)
    result2 = CaulkScanner(check_vulns=False).scan(tmp_path)
    sec009 = [f for f in result1.findings if f.rule_id == "SEC009"]
    assert len(sec009) == 2
    assert all(f.severity == Severity.CRITICAL for f in sec009)

    fps1 = assign_baseline_fingerprints(result1.findings, b"test-salt")
    fps2 = assign_baseline_fingerprints(result2.findings, b"test-salt")
    assert fps1 == fps2
