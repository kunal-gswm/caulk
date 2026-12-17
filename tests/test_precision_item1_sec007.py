"""Regression tests for Item 1: SEC007 false-alarm reductions from 15-repo evaluation."""

from __future__ import annotations

from pathlib import Path

from caulk.scanner import CaulkScanner


def test_sec007_ignores_dotted_paths_routes_hashes_and_placeholders(tmp_path: Path) -> None:
    """SEC007 must ignore dotted config/class paths, URL routes, password hashes, and placeholders."""
    (tmp_path / "false_alarms.py").write_text(
        "\n".join(
            [
                # open-webui config key mappings
                "MAP = {'OPENAI_API_KEY': 'audio.tts.openai.api_key', 'YANDEX_WEB_SEARCH_API_KEY': 'web.search.yandex_web_search_api_key'}",
                # InvenTree Django form class paths & URL routes
                "FORMS = {'change_password': 'allauth.account.forms.ChangePasswordForm'}",
                "user_set_password = 'user/:id/set-password/'",
                # wger PBKDF2 password hash
                'password = "pbkdf2_sha256$12000$JpQW8y8VEnIJ$LgBr+wCAU00/Lpec0Iq/og8oqEOT0yS2C8C1UakI1Uo="',
                # doccano / Prefect / paperless-ngx placeholders
                'SECRET_KEY = "change-me-in-production"',
                'password = "PASSWORD-PLACEHOLDER"',
                'access_token = "YOUR_GITLAB_PERSONAL_ACCESS_TOKEN"',
                'PAPERLESS_SECRET_KEY = "ci-release-not-a-real-secret"',
                'api_key = "your_exchange_api_key"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    # Real ComicVine-style API key (from calibre-web cps/metadata_provider/comicvine.py:35) MUST still trigger
    (tmp_path / "real_key.py").write_text(
        'API_KEY = "57558043c53943d5d1e96a9ad425b0eb85532ee6"\n',
        encoding="utf-8",
    )

    res = CaulkScanner().scan(tmp_path)
    sec007 = [f for f in res.findings if f.rule_id == "SEC007"]
    assert len(sec007) == 1
    assert sec007[0].file_path == "real_key.py"
