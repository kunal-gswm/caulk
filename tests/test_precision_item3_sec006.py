"""Regression tests for Item 3: SEC006 interpolation and local compose defaults."""

from __future__ import annotations

from pathlib import Path

from caulk.scanner import CaulkScanner


def test_sec006_ignores_interpolated_passwords_and_local_compose_defaults(tmp_path: Path) -> None:
    """SEC006 must ignore {var}/${VAR} passwords and user==password on local service hosts."""
    (tmp_path / "app.py").write_text(
        "\n".join(
            [
                # Netflix/dispatch and InvenTree f-string interpolation
                'uri1 = f"postgresql+psycopg2://{config._USER}:{config._QUOTED_PASSWORD}@{host}:{port}/{db}"',
                "uri2 = f'redis://{user}:{password}@{host}:{port}/{db}'",
                # Shell/env ${VAR} interpolation
                'uri3 = "postgres://app:${DB_PASSWORD}@prod-db.internal:5432/app"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / "docker-compose.yml").write_text(
        "\n".join(
            [
                "services:",
                "  web:",
                "    environment:",
                "      - DATABASE_URL=mysql+pymysql://ctfd:ctfd@db/ctfd",
                '      - PREFECT_URL="postgresql+asyncpg://prefect:prefect@localhost:5432/prefect"',
                "      - WGER_URL=postgres://wger:wger@postgres:5432/wger",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    # Real hardcoded credential on non-local host must still trigger SEC006
    (tmp_path / "prod.py").write_text(
        'PROD_DB = "postgresql://admin:RealSecretPass99@prod.db.example.com:5432/app"\n',
        encoding="utf-8",
    )

    res = CaulkScanner().scan(tmp_path)
    sec006 = [f for f in res.findings if f.rule_id == "SEC006"]
    assert len(sec006) == 1
    assert sec006[0].file_path == "prod.py"
