"""Regression tests for SAST001 detecting side_db.query(...) and engine.execute(query)."""

from __future__ import annotations

from pathlib import Path

from caulk.scanner import CaulkScanner


def test_sast001_detects_side_db_query_and_engine_execute_from_user_input(tmp_path: Path) -> None:
    """SAST001 must flag f-string and .format() SQL passed to side_db.query() or engine.execute()."""
    (tmp_path / "db_calls.py").write_text(
        "\n".join(
            [
                "def route_side_db_fstring(request, side_db):",
                '    uid = request.args.get("id")',
                '    sql = f"SELECT * FROM users WHERE id = {uid}"',
                "    side_db.query(sql)",
                "",
                "def route_side_db_format(request, side_db):",
                '    uid = request.args.get("id")',
                '    sql = "SELECT * FROM users WHERE id = {}".format(uid)',
                "    side_db.query(sql)",
                "",
                "def route_engine_fstring(request, engine):",
                '    uid = request.args.get("id")',
                '    query = f"SELECT * FROM users WHERE id = {uid}"',
                "    engine.execute(query)",
                "",
                "def route_engine_format(request, engine):",
                '    uid = request.args.get("id")',
                '    query = "SELECT * FROM users WHERE id = {}".format(uid)',
                "    engine.execute(query)",
                "",
                "# Safe controls",
                "def route_pandas_query(request, df):",
                '    val = request.args.get("val")',
                '    df.query(f"col == {val}")',
                "",
                "def route_parameterized_query(request, side_db):",
                '    uid = request.args.get("id")',
                '    side_db.query("SELECT * FROM users WHERE id = %s", (uid,))',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    res = CaulkScanner().scan(tmp_path)
    sast001 = [f for f in res.findings if f.rule_id == "SAST001"]
    assert [(f.line_number, f.severity.value) for f in sast001] == [
        (4, "HIGH"),
        (9, "HIGH"),
        (14, "HIGH"),
        (19, "HIGH"),
    ]
