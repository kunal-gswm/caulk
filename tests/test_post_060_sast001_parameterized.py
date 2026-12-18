"""Regression tests for SAST001 parameterized cursor.execute(sql, params) handling."""

from __future__ import annotations

from pathlib import Path

from caulk.scanner import CaulkScanner


def test_sast001_ignores_parameterized_execute_with_params_second_arg(tmp_path: Path) -> None:
    """SAST001 must not flag cursor.execute(sql, params) for parameterized queries."""
    (tmp_path / "queries.py").write_text(
        "\n".join(
            [
                "def run_param_tuple(request, cursor):",
                '    uid = request.args.get("id")',
                '    sql = "SELECT * FROM users WHERE id = %s"',
                "    cursor.execute(sql, (uid,))",
                "",
                "def run_param_dict(request, cursor):",
                '    uid = request.args.get("id")',
                '    sql = "SELECT * FROM users WHERE id = :id"',
                '    cursor.execute(sql, {"id": uid})',
                "",
                "def run_param_helper(cursor, sql, params):",
                "    cursor.execute(sql, params)",
                "    cursor.executemany(sql, [params])",
                "",
                "def run_interpolated_table_still_flagged(request, cursor):",
                '    table = request.args.get("table")',
                '    uid = request.args.get("id")',
                '    sql = f"SELECT * FROM {table} WHERE id = %s"',
                "    cursor.execute(sql, (uid,))",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    res = CaulkScanner().scan(tmp_path)
    sast001 = [f for f in res.findings if f.rule_id == "SAST001"]
    assert [f.line_number for f in sast001] == [19]
