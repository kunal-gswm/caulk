from __future__ import annotations

import json
from pathlib import Path

from caulk.scanner import CaulkScanner


def test_sec007_ipynb_reports_raw_line_numbers_scans_outputs_and_honors_inline_ignore(
    tmp_path: Path,
) -> None:
    nb = {
        "nbformat": 4,
        "nbformat_minor": 5,
        "metadata": {},
        "cells": [
            {
                "cell_type": "code",
                "metadata": {},
                "source": [
                    "x = 1\n",
                    'SOURCE_PASSWORD = "RealSourceSecret99!"\n',
                    'IGNORED_PASSWORD = "RealIgnoredSecret99!"  # caulk: ignore SEC007\n',
                ],
                "outputs": [
                    {
                        "output_type": "stream",
                        "name": "stdout",
                        "text": ['STREAM_PASSWORD = "RealStreamSecret99!"\n'],
                    },
                    {
                        "output_type": "execute_result",
                        "data": {
                            "text/plain": ['OUTPUT_PASSWORD = "RealOutputSecret99!"\n'],
                        },
                    },
                ],
            }
        ],
    }
    raw = json.dumps(nb, indent=2) + "\n"
    nb_path = tmp_path / "notebook.ipynb"
    nb_path.write_text(raw, encoding="utf-8")

    raw_lines = raw.splitlines()
    expected_source_line = next(
        i for i, line in enumerate(raw_lines, start=1) if "SOURCE_PASSWORD" in line
    )
    expected_stream_line = next(
        i for i, line in enumerate(raw_lines, start=1) if "STREAM_PASSWORD" in line
    )
    expected_output_line = next(
        i for i, line in enumerate(raw_lines, start=1) if "OUTPUT_PASSWORD" in line
    )

    summary = CaulkScanner().scan(tmp_path)
    sec007 = [f for f in summary.findings if f.rule_id == "SEC007"]
    lines_found = {f.line_number for f in sec007}

    assert expected_source_line > 5
    assert expected_source_line in lines_found
    assert expected_stream_line in lines_found
    assert expected_output_line in lines_found
    assert all("IGNORED_PASSWORD" not in f.evidence for f in sec007)
