"""Round 2 recall evaluation generator (40 runtime-random secrets across 5 unseen holdout copies).

Uses a fixed seed (2026) to pick target subdirectories from each repository's actual tree,
and SystemRandom() at runtime to generate synthetic secret values (never committed).
"""

from __future__ import annotations

import argparse
import json
import pathlib
import random
import secrets
import shutil
import string
import subprocess
import tempfile
from collections import defaultdict

from caulk.scanner import CaulkScanner

REPOS = [
    ("ckan", "https://github.com/ckan/ckan.git", "b624028fbb81c5e4b3665cc6c8665ee3b4b2caf1"),
    (
        "chroma",
        "https://github.com/chroma-core/chroma.git",
        "de23e66316caa9edbc571427c9d9e617a8abf458",
    ),
    ("zenml", "https://github.com/zenml-io/zenml.git", "61569b1e08e71372c37effd94f7e1f17da4140c4"),
    (
        "netbox",
        "https://github.com/netbox-community/netbox.git",
        "67cf9bc32591dca0852fe84fdebda334fbcd4f1d",
    ),
    (
        "label-studio",
        "https://github.com/HumanSignal/label-studio.git",
        "62345c111b0b754b3acfe2690e853744c9413bae",
    ),
]


def _rand_str(rng: secrets.SystemRandom, n: int) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(rng.choice(alphabet) for _ in range(n))


def _pick_prod_dirs(
    repo_dir: pathlib.Path, loc_rng: random.Random, count: int
) -> list[pathlib.Path]:
    """Choose existing non-hidden directories in repo_dir using a fixed seed."""
    candidates = [
        p
        for p in sorted(repo_dir.rglob("*"), key=lambda item: item.relative_to(repo_dir).as_posix())
        if p.is_dir()
        and ".git" not in p.parts
        and not any(part.startswith(".") for part in p.relative_to(repo_dir).parts)
        and len(p.relative_to(repo_dir).parts) <= 3
    ]
    if not candidates:
        candidates = [repo_dir]
    loc_rng.shuffle(candidates)
    chosen: list[pathlib.Path] = []
    for i in range(count):
        chosen.append(candidates[i % len(candidates)])
    return chosen


def build_planted_cases(
    repo_dir: pathlib.Path,
    loc_rng: random.Random,
    val_rng: random.Random | secrets.SystemRandom,
    repo_idx: int,
) -> list[tuple[str, str, str]]:
    """Create 8 planted secret files (covering 10 types across 5 repos = 40 total)."""
    dirs = _pick_prod_dirs(repo_dir, loc_rng, 8)
    s1 = _rand_str(val_rng, 24)
    s2 = _rand_str(val_rng, 24)
    s3 = _rand_str(val_rng, 20)
    s4 = _rand_str(val_rng, 20)
    s5 = _rand_str(val_rng, 18)
    s6 = _rand_str(val_rng, 22)
    s7_a = _rand_str(val_rng, 12)
    s7_b = _rand_str(val_rng, 12)
    low_pw = loc_rng.choice(["autumn2026!", "welcome2026", "summer99pass", "winter2026!"])
    db_pw = _rand_str(val_rng, 14) + "9!"

    nb_doc = json.dumps(
        {
            "cells": [
                {
                    "cell_type": "code",
                    "execution_count": None,
                    "metadata": {},
                    "outputs": [],
                    "source": [f'API_KEY = "sk_live_{s5}"\n'],
                }
            ],
            "metadata": {},
            "nbformat": 4,
            "nbformat_minor": 5,
        },
        indent=2,
    )

    templates: list[tuple[str, str, str]] = [
        (
            "js_ts_config",
            f"recall_cfg_{repo_idx}.ts",
            f'export const cfg = {{\n  apiKey: "sk_live_{s1}",\n  clientSecret: "cs_{s2}",\n}};\n',
        ),
        (
            "json_config",
            f"recall_cfg_{repo_idx}.json",
            json.dumps({"apiKey": f"key_{s1}", "client_secret": f"sec_{s2}"}, indent=2) + "\n",
        ),
        ("toml_config", f"recall_cfg_{repo_idx}.toml", f'[auth]\napi_key = "tok_{s3}"\n'),
        ("yaml_config", f"recall_cfg_{repo_idx}.yaml", f"auth:\n  client_secret: yml_{s4}\n"),
        ("properties_file", f"recall_cfg_{repo_idx}.properties", f"api_key=prop_{s4}\n"),
        ("jupyter_notebook", f"recall_nb_{repo_idx}.ipynb", nb_doc + "\n"),
        (
            "dockerfile_env",
            f"Dockerfile.recall_{repo_idx}",
            f"FROM python:3.12-slim\nENV API_KEY=dkr_{s6}\n",
        ),
        (
            "concatenated_secret",
            f"recall_concat_{repo_idx}.py",
            f'API_KEY = "cat_{s7_a}" + "{s7_b}"\n',
        ),
        ("low_entropy_password", f"recall_lowpw_{repo_idx}.py", f'DB_PASSWORD = "{low_pw}"\n'),
        (
            "db_url_markdown",
            f"recall_doc_{repo_idx}.md",
            f"Connect: `postgres://appuser:{db_pw}@db.prod.example:5432/app`\n",
        ),
    ]

    # Pick 8 of the 10 templates per repo in round-robin so each type appears 4 times across 5 repos (= 40)
    selected = [templates[(repo_idx * 2 + j) % len(templates)] for j in range(8)]
    planted: list[tuple[str, str, str]] = []
    for target_dir, (kind, fname, content) in zip(dirs, selected, strict=True):
        fpath = target_dir / fname
        fpath.write_text(content, encoding="utf-8")
        rel = fpath.relative_to(repo_dir).as_posix()
        planted.append((kind, rel, content))
    return planted


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--seed", type=int, default=2026)
    parser.add_argument("--val-seed", type=int, default=None)
    args = parser.parse_args()

    loc_rng = random.Random(args.seed)
    val_rng: random.Random | secrets.SystemRandom = (
        random.Random(args.val_seed) if args.val_seed is not None else secrets.SystemRandom()
    )
    tmp_root = pathlib.Path(tempfile.mkdtemp(prefix="caulk-recall-r2-"))

    try:
        by_kind: dict[str, list[tuple[str, str, list[tuple[str, str]]]]] = defaultdict(list)
        total_found = 0
        total_planted = 0

        for idx, (slug, url, sha) in enumerate(REPOS):
            repo_dir = tmp_root / slug
            repo_dir.mkdir()
            subprocess.run(["git", "init"], cwd=repo_dir, check=True, capture_output=True)
            subprocess.run(
                ["git", "remote", "add", "origin", url],
                cwd=repo_dir,
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["git", "fetch", "--depth", "1", "origin", sha],
                cwd=repo_dir,
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["git", "checkout", "FETCH_HEAD"], cwd=repo_dir, check=True, capture_output=True
            )

            planted = build_planted_cases(repo_dir, loc_rng, val_rng, idx)
            res = CaulkScanner().scan(repo_dir)
            for kind, rel, _ in planted:
                hits = [
                    (f.rule_id, f.severity.value)
                    for f in res.findings
                    if f.file_path.replace("\\", "/") == rel
                ]
                by_kind[kind].append((slug, rel, hits))
                total_planted += 1
                if hits:
                    total_found += 1

        print(
            f"ROUND 2 RECALL: {total_found}/{total_planted} ({total_found / total_planted * 100:.1f}%)"
        )
        for kind in sorted(by_kind):
            items = by_kind[kind]
            found_k = sum(1 for _, _, h in items if h)
            print(f"\n[{kind}] {found_k}/{len(items)} found")
            for slug, rel, hits in items:
                print(f"  {slug:14s} | {rel} -> {hits if hits else 'MISSED'}")
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    main()
