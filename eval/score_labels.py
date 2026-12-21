"""Score Caulk against the labelled regression corpus in eval/labels.jsonl.

NOTE: This script is a **regression test** against previously inspected
repositories and hand-checked findings — NOT an independent holdout evaluation.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import subprocess
import tempfile
from collections import Counter, defaultdict

from caulk.baseline import compute_content_hash
from caulk.models import normalize_repo_path
from caulk.scanner import CaulkScanner


def load_labels(path: pathlib.Path) -> list[dict[str, str]]:
    records: list[dict[str, str]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        records.append(json.loads(line))
    return records


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Regression scorer against eval/labels.jsonl (not a holdout)."
    )
    parser.add_argument(
        "--labels",
        type=pathlib.Path,
        default=pathlib.Path(__file__).with_name("labels.jsonl"),
        help="Path to labels.jsonl",
    )
    args = parser.parse_args()

    records = load_labels(args.labels)
    by_repo: dict[tuple[str, str], list[dict[str, str]]] = defaultdict(list)
    for rec in records:
        by_repo[(rec["repo"], rec["sha"])].append(rec)

    tp_by_rule: Counter[str] = Counter()
    fa_by_rule: Counter[str] = Counter()
    unsure_by_rule: Counter[str] = Counter()
    missed_by_rule: Counter[str] = Counter()

    with tempfile.TemporaryDirectory() as td:
        work_root = pathlib.Path(td)
        for idx, ((repo_slug, sha), expected) in enumerate(sorted(by_repo.items())):
            repo_dir = work_root / f"repo_{idx}"
            url = f"https://github.com/{repo_slug}.git"
            subprocess.run(
                ["git", "clone", "--filter=blob:none", "--no-checkout", url, str(repo_dir)],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["git", "-C", str(repo_dir), "checkout", sha],
                check=True,
                capture_output=True,
            )
            result = CaulkScanner().scan(repo_dir)
            found_keys = {
                (
                    f.rule_id,
                    normalize_repo_path(f.file_path),
                    compute_content_hash(f.evidence),
                )
                for f in result.findings
            }
            for rec in expected:
                key = (
                    rec["rule_id"],
                    normalize_repo_path(rec["path"]),
                    rec["content_hash"],
                )
                if key not in found_keys:
                    missed_by_rule[rec["rule_id"]] += 1
                    continue
                label = rec["label"]
                if label == "true":
                    tp_by_rule[rec["rule_id"]] += 1
                elif label == "false":
                    fa_by_rule[rec["rule_id"]] += 1
                else:
                    unsure_by_rule[rec["rule_id"]] += 1

    all_rules = sorted(
        set(tp_by_rule) | set(fa_by_rule) | set(unsure_by_rule) | set(missed_by_rule)
    )
    print("Regression precision report against eval/labels.jsonl (NOT a holdout):")
    print("Rule    | Matched | TP | FA | Unsure | Missed | Precision (TP/(TP+FA))")
    for rid in all_rules:
        tp = tp_by_rule[rid]
        fa = fa_by_rule[rid]
        un = unsure_by_rule[rid]
        ms = missed_by_rule[rid]
        matched = tp + fa + un
        denom = tp + fa
        prec = f"{(tp / denom) * 100:.1f}%" if denom else "n/a"
        print(f"{rid:7s} | {matched:7d} | {tp:2d} | {fa:2d} | {un:6d} | {ms:6d} | {prec}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
