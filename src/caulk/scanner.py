"""Core scan orchestrator for Caulk.

Executes deterministic discovery, rule evaluation, deduplication, redaction,
and report generation.
"""

from __future__ import annotations

import ast
import fnmatch
import io
import re
import time
import tokenize
from collections.abc import Iterable, Sequence
from pathlib import Path

from caulk import __version__
from caulk.baseline import BaselineFile, apply_baseline
from caulk.config import DEFAULT_EXCLUDED_PATTERNS, CaulkConfig
from caulk.discovery import discover_git_scoped, discover_project, discover_scoped_files
from caulk.git_exec import run_git
from caulk.models import (
    Confidence,
    Finding,
    FindingCategory,
    ScanResult,
    ScanSummary,
    Severity,
    normalize_repo_path,
)
from caulk.redaction import sanitize_evidence
from caulk.rules.advisories import OSVAdvisoryProvider
from caulk.rules.base import Rule, ScanContext
from caulk.rules.dependencies import DependencyVulnerabilityScanner
from caulk.rules.registry import registry

_INLINE_IGNORE_RE = re.compile(r"(?:^|\s)#\s*caulk:\s*ignore\s+([A-Za-z0-9_,\s]+)", re.IGNORECASE)
_COMMENT_IGNORE_RE = re.compile(r"^#\s*caulk:\s*ignore\s+([A-Za-z0-9_,\s]+)", re.IGNORECASE)


_TEST_FIXTURE_DIRS = frozenset(
    {
        "test",
        "tests",
        "testing",
        "unittest",
        "unittests",
        "__tests__",
        "spec",
        "specs",
        "fixture",
        "fixtures",
        "testdata",
        "test_data",
        "test_project",
        "test_projects",
        "__mocks__",
        "__fixtures__",
        "e2e",
        "loadtests",
        "visual-tests",
    }
)
_TEST_FIXTURE_FILES = frozenset({"tests.py", "test.py", "testing.py", "conftest.py"})
_MIGRATION_DIRS = frozenset({"migrations", "alembic"})
_CFG001_DEV_DIRS = frozenset(
    {"example", "examples", "example_app", "sample", "samples", "demo", "demos"}
)
_CFG001_DEV_FILES = frozenset({"development.py", "dev.py", "local.py"})
_K8S_DIRS = frozenset({"k8s", "kubernetes", "helm", "charts"})

_NON_PROD_SECRET_RULE_IDS = frozenset({"SEC001", "SEC006", "SEC007", "SEC008"})
_NON_PROD_SECRET_DIRS = frozenset(
    {
        "test",
        "tests",
        "testing",
        "unittest",
        "unittests",
        "__tests__",
        "spec",
        "specs",
        "fixture",
        "fixtures",
        "__mocks__",
        "__fixtures__",
        "e2e",
        "loadtests",
        "visual-tests",
        "testdata",
        "test_data",
        "test_project",
        "test_projects",
        "example",
        "examples",
        "sample",
        "samples",
        "doc",
        "docs",
        "documentation",
        ".github",
        ".gitlab",
        ".circleci",
        ".ci",
        ".devcontainer",
    }
)
_NON_PROD_ENV_NAMES = frozenset(
    {
        ".env.dev",
        ".env.example",
        ".env.sample",
        ".env.template",
        ".env.test",
    }
)
_OVERSIZED_NOTICE_EXTS = frozenset(
    {
        ".json",
        ".geojson",
        ".topojson",
        ".jsonl",
        ".ndjson",
        ".sql",
        ".csv",
        ".xml",
        ".po",
        ".svg",
        ".lock",
        ".map",
    }
)
_VENDORED_DIRS = frozenset({"vendor", "vendors", "third_party"})
_MINIFIED_SUFFIXES = (".min.js", ".bundle.js")
_DOCS_DIRS = frozenset({"doc", "docs"})


def _is_vendored_or_minified_path(rel_path: str) -> bool:
    """Return True if rel_path is inside a vendored directory or is a minified/bundled JS asset."""
    parts = [p.lower() for p in Path(rel_path).parts]
    if not parts:
        return False
    dirs, name = parts[:-1], parts[-1]
    return any(d in _VENDORED_DIRS for d in dirs) or name.endswith(_MINIFIED_SUFFIXES)


def _is_oversized_notice_path(rel_path: str) -> bool:
    """Return True if an oversized file should be recorded as a notice instead of incomplete."""
    if _is_test_fixture_path(rel_path) or _is_vendored_or_minified_path(rel_path):
        return True
    parts = [p.lower() for p in Path(rel_path).parts]
    if "node_modules" in parts[:-1]:
        return True
    name = parts[-1] if parts else ""
    if name.endswith(".min.css"):
        return True
    return Path(rel_path).suffix.lower() in _OVERSIZED_NOTICE_EXTS


def _is_test_fixture_path(rel_path: str) -> bool:
    """Return True if rel_path resides in a test or fixture path."""
    parts = [p.lower() for p in Path(rel_path).parts]
    if not parts:
        return False
    name = parts[-1]
    if name in _TEST_FIXTURE_FILES:
        return True
    if ".test." in name or ".spec." in name or "_test." in name or "_tests." in name:
        return True
    return any(
        part in _TEST_FIXTURE_DIRS
        or part.startswith(("test_", "tests_"))
        or part.endswith(("_test.py", "_tests.py"))
        for part in parts
    )


def is_non_production_secret_path(rel_path: str) -> bool:
    """Return True if rel_path is in a test, fixture, example, sample, docs, CI, compose, or dev/example env path."""
    parts = [p.lower() for p in Path(rel_path).parts]
    if not parts:
        return False
    dirs, name = parts[:-1], parts[-1]

    if any(part in _NON_PROD_SECRET_DIRS for part in parts):
        return True
    if "ci" in dirs or any(d.startswith("tests_") for d in dirs):
        return True

    # Test / fixture / example / sample filename conventions
    if name in {"tests.py", "test.py", "testing.py", "conftest.py"}:
        return True
    if name.startswith(("test_", "test-")) or name.endswith(
        (
            "_testing.py",
            ".tavern.yml",
            ".tavern.yaml",
        )
    ):
        return True
    if ".test." in name or ".spec." in name or "_test." in name or "_tests." in name:
        return True
    if ".example." in name or ".sample." in name or "_example." in name or "_sample." in name:
        return True

    # Documentation files
    if name.endswith((".md", ".rst", ".mdx")):
        return True

    # CI and compose files
    if name == ".gitlab-ci.yml" or name.endswith(
        ("-ci.ini", "-ci.yml", "-ci.yaml", ".ci.yml", ".ci.yaml")
    ):
        return True
    if name.startswith(("docker-compose", "compose.")) or ".compose." in name:
        return True

    if (
        any(d in _K8S_DIRS for d in dirs)
        or ("configmap" in name and name.endswith((".yaml", ".yml")))
    ) and any(d in _CFG001_DEV_DIRS for d in dirs):
        return True

    # Non-production .env files (.env.dev, .env.example, etc.)
    return (
        name in _NON_PROD_ENV_NAMES
        or name.startswith(".env.dev.")
        or name.startswith(".env.example.")
    )


def adjust_finding_severity_and_confidence(finding: Finding) -> tuple[Severity, Confidence]:
    """Centralized path-based severity and confidence calibration."""
    adj_severity = finding.severity
    adj_confidence = finding.confidence
    parts = [p.lower() for p in Path(finding.file_path).parts]
    dirs = parts[:-1] if parts else []
    name = parts[-1] if parts else ""

    if _is_test_fixture_path(finding.file_path):
        adj_confidence = Confidence.LOW
        if finding.category == FindingCategory.CONFIGURATION and adj_severity > Severity.LOW:
            adj_severity = Severity.LOW
        if (
            finding.rule_id in {"SAST001", "SAST002", "SAST003", "SAST004"}
            and adj_severity > Severity.LOW
        ):
            adj_severity = Severity.LOW
        if (
            finding.rule_id in {"SEC002", "SEC003", "SEC005", "SEC009"}
            and adj_severity > Severity.MEDIUM
        ):
            adj_severity = Severity.MEDIUM

    if finding.rule_id in {"SEC002", "SEC003", "SEC005", "SEC009"} and any(
        d in _DOCS_DIRS for d in dirs
    ):
        adj_confidence = Confidence.LOW
        if adj_severity > Severity.MEDIUM:
            adj_severity = Severity.MEDIUM

    if finding.rule_id == "SEC001" and _is_vendored_or_minified_path(finding.file_path):
        adj_confidence = Confidence.LOW
        if adj_severity > Severity.LOW:
            adj_severity = Severity.LOW

    if (
        finding.rule_id == "SAST003"
        and finding.severity == Severity.MEDIUM
        and any(d in {"lib", "libs"} for d in dirs)
    ):
        adj_confidence = Confidence.LOW
        adj_severity = Severity.LOW

    is_migration_path = any(d in _MIGRATION_DIRS for d in dirs) or any(
        dirs[i] in _MIGRATION_DIRS and dirs[i + 1] == "versions" for i in range(len(dirs) - 1)
    )
    if finding.rule_id == "SAST001" and is_migration_path:
        adj_confidence = Confidence.LOW
        if adj_severity > Severity.LOW:
            adj_severity = Severity.LOW

    if finding.rule_id == "CFG001" and (
        any(d in _CFG001_DEV_DIRS for d in dirs) or name in _CFG001_DEV_FILES
    ):
        adj_confidence = Confidence.LOW
        if adj_severity > Severity.LOW:
            adj_severity = Severity.LOW

    if finding.rule_id in _NON_PROD_SECRET_RULE_IDS and (
        is_non_production_secret_path(finding.file_path)
        or (finding.rule_id == "SEC001" and "local_data" in dirs)
    ):
        adj_confidence = Confidence.LOW
        if adj_severity > Severity.LOW:
            adj_severity = Severity.LOW

    return adj_severity, adj_confidence


def _extract_ignored_ids(match: re.Match[str]) -> set[str]:
    raw_ids = match.group(1).split("-")[0].split("#")[0]
    return {tok.strip().upper() for tok in raw_ids.replace(",", " ").split() if tok.strip()}


_HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def _collect_pr_added_lines(target_path: Path, base_ref: str) -> dict[str, set[int]] | None:
    """Return a map of normalized relative path -> added line numbers since base_ref.

    Uses ``git diff --name-only -z`` and per-file ``git diff --no-ext-diff --no-textconv``
    so non-ASCII filenames, spaces, and added ``++ `` lines are handled safely.
    Returns None if base_ref cannot be resolved or diffed (fail-closed signal).
    """
    candidates = [base_ref] if base_ref.startswith("origin/") else [f"origin/{base_ref}", base_ref]
    resolved_ref: str | None = None
    for ref in candidates:
        try:
            check = run_git(target_path, ["rev-parse", "--verify", ref], timeout=5)
        except OSError:
            return None
        if check.returncode == 0:
            resolved_ref = ref
            break
    if resolved_ref is None:
        return None

    chosen_range: str | None = None
    names_res = None
    for rev_range in (f"{resolved_ref}...HEAD", f"{resolved_ref}..HEAD"):
        try:
            res = run_git(
                target_path,
                ["diff", "--name-only", "-z", "--relative", "--no-renames", rev_range],
                timeout=15,
            )
        except OSError:
            return None
        if res.returncode == 0:
            chosen_range = rev_range
            names_res = res
            break
    if chosen_range is None or names_res is None:
        return None

    changed_files = [p for p in names_res.stdout.split("\x00") if p]
    added_lines: dict[str, set[int]] = {}
    for rel_file in changed_files:
        try:
            diff_res = run_git(
                target_path,
                [
                    "diff",
                    "-U0",
                    "--no-ext-diff",
                    "--no-textconv",
                    "--relative",
                    "--no-renames",
                    chosen_range,
                    "--",
                    rel_file,
                ],
                timeout=15,
            )
        except OSError:
            return None
        if diff_res.returncode != 0:
            return None

        norm_file = rel_file.replace("\\", "/")
        for raw_line in diff_res.stdout.splitlines():
            hunk_match = _HUNK_HEADER_RE.match(raw_line)
            if hunk_match:
                start = int(hunk_match.group(1))
                count = int(hunk_match.group(2)) if hunk_match.group(2) is not None else 1
                if count > 0:
                    added_lines.setdefault(norm_file, set()).update(range(start, start + count))
    return added_lines


def _find_inline_suppression_line(
    finding: Finding,
    context: ScanContext,
    python_comments_cache: dict[Path, dict[int, list[str]]],
) -> int | None:
    """Return the 1-based line number suppressing a finding, or None if not suppressed."""
    if finding.line_number is None or finding.line_number < 1:
        return None
    target_file = next(
        (f for f in context.inventory.files if f.rel_path == finding.file_path), None
    )
    if target_file is None:
        return None

    if target_file.rel_path.lower().endswith(".py"):
        if target_file.path not in python_comments_cache:
            comments_by_line: dict[int, list[str]] = {}
            text = context.read_text(target_file)
            try:
                for tok in tokenize.generate_tokens(io.StringIO(text).readline):
                    if tok.type == tokenize.COMMENT:
                        comments_by_line.setdefault(tok.start[0], []).append(tok.string)
            except (tokenize.TokenError, IndentationError):
                comments_by_line = {}
            python_comments_cache[target_file.path] = comments_by_line

        for comment in python_comments_cache[target_file.path].get(finding.line_number, []):
            match = _COMMENT_IGNORE_RE.match(comment.strip())
            if match:
                ignored_ids = _extract_ignored_ids(match)
                if finding.rule_id.upper() in ignored_ids or "ALL" in ignored_ids:
                    return finding.line_number
        return None

    lines = context.get_lines(target_file)
    if finding.line_number > len(lines):
        return None
    line_text = lines[finding.line_number - 1]
    match = _INLINE_IGNORE_RE.search(line_text)
    if not match:
        return None
    ignored_ids = _extract_ignored_ids(match)
    if finding.rule_id.upper() in ignored_ids or "ALL" in ignored_ids:
        return finding.line_number
    return None


def _is_inline_suppressed(
    finding: Finding,
    context: ScanContext,
    python_comments_cache: dict[Path, dict[int, list[str]]],
) -> bool:
    """Check if a finding is explicitly suppressed via `# caulk: ignore <RULE_ID>`."""
    return _find_inline_suppression_line(finding, context, python_comments_cache) is not None


class CaulkScanner:
    """Deterministic security scanner."""

    def __init__(
        self,
        config: CaulkConfig | None = None,
        categories: Iterable[FindingCategory] | None = None,
        check_vulns: bool | None = None,
        pr_base_ref: str | None = None,
        no_inline_suppressions: bool = False,
        baseline: BaselineFile | None = None,
    ) -> None:
        self.config = config or CaulkConfig()
        if check_vulns is not None:
            self.config.enable_advisories = check_vulns
        self.categories = categories
        self.pr_base_ref = pr_base_ref
        self.no_inline_suppressions = no_inline_suppressions
        self.baseline = baseline

    def scan(
        self,
        target_path: Path | str,
        *,
        scope_mode: str = "full",
        scope_paths: Sequence[str] | None = None,
        scope_base_ref: str | None = None,
    ) -> ScanResult:
        """Execute a deterministic scan on the target path (full or scoped)."""
        start_time = time.perf_counter()
        errors: list[str] = []
        checks_not_performed: list[str] = []
        not_checked_records: list[dict[str, object]] = []
        is_scoped = scope_mode != "full"
        in_memory_texts: dict[Path, str] = {}
        effective_scope_paths: list[str] = []

        # 1. Discover project files and ecosystems
        if scope_mode == "full":
            inventory = discover_project(target_path, config=self.config)
        elif scope_mode == "files":
            req_paths = list(scope_paths or ())
            inventory = discover_scoped_files(target_path, req_paths, config=self.config)
            effective_scope_paths = sorted(
                {normalize_repo_path(f.rel_path) for f in inventory.files}
                | {normalize_repo_path(s.rel_path) for s in inventory.skipped}
            )
        elif scope_mode in ("staged", "since"):
            inventory, raw_bytes_map, effective_scope_paths = discover_git_scoped(
                target_path,
                mode=scope_mode,
                base_ref=scope_base_ref,
                config=self.config,
            )
            for p, raw_b in raw_bytes_map.items():
                if raw_b.startswith(b"\xef\xbb\xbf"):
                    raw_b = raw_b[3:]
                in_memory_texts[p] = raw_b.decode("utf-8", errors="replace")
        else:
            raise ValueError(f"Unsupported scope_mode: {scope_mode}")

        default_excludes_set = set(DEFAULT_EXCLUDED_PATTERNS)
        user_excludes = [p for p in self.config.exclude_patterns if p not in default_excludes_set]

        def _matches_any(rel_str: str, patterns: list[str]) -> bool:
            norm = rel_str.replace("\\", "/")
            parts = norm.split("/")
            name = parts[-1] if parts else norm
            return any(
                fnmatch.fnmatch(norm, pat) or fnmatch.fnmatch(name, pat) or pat in parts
                for pat in patterns
            )

        # Record coverage gaps from skipped oversized or unreadable files
        incomplete_prefixes = (
            "file_too_large_",
            "unreadable_file_",
            "read_error_",
            "path_resolution_error",
            "symlink_outside_root",
            "unresolvable_symlink",
            "symlink_escape",
            "exceeded_max_depth_",
        )
        for skip in inventory.skipped:
            norm_rel = skip.rel_path.replace("\\", "/")
            if skip.reason == "binary_file":
                not_checked_records.append(
                    {
                        "category": "unsupported_type",
                        "reason": "binary_file",
                        "affects_scope_completeness": False,
                        "path": norm_rel,
                    }
                )
            elif skip.reason in ("excluded_directory", "excluded_file"):
                # Built-in defaults are omitted from excluded_by_config; user-configured exclusions are recorded.
                if (
                    user_excludes
                    and _matches_any(norm_rel, user_excludes)
                    and not _matches_any(norm_rel, list(default_excludes_set))
                ):
                    not_checked_records.append(
                        {
                            "category": "excluded_by_config",
                            "reason": skip.reason,
                            "affects_scope_completeness": False,
                            "path": norm_rel,
                        }
                    )
            elif skip.reason == "dangling_symlink":
                checks_not_performed.append(
                    f"Skipped dangling symlink {skip.rel_path}: target does not exist"
                )
                not_checked_records.append(
                    {
                        "category": "check_not_run",
                        "reason": "dangling_symlink",
                        "affects_scope_completeness": False,
                        "path": norm_rel,
                    }
                )
            elif skip.reason == "internal_dir_symlink":
                checks_not_performed.append(
                    f"Skipped internal directory symlink {skip.rel_path}: internal_dir_symlink"
                )
                not_checked_records.append(
                    {
                        "category": "check_not_run",
                        "reason": "internal_dir_symlink",
                        "affects_scope_completeness": False,
                        "path": norm_rel,
                    }
                )
            elif skip.reason == "submodule_skipped":
                checks_not_performed.append(
                    f"Skipped git submodule {skip.rel_path}: submodule_skipped"
                )
                not_checked_records.append(
                    {
                        "category": "check_not_run",
                        "reason": "submodule_skipped",
                        "affects_scope_completeness": False,
                        "path": norm_rel,
                    }
                )
            elif skip.reason.startswith(incomplete_prefixes):
                if skip.reason.startswith("file_too_large_") and (
                    _is_oversized_notice_path(norm_rel)
                    or (
                        self.config.skip_oversized_patterns
                        and any(
                            fnmatch.fnmatch(norm_rel, pat)
                            or fnmatch.fnmatch(Path(norm_rel).name, pat)
                            for pat in self.config.skip_oversized_patterns
                        )
                    )
                ):
                    checks_not_performed.append(
                        f"Skipped oversized data/vendored/non-production file ({skip.rel_path}): {skip.reason}"
                    )
                    not_checked_records.append(
                        {
                            "category": "size_limit",
                            "reason": skip.reason,
                            "affects_scope_completeness": False,
                            "path": norm_rel,
                        }
                    )
                else:
                    errors.append(f"Skipped {skip.rel_path}: {skip.reason}")
                    nc_cat = (
                        "size_limit"
                        if skip.reason.startswith("file_too_large_")
                        else "check_not_run"
                    )
                    not_checked_records.append(
                        {
                            "category": nc_cat,
                            "reason": skip.reason,
                            "affects_scope_completeness": True,
                            "path": norm_rel,
                        }
                    )

        if self.config.disabled_rules:
            not_checked_records.append(
                {
                    "category": "excluded_by_config",
                    "reason": "disabled_rules",
                    "affects_scope_completeness": False,
                    "path": ".",
                }
            )

        # 2. Prepare scan context
        context = ScanContext(
            inventory=inventory,
            config=self.config,
            in_memory_texts=in_memory_texts,
        )

        # 3. Filter applicable rules
        active_rules = registry.filter_rules(
            categories=self.categories,
            disabled_ids=self.config.disabled_rules,
            ecosystems=inventory.ecosystems,
        )

        raw_findings: list[Finding] = []
        errored_file_paths: set[str] = set()
        has_global_error = False

        # 4. Run rules safely (file-by-file for file-level rules to preserve cache locality)
        file_rules: list[Rule] = []
        project_rules: list[Rule] = []
        for rule in active_rules:
            if getattr(rule.scan_project, "__func__", None) is Rule.scan_project:
                file_rules.append(rule)
            else:
                project_rules.append(rule)

        precomputed_source_texts: dict[str, str] = {}
        precomputed_py_asts: dict[str, ast.AST] = {}
        for file in inventory.files:
            before_count = len(raw_findings)
            for rule in file_rules:
                if rule.applies_to_file(file):
                    try:
                        raw_findings.extend(rule.scan_file(file, context))
                    except Exception as err:
                        errored_file_paths.add(normalize_repo_path(file.rel_path))
                        context.record_diagnostic(
                            f"Rule {rule.rule_id} failed on {file.rel_path}: {type(err).__name__}"
                        )
            if len(raw_findings) > before_count:
                norm_p = normalize_repo_path(file.rel_path)
                if file.path in context._file_cache:
                    precomputed_source_texts[norm_p] = context._file_cache[file.path]
                if file.path in context._ast_cache:
                    cached_ast = context._ast_cache[file.path]
                    if cached_ast is not None:
                        precomputed_py_asts[norm_p] = cached_ast

        for rule in project_rules:
            try:
                rule_findings = rule.scan_project(context)
                raw_findings.extend(rule_findings)
            except Exception as err:
                has_global_error = True
                errors.append(f"Rule {rule.rule_id} encountered an error: {err}")
                not_checked_records.append(
                    {
                        "category": "check_not_run",
                        "reason": "rule_error",
                        "affects_scope_completeness": True,
                        "path": ".",
                    }
                )

        # 5. Optional advisory dependency scan
        if self.config.enable_advisories:
            dep_scanner = DependencyVulnerabilityScanner(provider=OSVAdvisoryProvider())
            dep_findings, dep_errors = dep_scanner.run(context)
            raw_findings.extend(dep_findings)
            if dep_errors:
                has_global_error = True
                not_checked_records.append(
                    {
                        "category": "check_not_run",
                        "reason": "advisory_error",
                        "affects_scope_completeness": True,
                        "path": ".",
                    }
                )
            errors.extend(dep_errors)
        else:
            checks_not_performed.append(
                "External dependency vulnerability advisories were skipped (offline mode). "
                "Enable with --check-vulns."
            )
            not_checked_records.append(
                {
                    "category": "check_not_run",
                    "reason": "offline_advisories_skipped",
                    "affects_scope_completeness": False,
                    "path": ".",
                }
            )

        # 6. Aggregate per-file diagnostics recorded by ScanContext
        for diag in context.diagnostics:
            if diag.startswith(
                ("Sibling lockfile unreadable for ", "Sibling manifest unreadable for ")
            ):
                sib_rel = diag.split(" for ", 1)[1].split(": ", 1)[0]
                if diag not in errors:
                    errors.append(diag)
                not_checked_records.append(
                    {
                        "category": "check_not_run",
                        "reason": "unreadable_sibling_file",
                        "affects_scope_completeness": True,
                        "path": normalize_repo_path(sib_rel),
                    }
                )
                continue
            if diag.startswith("Skipped Jinja-templated Python file "):
                j_rel = diag[len("Skipped Jinja-templated Python file ") :].split(": ", 1)[0]
                if diag not in checks_not_performed:
                    checks_not_performed.append(diag)
                not_checked_records.append(
                    {
                        "category": "parse_failure",
                        "reason": "jinja_template",
                        "affects_scope_completeness": False,
                        "path": j_rel,
                    }
                )
                continue
            if diag.startswith("AST parsing failed for "):
                ast_rel = diag[len("AST parsing failed for ") :].split(": ", 1)[0]
                if _is_test_fixture_path(ast_rel):
                    if diag not in checks_not_performed:
                        checks_not_performed.append(diag)
                    not_checked_records.append(
                        {
                            "category": "parse_failure",
                            "reason": "ast_parse_error_non_prod",
                            "affects_scope_completeness": False,
                            "path": ast_rel,
                        }
                    )
                    continue
                not_checked_records.append(
                    {
                        "category": "parse_failure",
                        "reason": "ast_parse_error",
                        "affects_scope_completeness": True,
                        "path": ast_rel,
                    }
                )
            elif diag not in errors:
                not_checked_records.append(
                    {
                        "category": "check_not_run",
                        "reason": "rule_error",
                        "affects_scope_completeness": True,
                        "path": ".",
                    }
                )
            if diag not in errors:
                errors.append(diag)

        # 7. Filter inline-suppressed findings before releasing caches
        python_comments_cache: dict[Path, dict[int, list[str]]] = {}
        pr_added_lines: dict[str, set[int]] | None = None
        disallow_all_suppressions = self.no_inline_suppressions
        if not disallow_all_suppressions and self.pr_base_ref is not None:
            pr_added_lines = _collect_pr_added_lines(Path(target_path).resolve(), self.pr_base_ref)
            if pr_added_lines is None:
                disallow_all_suppressions = True

        active_raw_findings: list[Finding] = []
        inline_suppressions = 0
        for f in raw_findings:
            supp_line = _find_inline_suppression_line(f, context, python_comments_cache)
            if supp_line is not None:
                if disallow_all_suppressions or (
                    pr_added_lines is not None
                    and supp_line in pr_added_lines.get(f.file_path.replace("\\", "/"), ())
                ):
                    active_raw_findings.append(f)
                else:
                    inline_suppressions += 1
            else:
                active_raw_findings.append(f)
        active_paths = {normalize_repo_path(f.file_path) for f in active_raw_findings}
        precomputed_source_texts = {
            p: t for p, t in precomputed_source_texts.items() if p in active_paths
        }
        precomputed_py_asts = {
            p: tree for p, tree in precomputed_py_asts.items() if p in active_paths
        }
        context.clear_caches()

        if not is_scoped and len(inventory.files) == 0:
            errors.append(
                "No files were scanned (all files excluded or target directory has no scannable files)."
            )
            not_checked_records.append(
                {
                    "category": "check_not_run",
                    "reason": "no_scannable_files",
                    "affects_scope_completeness": True,
                    "path": ".",
                }
            )

        # 8. Sanitize and redact all evidence
        sanitized_findings: list[Finding] = []
        downgraded_fingerprints: set[str] = set()
        for f in active_raw_findings:
            cleaned_evidence = sanitize_evidence(f.evidence)
            adj_severity, adj_confidence = adjust_finding_severity_and_confidence(f)
            if adj_severity < f.severity:
                downgraded_fingerprints.add(f.fingerprint)
            # Recreate with cleaned evidence to ensure no leaks
            cleaned_finding = Finding(
                rule_id=f.rule_id,
                title=f.title,
                description=f.description,
                severity=adj_severity,
                confidence=adj_confidence,
                category=f.category,
                file_path=f.file_path,
                line_number=f.line_number,
                evidence=cleaned_evidence,
                impact=f.impact,
                remediation=f.remediation,
                references=f.references,
                fingerprint=f.fingerprint,
                detected_by=f.detected_by,
                status=f.status,
                column=f.column,
                content=f.content,
            )
            sanitized_findings.append(cleaned_finding)

        # 7. Deduplicate findings by fingerprint
        unique_findings: dict[str, Finding] = {}
        for finding in sanitized_findings:
            if finding.fingerprint not in unique_findings:
                unique_findings[finding.fingerprint] = finding

        # 8. Sort findings deterministically
        # Sort key: (-severity.rank, category.value, file_path, line_number or 0, rule_id)
        sorted_findings = sorted(
            unique_findings.values(),
            key=lambda x: (
                -x.severity.rank,
                x.category.value,
                x.file_path,
                x.line_number if x.line_number is not None else 0,
                x.rule_id,
            ),
        )

        # 8b. Apply baseline if configured
        is_complete = not bool(errors)
        scanned_paths = {normalize_repo_path(f.rel_path) for f in inventory.files}
        skipped_paths = {normalize_repo_path(s.rel_path) for s in inventory.skipped}
        unverified_paths = skipped_paths | errored_file_paths

        baselined_count = 0
        baseline_fixed: list[dict[str, str]] = []
        baseline_unverified: list[dict[str, str]] = []
        if self.baseline is not None:
            outcome = apply_baseline(sorted_findings, self.baseline)
            sorted_findings = outcome.active_findings
            baselined_count = outcome.baselined_count
            for entry in outcome.fixed_entries:
                entry_dict = {
                    "fingerprint": entry.fingerprint,
                    "rule_id": entry.rule_id,
                    "path": entry.path,
                    "severity": entry.severity.value,
                }
                entry_norm = normalize_repo_path(entry.path)
                if is_scoped and entry_norm not in scanned_paths:
                    baseline_unverified.append(
                        {**entry_dict, "status": "not verified (out of scope)"}
                    )
                elif not is_complete and (
                    has_global_error
                    or entry_norm in unverified_paths
                    or entry_norm not in scanned_paths
                ):
                    baseline_unverified.append(
                        {**entry_dict, "status": "not verified (scan incomplete)"}
                    )
                else:
                    baseline_fixed.append(entry_dict)
        baseline_fixed_count = len(baseline_fixed)
        baseline_unverified_count = len(baseline_unverified)

        duration = time.perf_counter() - start_time

        # 9. Build summary
        sev_counts = {
            Severity.CRITICAL.value: 0,
            Severity.HIGH.value: 0,
            Severity.MEDIUM.value: 0,
            Severity.LOW.value: 0,
            Severity.INFO.value: 0,
        }
        downgraded_by_path: dict[str, int] = {}
        for f in sorted_findings:
            sev_counts[f.severity.value] += 1
            if f.fingerprint in downgraded_fingerprints:
                downgraded_by_path[f.rule_id] = downgraded_by_path.get(f.rule_id, 0) + 1

        summary = ScanSummary(
            targets_scanned=1,
            files_scanned=len(inventory.files),
            files_skipped=len(inventory.skipped),
            duration_seconds=round(duration, 3),
            total_findings=len(sorted_findings),
            severity_counts=sev_counts,
            ecosystems_detected=sorted(inventory.ecosystems),
            checks_not_performed=checks_not_performed,
            active_excludes=list(self.config.exclude_patterns),
            disabled_rules=sorted(self.config.disabled_rules),
            inline_suppressions=inline_suppressions,
            downgraded_by_path=dict(sorted(downgraded_by_path.items())),
            baselined_count=baselined_count,
            baseline_fixed_count=baseline_fixed_count,
            baseline_fixed=baseline_fixed,
            baseline_unverified_count=baseline_unverified_count,
            baseline_unverified=baseline_unverified,
            is_complete=is_complete,
            allow_incomplete=self.config.allow_incomplete,
        )

        return ScanResult(
            caulk_version=__version__,
            target_path=str(inventory.root_path),
            findings=sorted_findings,
            summary=summary,
            errors=errors,
            not_checked_records=not_checked_records,
            _precomputed_source_texts=precomputed_source_texts,
            _precomputed_py_asts=precomputed_py_asts,
            _scope_mode=scope_mode,
            _scope_paths=effective_scope_paths,
            _scope_base_ref=scope_base_ref,
            _files_inspected=len(inventory.files),
        )
