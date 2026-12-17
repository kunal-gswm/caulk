"""Core scan orchestrator for Caulk.

Executes deterministic discovery, rule evaluation, deduplication, redaction,
and report generation.
"""

from __future__ import annotations

import io
import re
import time
import tokenize
from collections.abc import Iterable
from pathlib import Path

from caulk import __version__
from caulk.config import CaulkConfig
from caulk.discovery import discover_project
from caulk.models import Confidence, Finding, FindingCategory, ScanResult, ScanSummary, Severity
from caulk.redaction import sanitize_evidence
from caulk.rules.advisories import OSVAdvisoryProvider
from caulk.rules.base import ScanContext
from caulk.rules.dependencies import DependencyVulnerabilityScanner
from caulk.rules.registry import registry

_INLINE_IGNORE_RE = re.compile(r"(?:^|\s)#\s*caulk:\s*ignore\s+([A-Za-z0-9_,\s]+)", re.IGNORECASE)
_COMMENT_IGNORE_RE = re.compile(r"^#\s*caulk:\s*ignore\s+([A-Za-z0-9_,\s]+)", re.IGNORECASE)


_TEST_FIXTURE_DIRS = frozenset(
    {"test", "tests", "testing", "__tests__", "spec", "specs", "fixture", "fixtures"}
)


def _is_test_fixture_path(rel_path: str) -> bool:
    """Return True if rel_path resides in a test or fixture path."""
    parts = [p.lower() for p in Path(rel_path).parts]
    return any(
        part in _TEST_FIXTURE_DIRS
        or part.startswith("test_")
        or part.endswith(("_test.py", "_tests.py"))
        for part in parts
    )


def _extract_ignored_ids(match: re.Match[str]) -> set[str]:
    raw_ids = match.group(1).split("-")[0].split("#")[0]
    return {tok.strip().upper() for tok in raw_ids.replace(",", " ").split() if tok.strip()}


def _is_inline_suppressed(
    finding: Finding,
    context: ScanContext,
    python_comments_cache: dict[Path, dict[int, list[str]]],
) -> bool:
    """Check if a finding is explicitly suppressed via `# caulk: ignore <RULE_ID>`."""
    if finding.line_number is None or finding.line_number < 1:
        return False
    target_file = next(
        (f for f in context.inventory.files if f.rel_path == finding.file_path), None
    )
    if target_file is None:
        return False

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
                    return True
        return False

    lines = context.get_lines(target_file)
    if finding.line_number > len(lines):
        return False
    line_text = lines[finding.line_number - 1]
    match = _INLINE_IGNORE_RE.search(line_text)
    if not match:
        return False
    ignored_ids = _extract_ignored_ids(match)
    return finding.rule_id.upper() in ignored_ids or "ALL" in ignored_ids


class CaulkScanner:
    """Deterministic security scanner."""

    def __init__(
        self,
        config: CaulkConfig | None = None,
        categories: Iterable[FindingCategory] | None = None,
        check_vulns: bool | None = None,
    ) -> None:
        self.config = config or CaulkConfig()
        if check_vulns is not None:
            self.config.enable_advisories = check_vulns
        self.categories = categories

    def scan(self, target_path: Path | str) -> ScanResult:
        """Execute a full deterministic scan on the target path."""
        start_time = time.perf_counter()
        errors: list[str] = []
        checks_not_performed: list[str] = []

        # 1. Discover project files and ecosystems
        inventory = discover_project(target_path, config=self.config)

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
            if skip.reason.startswith(incomplete_prefixes):
                errors.append(f"Skipped {skip.rel_path}: {skip.reason}")

        # 2. Prepare scan context
        context = ScanContext(inventory=inventory, config=self.config)

        # 3. Filter applicable rules
        active_rules = registry.filter_rules(
            categories=self.categories,
            disabled_ids=self.config.disabled_rules,
            ecosystems=inventory.ecosystems,
        )

        raw_findings: list[Finding] = []

        # 4. Run rules safely
        for rule in active_rules:
            try:
                rule_findings = rule.scan_project(context)
                raw_findings.extend(rule_findings)
            except Exception as err:
                errors.append(f"Rule {rule.rule_id} encountered an error: {err}")

        # 5. Optional advisory dependency scan
        if self.config.enable_advisories:
            dep_scanner = DependencyVulnerabilityScanner(provider=OSVAdvisoryProvider())
            dep_findings, dep_errors = dep_scanner.run(context)
            raw_findings.extend(dep_findings)
            errors.extend(dep_errors)
        else:
            checks_not_performed.append(
                "External dependency vulnerability advisories were skipped (offline mode). "
                "Enable with --check-vulns."
            )

        # 6. Aggregate per-file diagnostics recorded by ScanContext
        for diag in context.diagnostics:
            if diag not in errors:
                errors.append(diag)

        # 7. Filter inline-suppressed findings before releasing caches
        python_comments_cache: dict[Path, dict[int, list[str]]] = {}
        active_raw_findings: list[Finding] = []
        inline_suppressions = 0
        for f in raw_findings:
            if _is_inline_suppressed(f, context, python_comments_cache):
                inline_suppressions += 1
            else:
                active_raw_findings.append(f)
        context.clear_caches()

        if len(inventory.files) == 0:
            errors.append(
                "No files were scanned (all files excluded or target directory has no scannable files)."
            )

        # 8. Sanitize and redact all evidence
        sanitized_findings: list[Finding] = []
        for f in active_raw_findings:
            cleaned_evidence = sanitize_evidence(f.evidence)
            adj_severity = f.severity
            adj_confidence = f.confidence
            if _is_test_fixture_path(f.file_path):
                adj_confidence = Confidence.LOW
                if f.category == FindingCategory.CONFIGURATION and f.severity > Severity.LOW:
                    adj_severity = Severity.LOW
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

        duration = time.perf_counter() - start_time

        # 9. Build summary
        sev_counts = {
            Severity.CRITICAL.value: 0,
            Severity.HIGH.value: 0,
            Severity.MEDIUM.value: 0,
            Severity.LOW.value: 0,
            Severity.INFO.value: 0,
        }
        for f in sorted_findings:
            sev_counts[f.severity.value] += 1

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
            is_complete=not bool(errors),
        )

        return ScanResult(
            caulk_version=__version__,
            target_path=str(inventory.root_path),
            findings=sorted_findings,
            summary=summary,
            errors=errors,
        )
