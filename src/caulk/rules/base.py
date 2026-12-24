"""Base interfaces for Caulk security inspection rules.

Every rule is deterministic, self-contained, and provides structured evidence,
impact explanations, and clear remediation guidance.
"""

from __future__ import annotations

import ast
import fnmatch
import sys
from abc import ABC
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import TypeVar

from caulk.config import CaulkConfig
from caulk.discovery import DiscoveredFile, ProjectInventory
from caulk.models import Confidence, Finding, FindingCategory, FindingStatus, Severity

_T = TypeVar("_T")


def _lru_set(cache: dict[Path, _T], key: Path, value: _T, max_size: int) -> None:
    """Insert into a bounded dict cache, evicting oldest entry when full."""
    if isinstance(cache, OrderedDict):
        if key in cache:
            cache.move_to_end(key)
        cache[key] = value
        while len(cache) > max_size:
            cache.popitem(last=False)
    else:
        if len(cache) >= max_size and key not in cache:
            oldest = next(iter(cache))
            del cache[oldest]
        cache[key] = value


@dataclass
class ScanContext:
    """Contextual state and bounded cached file access for a scan execution."""

    inventory: ProjectInventory
    config: CaulkConfig
    max_cache_entries: int = 128
    _file_cache: dict[Path, str] = field(default_factory=OrderedDict)
    _line_cache: dict[Path, list[str]] = field(default_factory=OrderedDict)
    _ast_cache: dict[Path, ast.AST | None] = field(default_factory=OrderedDict)
    _sast_cache: dict[Path, tuple[list[Finding], list[Finding]]] = field(
        default_factory=OrderedDict
    )
    _sast_ext_cache: dict[Path, tuple[list[Finding], list[Finding]]] = field(
        default_factory=OrderedDict
    )
    in_memory_texts: dict[Path, str] = field(default_factory=dict)
    is_history_scan: bool = False
    _repo_git_env_state: tuple[bool, set[str], set[str]] | None = None
    diagnostics: list[str] = field(default_factory=list)

    def clear_caches(self) -> None:
        """Release cached file contents, lines, ASTs, and SAST results."""
        self._file_cache.clear()
        self._line_cache.clear()
        self._ast_cache.clear()
        self._sast_cache.clear()
        self._sast_ext_cache.clear()
        self._repo_git_env_state = None

    def record_diagnostic(self, message: str) -> None:
        """Record an analysis failure or coverage gap without duplicates."""
        if message not in self.diagnostics:
            self.diagnostics.append(message)

    def read_text(self, file: DiscoveredFile) -> str:
        """Safely read text content of a discovered file with caching."""
        if file.path in self.in_memory_texts:
            text = self.in_memory_texts[file.path]
            _lru_set(self._file_cache, file.path, text, self.max_cache_entries)
            return text
        if file.path in self._file_cache:
            return self._file_cache[file.path]

        try:
            # Files are guaranteed to be within max_file_size_bytes and non-binary
            text = file.path.read_text(encoding="utf-8-sig", errors="replace")
        except Exception as err:
            self.record_diagnostic(f"Failed to read {file.rel_path}: {type(err).__name__}")
            text = ""

        _lru_set(self._file_cache, file.path, text, self.max_cache_entries)
        return text

    def get_lines(self, file: DiscoveredFile) -> list[str]:
        """Safely get split lines of a discovered file with caching."""
        if file.path in self._line_cache:
            return self._line_cache[file.path]

        text = self.read_text(file)
        lines = text.splitlines()
        _lru_set(self._line_cache, file.path, lines, self.max_cache_entries)
        return lines

    def get_ast(self, file: DiscoveredFile) -> ast.AST | None:
        """Parse and cache Python AST for a discovered file, or None if invalid."""
        if file.path in self._ast_cache:
            return self._ast_cache[file.path]

        if not file.rel_path.endswith(".py"):
            _lru_set(self._ast_cache, file.path, None, self.max_cache_entries)
            return None

        text = self.read_text(file)
        tree: ast.AST | None = None
        try:
            tree = ast.parse(text, filename=str(file.path))
        except RecursionError:
            self.record_diagnostic(
                f"AST parsing failed for {file.rel_path}: maximum recursion depth exceeded (RecursionError)"
            )
        except SyntaxError as err:
            if "{%" in text or "{{" in text:
                self.record_diagnostic(
                    f"Skipped Jinja-templated Python file {file.rel_path}: "
                    f"syntax error on line {err.lineno or 0} with template markers"
                )
            else:
                py_ver = f"{sys.version_info.major}.{sys.version_info.minor}"
                detail = f" ({err.msg})" if err.msg else ""
                if err.msg == "multiple exception types must be parenthesized":
                    detail = f" ({err.msg}; PEP 758 syntax requires Python 3.14+)"
                self.record_diagnostic(
                    f"AST parsing failed for {file.rel_path}: syntax error on line {err.lineno or 0} "
                    f"under Python {py_ver}{detail}"
                )
        except (ValueError, TypeError) as err:
            self.record_diagnostic(f"AST parsing failed for {file.rel_path}: {type(err).__name__}")

        _lru_set(self._ast_cache, file.path, tree, self.max_cache_entries)
        return tree


class Rule(ABC):
    """Abstract base class for all deterministic security rules."""

    rule_id: str
    title: str
    description: str
    severity: Severity
    confidence: Confidence
    category: FindingCategory
    impact: str
    remediation: str
    references: list[str] = []
    file_patterns: list[str] = []
    supported_ecosystems: list[str] = []

    def applies_to_ecosystem(self, ecosystems: set[str]) -> bool:
        """Check if this rule is relevant given detected project ecosystems."""
        if not self.supported_ecosystems:
            return True
        return bool(set(self.supported_ecosystems) & ecosystems)

    def applies_to_file(self, file: DiscoveredFile) -> bool:
        """Check if this rule applies to a specific discovered file path."""
        # Never scan Caulk's own rule definitions or redaction engine patterns
        norm = file.rel_path.replace("\\", "/")
        if norm.startswith("src/caulk/rules/") or norm == "src/caulk/redaction.py":
            return False

        if not self.file_patterns:
            return True

        filename = Path(file.rel_path).name.lower()
        rel_path = file.rel_path.lower()

        for pattern in self.file_patterns:
            p_lower = pattern.lower()
            if fnmatch.fnmatch(filename, p_lower):
                return True
            if fnmatch.fnmatch(rel_path, p_lower) or fnmatch.fnmatch(rel_path, f"*/{p_lower}"):
                return True

        return False

    def scan_file(self, file: DiscoveredFile, context: ScanContext) -> list[Finding]:
        """Scan a single applicable file.

        Override in file-level rules.
        """
        return []

    def scan_project(self, context: ScanContext) -> list[Finding]:
        """Scan across the entire project inventory.

        Override in project-level or multi-file rules.
        """
        findings: list[Finding] = []
        for file in context.inventory.files:
            if self.applies_to_file(file):
                try:
                    file_findings = self.scan_file(file, context)
                    findings.extend(file_findings)
                except Exception as err:
                    context.record_diagnostic(
                        f"Rule {self.rule_id} failed on {file.rel_path}: {type(err).__name__}"
                    )
                    continue
        return findings

    def create_finding(
        self,
        file_path: str,
        line_number: int | None,
        evidence: str,
        title: str | None = None,
        description: str | None = None,
        severity: Severity | None = None,
        confidence: Confidence | None = None,
        remediation: str | None = None,
        impact: str | None = None,
        status: FindingStatus = FindingStatus.DETECTED,
        column: int = 0,
        content: str = "",
        fingerprint: str = "",
    ) -> Finding:
        """Helper to construct a typed Finding using rule defaults."""
        return Finding(
            rule_id=self.rule_id,
            title=title or self.title,
            description=description or self.description,
            severity=severity or self.severity,
            confidence=confidence or self.confidence,
            category=self.category,
            file_path=file_path,
            line_number=line_number,
            evidence=evidence,
            impact=impact or self.impact,
            remediation=remediation or self.remediation,
            references=list(self.references),
            fingerprint=fingerprint,
            detected_by="caulk-engine",
            status=status,
            column=column,
            content=content,
        )
