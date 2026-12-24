"""Stable, anchored, non-secret finding_id generation (caulk1:<rule_id>:<16-hex>)."""

from __future__ import annotations

import ast
import hashlib
import re
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

from caulk.models import Finding, FindingCategory, normalize_repo_path

_MAX_SOURCE_BYTES = 5 * 1024 * 1024

_ASSIGN_LINE_RE = re.compile(
    r"""^\s*(?:export\s+)?(?:const|let|var|readonly|private|public)?\s*["']?([A-Za-z_][A-Za-z0-9_.-]*)["']?\s*[:=]"""
)
_DOCKER_INST_RE = re.compile(r"^\s*([A-Z]{2,16})\b")
_SCHEME_RE = re.compile(r"([a-z][a-z0-9+.-]*)://", re.IGNORECASE)

_PUBLIC_PROVIDER_PREFIXES: tuple[str, ...] = (
    "github_pat_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "sk-ant-",
    "sk-proj-",
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "rk_test_",
    "pk_live_",
    "pk_test_",
    "sq0atp-",
    "sq0csp-",
    "glpat-",
    "pypi-",
    "npm_",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxr-",
    "xapp-",
    "AKIA",
    "ASIA",
    "ABIA",
    "ACCA",
    "AIza",
    "SG.",
    "hf_",
    "sk-",
)


@dataclass(frozen=True)
class _PyFileIndex:
    """Cached AST helpers for a single Python source file."""

    scopes: tuple[tuple[int, int, str], ...]
    calls_and_exprs: tuple[tuple[int, int, int, int, str], ...]
    var_names_by_line: dict[int, str]


def _build_py_index(text: str) -> _PyFileIndex | None:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return None

    scopes: list[tuple[int, int, str]] = []
    calls_and_exprs: list[tuple[int, int, int, int, str]] = []
    var_names: dict[int, str] = {}

    def _target_name(node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            base = _target_name(node.value)
            return f"{base}.{node.attr}" if base else node.attr
        if isinstance(node, ast.Subscript):
            base = _target_name(node.value)
            return base
        return ""

    def _visit(node: ast.AST, scope_parts: list[str]) -> None:
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            new_parts = [*scope_parts, node.name]
            qual = ".".join(new_parts)
            start = getattr(node, "lineno", 0)
            end = getattr(node, "end_lineno", start) or start
            scopes.append((start, end, qual))
            for child in ast.iter_child_nodes(node):
                _visit(child, new_parts)
            return

        if isinstance(node, ast.Assign) and node.targets:
            name = _target_name(node.targets[0])
            if name and hasattr(node, "lineno") and node.lineno not in var_names:
                var_names[node.lineno] = name
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign)):
            name = _target_name(node.target)
            if name and hasattr(node, "lineno") and node.lineno not in var_names:
                var_names[node.lineno] = name
        elif isinstance(node, ast.keyword) and node.arg:
            ln = getattr(node, "lineno", 0)
            if ln and ln not in var_names:
                var_names[ln] = node.arg

        if isinstance(node, ast.Call) and hasattr(node, "lineno"):
            try:
                norm = " ".join(ast.unparse(node).split())
            except Exception:
                norm = ""
            if norm:
                calls_and_exprs.append(
                    (
                        node.lineno,
                        getattr(node, "col_offset", 0),
                        getattr(node, "end_lineno", node.lineno) or node.lineno,
                        getattr(node, "end_col_offset", 0) or 0,
                        norm,
                    )
                )

        for child in ast.iter_child_nodes(node):
            _visit(child, scope_parts)

    _visit(tree, [])
    return _PyFileIndex(
        scopes=tuple(scopes),
        calls_and_exprs=tuple(calls_and_exprs),
        var_names_by_line=var_names,
    )


def _enclosing_py_anchor(index: _PyFileIndex | None, line_number: int | None) -> str:
    if index is None or line_number is None:
        return "<module>"
    best_span: int | None = None
    best_qual = "<module>"
    for start, end, qual in index.scopes:
        if start <= line_number <= end:
            span = end - start
            if best_span is None or span <= best_span:
                best_span = span
                best_qual = qual
    return best_qual


def _py_expr_hash(
    index: _PyFileIndex | None,
    line_number: int | None,
    column: int,
    fallback_text: str,
) -> str:
    if index is not None and line_number is not None:
        candidates = [item for item in index.calls_and_exprs if item[0] <= line_number <= item[2]]
        if candidates:
            # Prefer exact line+col match, else innermost span on that line.
            exact = [c for c in candidates if c[0] == line_number and c[1] == column]
            chosen = (
                exact[0]
                if exact
                else min(
                    candidates,
                    key=lambda c: (abs(c[0] - line_number), c[2] - c[0], c[1]),
                )
            )
            return _sha256_norm(chosen[4])
    return _sha256_norm(fallback_text)


def _sha256_norm(text: str) -> str:
    normalized = " ".join(text.split())
    return hashlib.sha256(normalized.encode("utf-8", errors="replace")).hexdigest()


def _value_length_bucket(raw: str) -> str:
    n = len(raw)
    if n < 12:
        return "lt12"
    if n < 32:
        return "12_31"
    return "32_plus"


def _token_prefix_class(finding: Finding) -> str:
    sample = finding.content or finding.evidence or ""
    rid = finding.rule_id
    if rid == "SEC001":
        upper = sample.upper()
        for kind in ("RSA", "EC", "OPENSSH", "DSA", "PGP"):
            if f"{kind} PRIVATE KEY" in upper:
                return f"{kind}_PRIVATE_KEY"
        return "PRIVATE_KEY"
    if rid == "SEC002":
        for pfx in ("AKIA", "ASIA", "ABIA", "ACCA"):
            if pfx in sample:
                return pfx
        return "AWS_KEY"
    if rid == "SEC003":
        for pfx in ("github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_"):
            if pfx in sample:
                return pfx
        return "github_token"
    if rid == "SEC004":
        return "AIza"
    if rid == "SEC005":
        if "hooks.slack.com" in sample:
            return "slack_webhook"
        for pfx in ("xoxb-", "xoxp-", "xoxa-", "xoxr-", "xapp-"):
            if pfx in sample:
                return pfx
        return "slack_token"
    if rid == "SEC006":
        m = _SCHEME_RE.search(sample)
        return f"{m.group(1).lower()}://" if m else "db_url"
    if rid == "SEC008":
        return "dotenv_secret"
    if rid == "SEC009":
        for pfx in _PUBLIC_PROVIDER_PREFIXES:
            if pfx in sample:
                return pfx
        return ""
    return ""


def _extract_var_or_key(
    norm_path: str,
    line_number: int | None,
    lines: list[str] | None,
    py_index: _PyFileIndex | None,
) -> str:
    if (
        py_index is not None
        and line_number is not None
        and line_number in py_index.var_names_by_line
    ):
        return py_index.var_names_by_line[line_number]
    if lines is not None and line_number is not None and 1 <= line_number <= len(lines):
        line = lines[line_number - 1]
        m = _ASSIGN_LINE_RE.match(line)
        if m:
            return m.group(1)
    return ""


def _extract_anchor(
    finding: Finding,
    norm_path: str,
    lines: list[str] | None,
    py_index: _PyFileIndex | None,
    var_name: str,
) -> str:
    cat = finding.category
    ln = finding.line_number
    if cat == FindingCategory.SAST:
        return _enclosing_py_anchor(py_index, ln)
    if cat == FindingCategory.SECRET:
        if py_index is not None:
            return _enclosing_py_anchor(py_index, ln)
        if var_name:
            return var_name
        return "<file>"
    if cat == FindingCategory.CONFIGURATION:
        if py_index is not None:
            return _enclosing_py_anchor(py_index, ln)
        if lines is not None and ln is not None and 1 <= ln <= len(lines):
            m = _DOCKER_INST_RE.match(lines[ln - 1])
            if m:
                return m.group(1)
        if var_name:
            return var_name
        return "<file>"
    if cat == FindingCategory.DEPENDENCY:
        name = Path(norm_path).name.lower()
        if name in (
            "package.json",
            "package-lock.json",
            "npm-shrinkwrap.json",
            "yarn.lock",
            "pnpm-lock.yaml",
        ):
            eco = "npm"
        elif name in (
            "requirements.txt",
            "pyproject.toml",
            "poetry.lock",
            "uv.lock",
            "pipfile",
            "pipfile.lock",
        ) or name.startswith("requirements"):
            eco = "pypi"
        else:
            eco = "dependency"
        return f"{eco}:{name}"
    if cat == FindingCategory.WEB:
        parsed = urlparse(norm_path or finding.file_path)
        if parsed.scheme and parsed.netloc:
            return f"{parsed.netloc}{parsed.path or '/'}"
        return norm_path or "<web>"
    if cat == FindingCategory.LOGS:
        return f"{finding.rule_id}:{norm_path or '<log>'}"
    return "<file>"


def _base_identity_tuple(
    finding: Finding,
    norm_path: str,
    lines: list[str] | None,
    py_index: _PyFileIndex | None,
) -> tuple[str, ...]:
    var_name = _extract_var_or_key(norm_path, finding.line_number, lines, py_index)
    anchor = _extract_anchor(finding, norm_path, lines, py_index, var_name)

    if finding.category == FindingCategory.SECRET:
        prefix_class = _token_prefix_class(finding)
        len_bucket = _value_length_bucket(finding.content or finding.evidence or "")
        return (
            finding.rule_id,
            norm_path,
            anchor,
            var_name,
            prefix_class,
            len_bucket,
        )

    fallback = finding.content or finding.evidence or ""
    if finding.category == FindingCategory.SAST:
        expr_hash = _py_expr_hash(py_index, finding.line_number, finding.column, fallback)
    else:
        expr_hash = _sha256_norm(fallback)

    return (
        finding.rule_id,
        norm_path,
        anchor,
        expr_hash,
    )


def _format_finding_id(rule_id: str, full_tuple: tuple[str, ...]) -> str:
    payload = "\x1f".join(full_tuple)
    digest = hashlib.sha256(payload.encode("utf-8", errors="replace")).hexdigest()[:16]
    return f"caulk1:{rule_id}:{digest}"


def _load_source_text(
    norm_path: str,
    root_path: Path | None,
    source_texts: Mapping[str, str] | None,
    text_cache: dict[str, str | None],
) -> str | None:
    if norm_path in text_cache:
        return text_cache[norm_path]
    if source_texts is not None and norm_path in source_texts:
        text_cache[norm_path] = source_texts[norm_path]
        return text_cache[norm_path]
    if root_path is not None and norm_path:
        candidate = (root_path / norm_path).resolve()
        try:
            candidate.relative_to(root_path.resolve())
        except ValueError:
            text_cache[norm_path] = None
            return None
        try:
            if candidate.is_file() and candidate.stat().st_size <= _MAX_SOURCE_BYTES:
                content = candidate.read_text(encoding="utf-8-sig", errors="replace")
                text_cache[norm_path] = content
                return content
        except OSError:
            pass
    text_cache[norm_path] = None
    return None


def assign_finding_ids_with_stats(
    findings: Sequence[Finding],
    *,
    root_path: Path | None = None,
    source_texts: Mapping[str, str] | None = None,
) -> tuple[list[tuple[Finding, str]], dict[str, int]]:
    """Compute anchored finding_id for every finding plus occurrence_index>0 counts per category.

    Returns ([(finding, finding_id), ...], {category_value: duplicate_fallback_count}).
    """
    text_cache: dict[str, str | None] = {}
    lines_cache: dict[str, list[str] | None] = {}
    py_cache: dict[str, _PyFileIndex | None] = {}

    base_tuples: list[tuple[int, Finding, str, tuple[str, ...]]] = []
    for idx, f in enumerate(findings):
        norm_path = normalize_repo_path(f.file_path)
        text = _load_source_text(norm_path, root_path, source_texts, text_cache)
        if norm_path not in lines_cache:
            lines_cache[norm_path] = text.splitlines() if text is not None else None
        if norm_path not in py_cache:
            if text is not None and norm_path.lower().endswith((".py", ".pyw")):
                py_cache[norm_path] = _build_py_index(text)
            else:
                py_cache[norm_path] = None

        base = _base_identity_tuple(f, norm_path, lines_cache[norm_path], py_cache[norm_path])
        base_tuples.append((idx, f, norm_path, base))

    # Deterministic order for occurrence_index assignment, independent of input order/severity.
    ordered = sorted(
        base_tuples,
        key=lambda item: (
            item[2],
            item[1].line_number if item[1].line_number is not None else 0,
            item[1].column,
            item[1].rule_id,
            item[3],
        ),
    )

    counts: dict[tuple[str, ...], int] = defaultdict(int)
    dup_by_category: dict[str, int] = defaultdict(int)
    ids_by_idx: dict[int, str] = {}

    for idx, f, _norm_path, base in ordered:
        occ = counts[base]
        counts[base] = occ + 1
        if occ > 0:
            dup_by_category[f.category.value] += 1
        ids_by_idx[idx] = _format_finding_id(f.rule_id, (*base, str(occ)))

    assigned = [(f, ids_by_idx[idx]) for idx, f in enumerate(findings)]
    return assigned, dict(dup_by_category)


def assign_finding_ids(
    findings: Sequence[Finding],
    *,
    root_path: Path | None = None,
    source_texts: Mapping[str, str] | None = None,
) -> list[tuple[Finding, str]]:
    """Compute stable anchored finding_id for each finding in input order."""
    assigned, _ = assign_finding_ids_with_stats(
        findings, root_path=root_path, source_texts=source_texts
    )
    return assigned


def compute_finding_id_map(
    findings: Sequence[Finding],
    *,
    root_path: Path | None = None,
    source_texts: Mapping[str, str] | None = None,
) -> dict[tuple[str, str, int | None, int, str], str]:
    """Return a deterministic mapping from finding key to finding_id."""
    assigned = assign_finding_ids(findings, root_path=root_path, source_texts=source_texts)
    return {
        (
            f.rule_id,
            normalize_repo_path(f.file_path),
            f.line_number,
            f.column,
            f.fingerprint,
        ): fid
        for f, fid in assigned
    }
