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
_YAML_KEY_RE = re.compile(r"""^(\s*)(?:-\s+)?["']?([A-Za-z0-9_.-]+)["']?\s*:(?:\s|$)""")
_JSON_KEY_RE = re.compile(r"""^\s*"([^"\\]+)"\s*:""")
_TOML_TABLE_RE = re.compile(r"""^\s*\[{1,2}\s*([^\[\]]+?)\s*\]{1,2}\s*(?:#.*)?$""")
_TOML_KV_RE = re.compile(r"""^\s*["']?([A-Za-z0-9_.-]+)["']?\s*=""")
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

    scope_by_line: dict[int, str]
    calls_by_line: dict[int, list[tuple[int, int, int, int, ast.Call]]]
    long_calls: tuple[tuple[int, int, int, int, ast.Call], ...]
    expr_hash_cache: dict[int, str]
    var_names_by_line: dict[int, str]


def _build_py_index(text: str, *, precomputed_tree: ast.AST | None = None) -> _PyFileIndex | None:
    if precomputed_tree is not None:
        tree = precomputed_tree
    else:
        try:
            tree = ast.parse(text)
        except SyntaxError:
            return None

    scope_by_line: dict[int, str] = {}
    calls_by_line: dict[int, list[tuple[int, int, int, int, ast.Call]]] = {}
    long_calls: list[tuple[int, int, int, int, ast.Call]] = []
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

    _LEAF_TYPES = (
        ast.Name,
        ast.Constant,
        ast.expr_context,
        ast.operator,
        ast.unaryop,
        ast.cmpop,
        ast.boolop,
        ast.alias,
    )

    def _visit(node: ast.AST, scope_parts: list[str]) -> None:
        if isinstance(node, _LEAF_TYPES):
            return
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            new_parts = [*scope_parts, node.name]
            qual = ".".join(new_parts)
            start = getattr(node, "lineno", 0)
            end = getattr(node, "end_lineno", start) or start
            for ln in range(start, end + 1):
                scope_by_line[ln] = qual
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
            start_ln = node.lineno
            end_ln = getattr(node, "end_lineno", start_ln) or start_ln
            entry = (
                start_ln,
                getattr(node, "col_offset", 0),
                end_ln,
                getattr(node, "end_col_offset", 0) or 0,
                node,
            )
            if end_ln - start_ln <= 200:
                for ln in range(start_ln, end_ln + 1):
                    calls_by_line.setdefault(ln, []).append(entry)
            else:
                long_calls.append(entry)

        for child in ast.iter_child_nodes(node):
            _visit(child, scope_parts)

    _visit(tree, [])
    return _PyFileIndex(
        scope_by_line=scope_by_line,
        calls_by_line=calls_by_line,
        long_calls=tuple(long_calls),
        expr_hash_cache={},
        var_names_by_line=var_names,
    )


def _enclosing_py_anchor(index: _PyFileIndex | None, line_number: int | None) -> str:
    if index is None or line_number is None:
        return "<module>"
    return index.scope_by_line.get(line_number, "<module>")


def _py_expr_hash(
    index: _PyFileIndex | None,
    line_number: int | None,
    column: int,
    fallback_text: str,
) -> str:
    if index is not None and line_number is not None:
        candidates = index.calls_by_line.get(line_number, [])
        if index.long_calls:
            candidates = [
                *candidates,
                *(item for item in index.long_calls if item[0] <= line_number <= item[2]),
            ]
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
            node_id = id(chosen[4])
            cached = index.expr_hash_cache.get(node_id)
            if cached is not None:
                return cached
            try:
                norm = " ".join(ast.unparse(chosen[4]).split())
            except Exception:
                norm = ""
            if norm:
                h = _sha256_norm(norm)
                index.expr_hash_cache[node_id] = h
                return h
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


def _build_yaml_key_path_index(lines: list[str]) -> dict[int, str]:
    """Build line->key_path map for YAML in a single O(N) pass (no list indices)."""
    index: dict[int, str] = {}
    stack: list[tuple[int, str]] = []
    current_path = ""
    for idx, raw in enumerate(lines, start=1):
        stripped = raw.lstrip()
        if not stripped or stripped.startswith("#") or stripped in ("---", "..."):
            index[idx] = current_path
            continue
        indent = len(raw) - len(stripped)
        is_list_item = stripped.startswith("- ") or stripped == "-"
        effective_indent = indent + 2 if is_list_item else indent

        m = _YAML_KEY_RE.match(raw)
        if m:
            key = m.group(2)
            while stack and stack[-1][0] >= effective_indent:
                stack.pop()
            stack.append((effective_indent, key))
            current_path = ".".join(k for _, k in stack)
        else:
            while stack and stack[-1][0] >= effective_indent:
                stack.pop()
            current_path = ".".join(k for _, k in stack)
        index[idx] = current_path
    return index


def _build_json_key_path_index(lines: list[str]) -> dict[int, str]:
    """Build line->key_path map for JSON in a single O(N) pass (no list indices)."""
    index: dict[int, str] = {}
    containers: list[tuple[str, str | None]] = []
    pending_key: str | None = None

    for idx, raw in enumerate(lines, start=1):
        m = _JSON_KEY_RE.match(raw)
        line_key = m.group(1) if m else None
        if line_key is not None:
            pending_key = line_key

        active_keys = [k for _, k in containers if k is not None]
        index[idx] = (
            ".".join([*active_keys, line_key]) if line_key is not None else ".".join(active_keys)
        )

        in_str = False
        esc = False
        for ch in raw:
            if esc:
                esc = False
                continue
            if ch == "\\" and in_str:
                esc = True
                continue
            if ch == '"':
                in_str = not in_str
                continue
            if in_str:
                continue
            if ch == "{":
                containers.append(("obj", pending_key))
                pending_key = None
            elif ch == "[":
                containers.append(("arr", pending_key))
                pending_key = None
            elif ch in ("}", "]") and containers:
                containers.pop()
        if (
            line_key is not None
            and pending_key is not None
            and not raw.rstrip().endswith((":", "{", "["))
        ):
            pending_key = None
    return index


def _build_toml_key_path_index(lines: list[str]) -> dict[int, str]:
    """Build line->key_path map for TOML in a single O(N) pass (no array indices)."""
    index: dict[int, str] = {}
    section = ""
    for idx, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            index[idx] = section
            continue
        tm = _TOML_TABLE_RE.match(raw)
        if tm:
            section = ".".join(part.strip().strip("\"'") for part in tm.group(1).split("."))
            index[idx] = section
            continue
        km = _TOML_KV_RE.match(raw)
        if km:
            key = km.group(1)
            index[idx] = f"{section}.{key}" if section else key
        else:
            index[idx] = section
    return index


def _build_structured_key_path_index(
    norm_path: str,
    lines: list[str] | None,
) -> dict[int, str] | None:
    if lines is None:
        return None
    lower = norm_path.lower()
    if lower.endswith((".yml", ".yaml")):
        return _build_yaml_key_path_index(lines)
    if lower.endswith((".json", ".jsonc")):
        return _build_json_key_path_index(lines)
    if lower.endswith(".toml"):
        return _build_toml_key_path_index(lines)
    return None


def _extract_structured_key_path(
    norm_path: str,
    line_number: int | None,
    lines: list[str] | None,
    key_index: dict[int, str] | None = None,
) -> str:
    if line_number is None:
        return ""
    if key_index is not None:
        return key_index.get(line_number, "")
    idx = _build_structured_key_path_index(norm_path, lines)
    return idx.get(line_number, "") if idx is not None else ""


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
    key_index: dict[int, str] | None = None,
) -> str:
    cat = finding.category
    ln = finding.line_number
    if cat == FindingCategory.SAST:
        return _enclosing_py_anchor(py_index, ln)
    if cat == FindingCategory.SECRET:
        if py_index is not None:
            return _enclosing_py_anchor(py_index, ln)
        key_path = _extract_structured_key_path(norm_path, ln, lines, key_index=key_index)
        if key_path:
            return key_path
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
    key_index: dict[int, str] | None = None,
) -> tuple[str, ...]:
    var_name = _extract_var_or_key(norm_path, finding.line_number, lines, py_index)
    anchor = _extract_anchor(finding, norm_path, lines, py_index, var_name, key_index=key_index)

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
    assigned_anchors, dup_by_category = assign_finding_ids_and_anchors(
        findings, root_path=root_path, source_texts=source_texts
    )
    assigned = [(f, fid) for f, fid, _ in assigned_anchors]
    return assigned, dup_by_category


def assign_finding_ids_and_anchors(
    findings: Sequence[Finding],
    *,
    root_path: Path | None = None,
    source_texts: Mapping[str, str] | None = None,
    precomputed_py_asts: Mapping[str, ast.AST] | None = None,
) -> tuple[list[tuple[Finding, str, str]], dict[str, int]]:
    """Compute (finding, finding_id, anchor) for every finding plus occurrence_index>0 counts."""
    text_cache: dict[str, str | None] = {}
    lines_cache: dict[str, list[str] | None] = {}
    py_cache: dict[str, _PyFileIndex | None] = {}
    key_index_cache: dict[str, dict[int, str] | None] = {}

    base_tuples: list[tuple[int, Finding, str, str, tuple[str, ...]]] = []
    for idx, f in enumerate(findings):
        norm_path = normalize_repo_path(f.file_path)
        text = _load_source_text(norm_path, root_path, source_texts, text_cache)
        if norm_path not in lines_cache:
            lines_cache[norm_path] = text.splitlines() if text is not None else None
        if norm_path not in py_cache:
            pre_tree = precomputed_py_asts.get(norm_path) if precomputed_py_asts else None
            if pre_tree is not None or (
                text is not None and norm_path.lower().endswith((".py", ".pyw"))
            ):
                py_cache[norm_path] = _build_py_index(text or "", precomputed_tree=pre_tree)
            else:
                py_cache[norm_path] = None
        if norm_path not in key_index_cache:
            key_index_cache[norm_path] = _build_structured_key_path_index(
                norm_path, lines_cache[norm_path]
            )

        key_idx = key_index_cache[norm_path]
        base = _base_identity_tuple(
            f, norm_path, lines_cache[norm_path], py_cache[norm_path], key_index=key_idx
        )
        anchor = base[2]
        base_tuples.append((idx, f, norm_path, anchor, base))

    # Deterministic order for occurrence_index assignment, independent of input order/severity.
    ordered = sorted(
        base_tuples,
        key=lambda item: (
            item[2],
            item[1].line_number if item[1].line_number is not None else 0,
            item[1].column,
            item[1].rule_id,
            item[4],
        ),
    )

    counts: dict[tuple[str, ...], int] = defaultdict(int)
    dup_by_category: dict[str, int] = defaultdict(int)
    ids_by_idx: dict[int, tuple[str, str]] = {}

    for idx, f, _norm_path, anchor, base in ordered:
        occ = counts[base]
        counts[base] = occ + 1
        if occ > 0:
            dup_by_category[f.category.value] += 1
        ids_by_idx[idx] = (_format_finding_id(f.rule_id, (*base, str(occ))), anchor)

    assigned = [(f, ids_by_idx[idx][0], ids_by_idx[idx][1]) for idx, f in enumerate(findings)]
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
