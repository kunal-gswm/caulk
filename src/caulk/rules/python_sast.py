"""Deterministic AST-based static application security testing (SAST) for Python.

Detects:
- SAST001: SQL injection via dynamic query string formatting passed to database drivers.
- SAST002: Command injection via unsanitized values passed to shell execution functions.

Features intraprocedural taint tracking, import aliasing resolution, false-positive controls,
and zero external AST dependencies.
"""

from __future__ import annotations

import ast
import dataclasses
import re
from collections.abc import Callable

from caulk.discovery import DiscoveredFile
from caulk.models import Confidence, Finding, FindingCategory, Severity, compute_fingerprint
from caulk.redaction import sanitize_evidence
from caulk.rules.base import Rule, ScanContext

# Default module and symbol tracking
DEFAULT_MODULE_ALIASES: dict[str, str] = {
    "os": "os",
    "subprocess": "subprocess",
    "sys": "sys",
}

DEFAULT_REQUEST_NAMES: set[str] = {"request", "req"}
DEFAULT_ARGV_NAMES: set[str] = {"argv"}

REQUEST_ATTRIBUTES: set[str] = {
    "args",
    "form",
    "values",
    "cookies",
    "json",
    "data",
    "GET",
    "POST",
    "COOKIES",
    "headers",
    "body",
    "files",
    "FILES",
    "META",
    "params",
}

STRONG_DB_RECEIVERS: set[str] = {
    "cursor",
    "cur",
    "conn",
    "connection",
    "db",
    "database",
    "session",
    "objects",
}

DB_RECEIVER_SUBSTRINGS: set[str] = {
    "cursor",
    "cur",
    "conn",
    "connection",
    "db",
    "database",
    "session",
    "engine",
    "models",
    "objects",
    "db_client",
    "sql_client",
}

SQL_KEYWORDS: set[str] = {
    "SELECT",
    "INSERT",
    "UPDATE",
    "DELETE",
    "DROP",
    "CREATE",
    "ALTER",
    "REPLACE",
    "TRUNCATE",
    "MERGE",
    "GRANT",
    "REVOKE",
    "UNION",
    "PRAGMA",
    "EXEC",
    "EXECUTE",
    "CALL",
    "SHOW",
    "DESCRIBE",
    "EXPLAIN",
    "USE",
}

ALWAYS_SHELL_SINKS: set[tuple[str, str]] = {
    ("os", "system"),
    ("os", "popen"),
    ("subprocess", "getoutput"),
    ("subprocess", "getstatusoutput"),
}

SUBPROCESS_SHELL_SINKS: set[tuple[str, str]] = {
    ("subprocess", "run"),
    ("subprocess", "Popen"),
    ("subprocess", "call"),
    ("subprocess", "check_call"),
    ("subprocess", "check_output"),
}

STRING_METHOD_NAMES: set[str] = {
    "strip",
    "lstrip",
    "rstrip",
    "lower",
    "upper",
    "replace",
    "encode",
    "decode",
    "split",
    "join",
}


def _is_request_receiver(node: ast.AST, request_names: set[str]) -> bool:
    """Check if node represents a request object or alias."""
    if isinstance(node, ast.Name) and node.id in request_names:
        return True
    return bool(isinstance(node, ast.Attribute) and node.attr == "request")


def _is_request_attr(node: ast.AST, request_names: set[str]) -> bool:
    """Check if node represents an attribute access on a request object."""
    if isinstance(node, ast.Attribute) and node.attr in REQUEST_ATTRIBUTES:
        return _is_request_receiver(node.value, request_names)
    return False


def _is_argv_node(node: ast.AST, argv_names: set[str], module_aliases: dict[str, str]) -> bool:
    """Check if node represents sys.argv or an alias of argv."""
    if isinstance(node, ast.Name) and node.id in argv_names:
        return True
    if isinstance(node, ast.Attribute) and node.attr == "argv" and isinstance(node.value, ast.Name):
        mod = module_aliases.get(node.value.id, node.value.id)
        return mod == "sys"
    return False


def _attr_key(node: ast.AST) -> str | None:
    """Return a canonical key for simple object attribute access (e.g. 'self.query')."""
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        return f"{node.value.id}.{node.attr}"
    return None


def _extract_target_names(target: ast.AST) -> list[str]:
    """Recursively collect variable or attribute names from assignment or loop targets."""
    names: list[str] = []
    if isinstance(target, ast.Name):
        names.append(target.id)
    elif (key := _attr_key(target)) is not None:
        names.append(key)
    elif isinstance(target, (ast.Tuple, ast.List)):
        for elt in target.elts:
            names.extend(_extract_target_names(elt))
    return names


_FLASK_ROUTE_PARAM_RE = re.compile(
    r"<(?:(?P<conv>[A-Za-z_][A-Za-z0-9_]*):)?(?P<name>[A-Za-z_][A-Za-z0-9_]*)>"
)
_FASTAPI_ROUTE_PARAM_RE = re.compile(r"\{(?P<name>[A-Za-z_][A-Za-z0-9_]*)(?::[^}]*)?\}")
_SAFE_FLASK_CONVERTERS = frozenset({"int", "float", "uuid"})
_FASTAPI_INPUT_CONSTRUCTORS = frozenset({"Query", "Path", "Form", "Header", "Cookie", "Body"})
_HTTP_ROUTE_DECORATOR_NAMES = frozenset(
    {"route", "get", "post", "put", "patch", "delete", "options", "head", "api_route", "websocket"}
)


def _unwrap_sql_query_arg(expr: ast.AST) -> ast.AST:
    """Unwrap SQLAlchemy text(...) / *.text(...) wrappers to inspect the underlying SQL expression."""
    if isinstance(expr, ast.Call):
        is_text_call = (isinstance(expr.func, ast.Name) and expr.func.id == "text") or (
            isinstance(expr.func, ast.Attribute) and expr.func.attr == "text"
        )
        if is_text_call:
            if expr.args:
                return expr.args[0]
            for kw in expr.keywords:
                if kw.arg in ("text", "clause"):
                    return kw.value
    return expr


def _is_fastapi_input_marker(node: ast.AST | None) -> bool:
    """Check if a default value or Annotated metadata calls Query/Path/Form/Header/Cookie/Body."""
    if node is None:
        return False
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Name) and node.func.id in _FASTAPI_INPUT_CONSTRUCTORS:
            return True
        if isinstance(node.func, ast.Attribute) and node.func.attr in _FASTAPI_INPUT_CONSTRUCTORS:
            return True
    return False


def _extract_framework_tainted_params(
    func_node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> set[str]:
    """Identify Flask/FastAPI route and request-bound parameters on a decorated handler."""
    all_params = (
        list(func_node.args.posonlyargs)
        + list(func_node.args.args)
        + list(func_node.args.kwonlyargs)
    )
    param_names = {arg.arg for arg in all_params}
    tainted: set[str] = set()

    # 1. Inspect route decorators (@app.route("/users/<name>"), @router.get("/items/{item_id}"))
    for dec in func_node.decorator_list:
        if not isinstance(dec, ast.Call):
            continue
        dec_name = (
            dec.func.id
            if isinstance(dec.func, ast.Name)
            else dec.func.attr
            if isinstance(dec.func, ast.Attribute)
            else None
        )
        if dec_name not in _HTTP_ROUTE_DECORATOR_NAMES:
            continue
        route_strings: list[str] = []
        for dec_arg in dec.args:
            if isinstance(dec_arg, ast.Constant) and isinstance(dec_arg.value, str):
                route_strings.append(dec_arg.value)
        for kw in dec.keywords:
            if (
                kw.arg in ("rule", "path")
                and isinstance(kw.value, ast.Constant)
                and isinstance(kw.value.value, str)
            ):
                route_strings.append(kw.value.value)

        for route_str in route_strings:
            for match in _FLASK_ROUTE_PARAM_RE.finditer(route_str):
                conv = match.group("conv")
                name = match.group("name")
                if name in param_names and (conv is None or conv not in _SAFE_FLASK_CONVERTERS):
                    tainted.add(name)
            for match in _FASTAPI_ROUTE_PARAM_RE.finditer(route_str):
                name = match.group("name")
                if name in param_names:
                    tainted.add(name)

    # 2. Inspect FastAPI defaults (= Query(...)) and Annotated[..., Query(...)] annotations
    pos_args = list(func_node.args.posonlyargs) + list(func_node.args.args)
    pos_offset = len(pos_args) - len(func_node.args.defaults)
    for idx, arg in enumerate(pos_args):
        default_idx = idx - pos_offset
        default_node = func_node.args.defaults[default_idx] if default_idx >= 0 else None
        if _is_fastapi_input_marker(default_node):
            tainted.add(arg.arg)

    for arg, default_node in zip(
        func_node.args.kwonlyargs, func_node.args.kw_defaults, strict=True
    ):
        if _is_fastapi_input_marker(default_node):
            tainted.add(arg.arg)

    for arg in all_params:
        ann = arg.annotation
        if isinstance(ann, ast.Subscript) and isinstance(ann.slice, ast.Tuple):
            for elt in ann.slice.elts[1:]:
                if _is_fastapi_input_marker(elt):
                    tainted.add(arg.arg)

    return tainted


_SAFE_PRIMITIVE_CASTS = frozenset({"int", "float", "bool", "len"})


def _is_safe_primitive_cast(node: ast.AST | None) -> bool:
    """Return True if node is a primitive numeric/boolean/length conversion call."""
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in _SAFE_PRIMITIVE_CASTS
    )


def _is_sql_identifier_sanitizer(node: ast.AST | None) -> bool:
    """Return True if node is quote_ident(...) or psycopg2/psycopg sql.Identifier(...)."""
    if not isinstance(node, ast.Call):
        return False
    if isinstance(node.func, ast.Name):
        return node.func.id in ("quote_ident", "Identifier")
    if isinstance(node.func, ast.Attribute):
        if node.func.attr == "quote_ident":
            return True
        if node.func.attr == "Identifier":
            val = node.func.value
            return (isinstance(val, ast.Name) and val.id == "sql") or (
                isinstance(val, ast.Attribute) and val.attr == "sql"
            )
    return False


def _is_sql_sanitized_expr(expr: ast.AST) -> bool:
    """Return True when all dynamic interpolations in expr are wrapped in SQL identifier/primitive sanitizers."""
    unwrapped = _unwrap_sql_query_arg(expr)
    if _is_sql_identifier_sanitizer(unwrapped):
        return True
    if isinstance(unwrapped, ast.JoinedStr):
        fvals = [v.value for v in unwrapped.values if isinstance(v, ast.FormattedValue)]
        return bool(fvals) and all(
            _is_sql_identifier_sanitizer(v) or _is_safe_primitive_cast(v) for v in fvals
        )
    if (
        isinstance(unwrapped, ast.Call)
        and isinstance(unwrapped.func, ast.Attribute)
        and unwrapped.func.attr == "format"
    ):
        arg_vals = [*unwrapped.args, *(kw.value for kw in unwrapped.keywords)]
        return bool(arg_vals) and all(
            _is_sql_identifier_sanitizer(v) or _is_safe_primitive_cast(v) for v in arg_vals
        )
    return False


def _references_any_var(node: ast.AST | None, var_names: set[str]) -> bool:
    """Return True if an expression references any variable in var_names outside safe casts/sanitizers."""
    if node is None or not var_names:
        return False
    if _is_safe_primitive_cast(node) or _is_sql_identifier_sanitizer(node):
        return False
    if isinstance(node, ast.Name):
        return node.id in var_names
    return any(_references_any_var(child, var_names) for child in ast.iter_child_nodes(node))


def _is_dynamic_sql_param_expr(
    expr: ast.AST,
    param_vars: set[str],
    param_sql_vars: set[str],
) -> bool:
    """Return True when expr dynamically formats a function parameter into a SQL string."""
    unwrapped = _unwrap_sql_query_arg(expr)
    if isinstance(unwrapped, ast.Name) and unwrapped.id in param_sql_vars:
        return True
    if isinstance(unwrapped, ast.JoinedStr):
        return any(
            _references_any_var(val.value, param_vars)
            for val in unwrapped.values
            if isinstance(val, ast.FormattedValue)
        )
    if isinstance(unwrapped, ast.BinOp) and isinstance(unwrapped.op, (ast.Add, ast.Mod)):
        return _references_any_var(unwrapped, param_vars)
    if (
        isinstance(unwrapped, ast.Call)
        and isinstance(unwrapped.func, ast.Attribute)
        and unwrapped.func.attr == "format"
    ):
        return any(_references_any_var(a, param_vars) for a in unwrapped.args) or any(
            _references_any_var(kw.value, param_vars) for kw in unwrapped.keywords
        )
    return False


def is_taint_source(
    node: ast.AST | None,
    request_names: set[str],
    argv_names: set[str],
    module_aliases: dict[str, str],
) -> bool:
    """Determine if an AST expression node originates directly from an untrusted source."""
    if node is None:
        return False

    # 1. input() or builtins.input() call
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Name) and node.func.id == "input":
            return True
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "input"
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "builtins"
        ):
            return True

        # Call to request.get_json()
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "get_json"
            and _is_request_receiver(node.func.value, request_names)
        ):
            return True

        # Method calls on request attributes or request.get_json()
        if isinstance(node.func, ast.Attribute) and node.func.attr in (
            "get",
            "getlist",
            "keys",
            "values",
            "items",
            "pop",
            "popitem",
            "setdefault",
        ):
            receiver = node.func.value
            if _is_request_attr(receiver, request_names):
                return True
            if is_taint_source(receiver, request_names, argv_names, module_aliases):
                return True

    # 2. sys.argv or argv indexing / subscript
    if isinstance(node, ast.Subscript):
        if _is_argv_node(node.value, argv_names, module_aliases):
            return True
        if _is_request_attr(node.value, request_names):
            return True
        if is_taint_source(node.value, request_names, argv_names, module_aliases):
            return True

    # 3. Direct request attributes: request.args, request.form, request.data, request.body, etc.
    if _is_request_attr(node, request_names):
        return True

    # 4. Direct argv reference
    return bool(_is_argv_node(node, argv_names, module_aliases))


def is_expr_tainted(
    expr: ast.AST | None,
    tainted_vars: set[str],
    request_names: set[str],
    argv_names: set[str],
    module_aliases: dict[str, str],
    helper_call_tainted: Callable[[ast.Call], bool] | None = None,
) -> bool:
    """Recursively check whether an expression evaluates to or contains tainted data."""
    if expr is None:
        return False

    if _is_safe_primitive_cast(expr):
        return False

    # Check direct taint sources
    if is_taint_source(expr, request_names, argv_names, module_aliases):
        return True

    # Variable or simple attribute lookup (e.g. self.query)
    if isinstance(expr, ast.Name):
        return expr.id in tainted_vars
    if (attr_key := _attr_key(expr)) is not None and attr_key in tainted_vars:
        return True

    # Boolean operations: x or y, x and y
    if isinstance(expr, ast.BoolOp):
        return any(
            is_expr_tainted(val, tainted_vars, request_names, argv_names, module_aliases)
            for val in expr.values
        )

    # Walrus / NamedExpr: (x := expr)
    if isinstance(expr, ast.NamedExpr):
        tainted = is_expr_tainted(
            expr.value, tainted_vars, request_names, argv_names, module_aliases
        )
        if isinstance(expr.target, ast.Name):
            if tainted:
                tainted_vars.add(expr.target.id)
            else:
                tainted_vars.discard(expr.target.id)
        return tainted

    # Ternary / IfExp: body if test else orelse
    if isinstance(expr, ast.IfExp):
        return is_expr_tainted(
            expr.body, tainted_vars, request_names, argv_names, module_aliases
        ) or is_expr_tainted(expr.orelse, tainted_vars, request_names, argv_names, module_aliases)

    # f-string: ast.JoinedStr
    if isinstance(expr, ast.JoinedStr):
        return any(
            is_expr_tainted(
                val, tainted_vars, request_names, argv_names, module_aliases, helper_call_tainted
            )
            for val in expr.values
        )

    # Formatted value within f-string
    if isinstance(expr, ast.FormattedValue):
        return is_expr_tainted(
            expr.value,
            tainted_vars,
            request_names,
            argv_names,
            module_aliases,
            helper_call_tainted,
        )

    # Binary operations: string concatenation (+) or % string formatting
    if isinstance(expr, ast.BinOp):
        if isinstance(expr.op, ast.Add):
            return is_expr_tainted(
                expr.left,
                tainted_vars,
                request_names,
                argv_names,
                module_aliases,
                helper_call_tainted,
            ) or is_expr_tainted(
                expr.right,
                tainted_vars,
                request_names,
                argv_names,
                module_aliases,
                helper_call_tainted,
            )
        if isinstance(expr.op, ast.Mod):
            if is_expr_tainted(
                expr.left,
                tainted_vars,
                request_names,
                argv_names,
                module_aliases,
                helper_call_tainted,
            ):
                return True
            if is_expr_tainted(
                expr.right,
                tainted_vars,
                request_names,
                argv_names,
                module_aliases,
                helper_call_tainted,
            ):
                return True
            if isinstance(expr.right, (ast.Tuple, ast.List)):
                return any(
                    is_expr_tainted(
                        elt,
                        tainted_vars,
                        request_names,
                        argv_names,
                        module_aliases,
                        helper_call_tainted,
                    )
                    for elt in expr.right.elts
                )
            if isinstance(expr.right, ast.Dict):
                return any(
                    is_expr_tainted(
                        v,
                        tainted_vars,
                        request_names,
                        argv_names,
                        module_aliases,
                        helper_call_tainted,
                    )
                    for v in expr.right.values
                    if v is not None
                )
            return False

    # Method calls: .format(...), string methods, or collection methods on tainted objects
    if isinstance(expr, ast.Call):
        if isinstance(expr.func, ast.Attribute):
            attr = expr.func.attr
            if attr == "format":
                if is_expr_tainted(
                    expr.func.value, tainted_vars, request_names, argv_names, module_aliases
                ):
                    return True
                if any(
                    is_expr_tainted(arg, tainted_vars, request_names, argv_names, module_aliases)
                    for arg in expr.args
                ):
                    return True
                if any(
                    is_expr_tainted(
                        kw.value, tainted_vars, request_names, argv_names, module_aliases
                    )
                    for kw in expr.keywords
                ):
                    return True
            elif attr in STRING_METHOD_NAMES:
                if is_expr_tainted(
                    expr.func.value, tainted_vars, request_names, argv_names, module_aliases
                ):
                    return True
                if (
                    attr == "join"
                    and expr.args
                    and is_expr_tainted(
                        expr.args[0], tainted_vars, request_names, argv_names, module_aliases
                    )
                ):
                    return True
            elif attr in ("get", "getlist", "pop") and is_expr_tainted(
                expr.func.value, tainted_vars, request_names, argv_names, module_aliases
            ):
                return True

        # str(x) call
        if (
            isinstance(expr.func, ast.Name)
            and expr.func.id == "str"
            and expr.args
            and is_expr_tainted(
                expr.args[0],
                tainted_vars,
                request_names,
                argv_names,
                module_aliases,
                helper_call_tainted,
            )
        ):
            return True

        if helper_call_tainted is not None and helper_call_tainted(expr):
            return True

    # Subscripts on tainted collections: tainted_dict['id']
    if isinstance(expr, ast.Subscript):
        return is_expr_tainted(expr.value, tainted_vars, request_names, argv_names, module_aliases)

    # Lists and Tuples: [x] or (x,)
    if isinstance(expr, (ast.List, ast.Tuple)):
        return any(
            is_expr_tainted(elt, tainted_vars, request_names, argv_names, module_aliases)
            for elt in expr.elts
        )

    # Sets: {x}
    if isinstance(expr, ast.Set):
        return any(
            is_expr_tainted(elt, tainted_vars, request_names, argv_names, module_aliases)
            for elt in expr.elts
        )

    # Dicts: {"key": x}
    if isinstance(expr, ast.Dict):
        return any(
            (
                k is not None
                and is_expr_tainted(k, tainted_vars, request_names, argv_names, module_aliases)
            )
            or (
                v is not None
                and is_expr_tainted(v, tainted_vars, request_names, argv_names, module_aliases)
            )
            for k, v in zip(expr.keys, expr.values, strict=False)
        )

    # Comprehensions & Generator expressions
    if isinstance(expr, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
        comp_tainted = set(tainted_vars)
        for gen in expr.generators:
            if is_expr_tainted(gen.iter, comp_tainted, request_names, argv_names, module_aliases):
                for name in _extract_target_names(gen.target):
                    comp_tainted.add(name)
        return is_expr_tainted(expr.elt, comp_tainted, request_names, argv_names, module_aliases)

    if isinstance(expr, ast.DictComp):
        comp_tainted = set(tainted_vars)
        for gen in expr.generators:
            if is_expr_tainted(gen.iter, comp_tainted, request_names, argv_names, module_aliases):
                for name in _extract_target_names(gen.target):
                    comp_tainted.add(name)
        return is_expr_tainted(
            expr.key, comp_tainted, request_names, argv_names, module_aliases
        ) or is_expr_tainted(expr.value, comp_tainted, request_names, argv_names, module_aliases)

    return False


def _merge_literals(
    dst: dict[str, list[str]],
    branch_a: dict[str, list[str]],
    branch_b: dict[str, list[str]],
) -> None:
    """Merge literal string lists from two control-flow branches without overwriting."""
    for key in set(branch_a) | set(branch_b):
        merged: list[str] = []
        for item in branch_a.get(key, []) + branch_b.get(key, []):
            if item not in merged:
                merged.append(item)
        dst[key] = merged


def extract_literal_strings(
    expr: ast.AST | None,
    assigned_literals: dict[str, list[str]],
) -> list[str]:
    """Collect literal string segments from an expression or previously assigned variable."""
    if expr is None:
        return []
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return [expr.value]
    if isinstance(expr, ast.JoinedStr):
        result: list[str] = []
        for val in expr.values:
            if isinstance(val, ast.Constant) and isinstance(val.value, str):
                result.append(val.value)
            elif isinstance(val, ast.FormattedValue):
                result.extend(extract_literal_strings(val.value, assigned_literals))
        return result
    if isinstance(expr, ast.BinOp):
        return extract_literal_strings(expr.left, assigned_literals) + extract_literal_strings(
            expr.right, assigned_literals
        )
    if isinstance(expr, ast.Call):
        unwrapped = _unwrap_sql_query_arg(expr)
        if unwrapped is not expr:
            return extract_literal_strings(unwrapped, assigned_literals)
        if isinstance(expr.func, ast.Attribute) and expr.func.attr == "format":
            return extract_literal_strings(expr.func.value, assigned_literals)
        return []
    if isinstance(expr, ast.IfExp):
        return extract_literal_strings(expr.body, assigned_literals) + extract_literal_strings(
            expr.orelse, assigned_literals
        )
    if isinstance(expr, ast.Name):
        return list(assigned_literals.get(expr.id, []))
    if (attr_key := _attr_key(expr)) is not None:
        return list(assigned_literals.get(attr_key, []))
    return []


def _is_truthy(node: ast.AST | None, truthy_vars: set[str] | None = None) -> bool:
    """Check if node evaluates to a statically truthy constant or tracked truthy variable."""
    if isinstance(node, ast.Constant):
        return bool(node.value)
    if isinstance(node, ast.Name):
        if node.id == "True":
            return True
        if truthy_vars and node.id in truthy_vars:
            return True
    return False


class PythonASTSecurityAnalyzer:
    """Traverses Python AST to identify SQL injection and command injection vulnerabilities."""

    def __init__(self, file: DiscoveredFile, context: ScanContext) -> None:
        self.file = file
        self.context = context
        self.lines = context.get_lines(file)
        self.sql_findings: list[Finding] = []
        self.shell_findings: list[Finding] = []
        self.code_findings: list[Finding] = []
        self.deser_findings: list[Finding] = []
        self._seen_sql_calls: set[tuple[int, int]] = set()
        self._seen_shell_calls: set[tuple[int, int]] = set()
        self._seen_code_calls: set[tuple[int, int]] = set()
        self._suppressed_nested_code_calls: set[int] = set()
        self._module_rebound_builtins: set[str] = set()
        self._seen_deser_calls: set[tuple[int, int]] = set()
        self._sql_finding_by_key: dict[tuple[int, int], Finding] = {}
        self._shell_finding_by_key: dict[tuple[int, int], Finding] = {}
        self._code_finding_by_key: dict[tuple[int, int], Finding] = {}
        self._deser_finding_by_key: dict[tuple[int, int], Finding] = {}
        self._param_vars: set[str] = set()
        self._param_sql_vars: set[str] = set()
        self._current_all_params: set[str] = set()
        self._current_call_tainted_params: set[str] = set()
        self._current_class_name: str | None = None
        self._current_func_qual_name: str | None = None
        self._class_names: set[str] = set()
        self._local_class_bases: dict[str, list[ast.expr]] = {}
        self._var_class_types: dict[str, str] = {}
        self._func_defs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
        self._callee_tainted_params: dict[str, set[str]] = {}
        self._func_returns_tainted: dict[str, bool] = {}
        self._func_return_param_deps: dict[str, set[str]] = {}
        self._func_return_literals: dict[str, list[str]] = {}
        self._func_contexts: list[
            tuple[
                str,
                ast.FunctionDef | ast.AsyncFunctionDef,
                dict[str, str],
                dict[str, tuple[str, str]],
                set[str],
                set[str],
            ]
        ] = []

    def _collect_func_defs(self, stmts: list[ast.stmt], class_name: str | None = None) -> None:
        """Index function definitions by qualified name for bounded interprocedural taint flow."""
        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qual_name = f"{class_name}.{stmt.name}" if class_name else stmt.name
                self._func_defs[qual_name] = stmt
            elif isinstance(stmt, ast.ClassDef):
                self._class_names.add(stmt.name)
                self._local_class_bases[stmt.name] = list(stmt.bases)
                self._collect_func_defs(stmt.body, class_name=stmt.name)

    def _collect_module_rebindings(self, stmts: list[ast.stmt]) -> None:
        """Record names rebound at module scope so shadowed builtins are not treated as builtins."""
        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                self._module_rebound_builtins.add(stmt.name)
                continue
            if isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    self._module_rebound_builtins.add(alias.asname or alias.name.split(".")[0])
                continue
            if isinstance(stmt, ast.ImportFrom):
                for alias in stmt.names:
                    if alias.name != "*":
                        self._module_rebound_builtins.add(alias.asname or alias.name)
                continue
            if isinstance(stmt, ast.Assign):
                for target in stmt.targets:
                    self._record_target_names(target)
                continue
            if isinstance(stmt, ast.AnnAssign):
                if stmt.value is not None:
                    self._record_target_names(stmt.target)
                continue
            if isinstance(stmt, ast.AugAssign):
                self._record_target_names(stmt.target)
                continue
            for child in ast.iter_child_nodes(stmt):
                if isinstance(child, ast.stmt):
                    self._collect_module_rebindings([child])
                elif hasattr(child, "body") and isinstance(child.body, list):
                    body_stmts = [s for s in child.body if isinstance(s, ast.stmt)]
                    if body_stmts:
                        self._collect_module_rebindings(body_stmts)

    def _record_target_names(self, target: ast.expr) -> None:
        """Add bare Name identifiers bound by an assignment target."""
        if isinstance(target, ast.Name):
            self._module_rebound_builtins.add(target.id)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._record_target_names(elt)
        elif isinstance(target, ast.Starred):
            self._record_target_names(target.value)

    def _analyze_function(
        self,
        qual_name: str,
        stmt: ast.FunctionDef | ast.AsyncFunctionDef,
        module_aliases: dict[str, str],
        function_aliases: dict[str, tuple[str, str]],
        request_names: set[str],
        argv_names: set[str],
    ) -> None:
        """Analyze a single function body with framework and call-site tainted parameters."""
        saved_param_vars = set(self._param_vars)
        saved_param_sql_vars = set(self._param_sql_vars)
        saved_all_params = set(self._current_all_params)
        saved_call_tainted = set(self._current_call_tainted_params)
        saved_func_qn = self._current_func_qual_name
        try:
            self._current_func_qual_name = qual_name
            framework_tainted = _extract_framework_tainted_params(stmt)
            call_tainted = set(self._callee_tainted_params.get(qual_name, ()))
            initial_tainted = framework_tainted | call_tainted
            all_params = (
                list(stmt.args.posonlyargs) + list(stmt.args.args) + list(stmt.args.kwonlyargs)
            )
            all_param_names = {a.arg for a in all_params if a.arg not in ("self", "cls")}
            self._current_all_params = all_param_names
            self._current_call_tainted_params = call_tainted - framework_tainted
            self._param_vars = all_param_names - initial_tainted
            self._param_sql_vars = set()

            self._analyze_statements(
                stmt.body,
                tainted_vars=set(initial_tainted),
                assigned_literals={},
                module_aliases=dict(module_aliases),
                function_aliases=dict(function_aliases),
                request_names=set(request_names),
                argv_names=set(argv_names),
                truthy_vars=set(),
            )
        finally:
            self._param_vars = saved_param_vars
            self._param_sql_vars = saved_param_sql_vars
            self._current_all_params = saved_all_params
            self._current_call_tainted_params = saved_call_tainted
            self._current_func_qual_name = saved_func_qn

    def analyze(self, tree: ast.AST) -> tuple[list[Finding], list[Finding]]:
        """Run AST security analysis across the given syntax tree."""
        module_aliases = dict(DEFAULT_MODULE_ALIASES)
        function_aliases: dict[str, tuple[str, str]] = {}
        request_names = set(DEFAULT_REQUEST_NAMES)
        argv_names = set(DEFAULT_ARGV_NAMES)

        try:
            if isinstance(tree, ast.Module):
                self._collect_func_defs(tree.body)
                self._collect_module_rebindings(tree.body)
                self._analyze_statements(
                    tree.body,
                    tainted_vars=set(),
                    assigned_literals={},
                    module_aliases=module_aliases,
                    function_aliases=function_aliases,
                    request_names=request_names,
                    argv_names=argv_names,
                    truthy_vars=set(),
                )
                # Bounded fixed-point interprocedural propagation with early convergence
                max_passes = min(16, max(8, len(self._func_contexts) + 1))
                for _ in range(max_passes):
                    snapshot_params = {k: set(v) for k, v in self._callee_tainted_params.items()}
                    snapshot_ret_t = dict(self._func_returns_tainted)
                    snapshot_ret_deps = {k: set(v) for k, v in self._func_return_param_deps.items()}
                    for qual_name, fn_node, m_al, f_al, req_n, arg_n in list(self._func_contexts):
                        saved_cls = self._current_class_name
                        self._current_class_name = (
                            qual_name.split(".", 1)[0] if "." in qual_name else None
                        )
                        try:
                            self._analyze_function(qual_name, fn_node, m_al, f_al, req_n, arg_n)
                        finally:
                            self._current_class_name = saved_cls
                    if (
                        self._callee_tainted_params == snapshot_params
                        and self._func_returns_tainted == snapshot_ret_t
                        and self._func_return_param_deps == snapshot_ret_deps
                    ):
                        break
        except RecursionError:
            self.context.record_diagnostic(
                f"SAST analysis traversal failed for {self.file.rel_path}: maximum recursion depth exceeded (RecursionError)"
            )

        return self.sql_findings, self.shell_findings

    def _analyze_statements(
        self,
        stmts: list[ast.stmt],
        tainted_vars: set[str],
        assigned_literals: dict[str, list[str]],
        module_aliases: dict[str, str],
        function_aliases: dict[str, tuple[str, str]],
        request_names: set[str],
        argv_names: set[str],
        truthy_vars: set[str] | None = None,
    ) -> None:
        """Intraprocedural statement-by-statement traversal in execution order."""
        if truthy_vars is None:
            truthy_vars = set()
        for stmt in stmts:
            # 1. Imports
            if isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    name = alias.name
                    asname = alias.asname or name
                    module_aliases[asname] = name
                continue

            if isinstance(stmt, ast.ImportFrom):
                mod = stmt.module or ""
                for alias in stmt.names:
                    name = alias.name
                    asname = alias.asname or name
                    function_aliases[asname] = (mod, name)
                    if mod in ("flask",) and name == "request":
                        request_names.add(asname)
                    if mod in ("sys",) and name == "argv":
                        argv_names.add(asname)
                continue

            # 2. Scope boundaries: Function and AsyncFunction definitions
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                func_req_names = set(request_names)
                for arg in stmt.args.args:
                    if arg.arg in ("request", "req"):
                        func_req_names.add(arg.arg)

                qual_name = (
                    f"{self._current_class_name}.{stmt.name}"
                    if self._current_class_name
                    else stmt.name
                )
                ctx_entry = (
                    qual_name,
                    stmt,
                    dict(module_aliases),
                    dict(function_aliases),
                    func_req_names,
                    set(argv_names),
                )
                if not any(existing[1] is stmt for existing in self._func_contexts):
                    self._func_contexts.append(ctx_entry)
                self._analyze_function(*ctx_entry)
                continue

            # 3. Class definitions
            if isinstance(stmt, ast.ClassDef):
                saved_cls = self._current_class_name
                self._current_class_name = stmt.name
                try:
                    self._analyze_statements(
                        stmt.body,
                        tainted_vars=set(),
                        assigned_literals={},
                        module_aliases=dict(module_aliases),
                        function_aliases=dict(function_aliases),
                        request_names=set(request_names),
                        argv_names=set(argv_names),
                        truthy_vars=set(),
                    )
                finally:
                    self._current_class_name = saved_cls
                continue

            # 4. Conditional branches: if / else
            if isinstance(stmt, ast.If):
                # Check sinks and walrus in condition
                self._check_calls_in_node(
                    stmt.test,
                    tainted_vars,
                    assigned_literals,
                    module_aliases,
                    function_aliases,
                    request_names,
                    argv_names,
                    truthy_vars,
                )

                t_body = set(tainted_vars)
                lit_body = {k: list(v) for k, v in assigned_literals.items()}
                tr_body = set(truthy_vars)
                self._analyze_statements(
                    stmt.body,
                    t_body,
                    lit_body,
                    module_aliases,
                    function_aliases,
                    request_names,
                    argv_names,
                    tr_body,
                )

                t_orelse = set(tainted_vars)
                lit_orelse = {k: list(v) for k, v in assigned_literals.items()}
                tr_orelse = set(truthy_vars)
                if stmt.orelse:
                    self._analyze_statements(
                        stmt.orelse,
                        t_orelse,
                        lit_orelse,
                        module_aliases,
                        function_aliases,
                        request_names,
                        argv_names,
                        tr_orelse,
                    )

                tainted_vars.clear()
                tainted_vars.update(t_body | t_orelse)
                truthy_vars.clear()
                truthy_vars.update(tr_body | tr_orelse)
                _merge_literals(assigned_literals, lit_body, lit_orelse)
                continue

            # 5. Exception handling: try / except / finally
            if isinstance(stmt, ast.Try):
                t_body = set(tainted_vars)
                lit_body = dict(assigned_literals)
                self._analyze_statements(
                    stmt.body,
                    t_body,
                    lit_body,
                    module_aliases,
                    function_aliases,
                    request_names,
                    argv_names,
                )

                branch_taints: list[set[str]] = [t_body]
                branch_lits: list[dict[str, list[str]]] = [lit_body]

                for handler in stmt.handlers:
                    t_h = set(tainted_vars)
                    lit_h = dict(assigned_literals)
                    self._analyze_statements(
                        handler.body,
                        t_h,
                        lit_h,
                        module_aliases,
                        function_aliases,
                        request_names,
                        argv_names,
                    )
                    branch_taints.append(t_h)
                    branch_lits.append(lit_h)

                if stmt.orelse:
                    t_o = set(t_body)
                    lit_o = dict(lit_body)
                    self._analyze_statements(
                        stmt.orelse,
                        t_o,
                        lit_o,
                        module_aliases,
                        function_aliases,
                        request_names,
                        argv_names,
                    )
                    branch_taints.append(t_o)
                    branch_lits.append(lit_o)

                pre_final_taints: set[str] = set()
                for bt in branch_taints:
                    pre_final_taints |= bt

                pre_final_lits: dict[str, list[str]] = dict(assigned_literals)
                for bl in branch_lits:
                    pre_final_lits.update(bl)

                if stmt.finalbody:
                    t_f = set(pre_final_taints)
                    lit_f = dict(pre_final_lits)
                    self._analyze_statements(
                        stmt.finalbody,
                        t_f,
                        lit_f,
                        module_aliases,
                        function_aliases,
                        request_names,
                        argv_names,
                    )
                    tainted_vars.clear()
                    tainted_vars.update(t_f)
                    assigned_literals.clear()
                    assigned_literals.update(lit_f)
                else:
                    tainted_vars.clear()
                    tainted_vars.update(pre_final_taints)
                    assigned_literals.clear()
                    assigned_literals.update(pre_final_lits)
                continue

            # 6. Loops: for / while
            if isinstance(stmt, (ast.For, ast.AsyncFor)):
                if is_expr_tainted(
                    stmt.iter, tainted_vars, request_names, argv_names, module_aliases
                ):
                    for name in _extract_target_names(stmt.target):
                        tainted_vars.add(name)

                self._analyze_statements(
                    stmt.body,
                    tainted_vars,
                    assigned_literals,
                    module_aliases,
                    function_aliases,
                    request_names,
                    argv_names,
                )
                if stmt.orelse:
                    self._analyze_statements(
                        stmt.orelse,
                        tainted_vars,
                        assigned_literals,
                        module_aliases,
                        function_aliases,
                        request_names,
                        argv_names,
                    )
                continue

            if isinstance(stmt, ast.While):
                self._check_calls_in_node(
                    stmt.test,
                    tainted_vars,
                    assigned_literals,
                    module_aliases,
                    function_aliases,
                    request_names,
                    argv_names,
                )
                self._analyze_statements(
                    stmt.body,
                    tainted_vars,
                    assigned_literals,
                    module_aliases,
                    function_aliases,
                    request_names,
                    argv_names,
                )
                if stmt.orelse:
                    self._analyze_statements(
                        stmt.orelse,
                        tainted_vars,
                        assigned_literals,
                        module_aliases,
                        function_aliases,
                        request_names,
                        argv_names,
                    )
                continue

            # 7. With statements
            if isinstance(stmt, (ast.With, ast.AsyncWith)):
                for item in stmt.items:
                    if item.optional_vars and is_expr_tainted(
                        item.context_expr,
                        tainted_vars,
                        request_names,
                        argv_names,
                        module_aliases,
                    ):
                        for name in _extract_target_names(item.optional_vars):
                            tainted_vars.add(name)
                self._analyze_statements(
                    stmt.body,
                    tainted_vars,
                    assigned_literals,
                    module_aliases,
                    function_aliases,
                    request_names,
                    argv_names,
                )
                continue

            # 8. Return statement summary for interprocedural return-value propagation
            if isinstance(stmt, ast.Return):
                self._check_calls_in_node(
                    stmt,
                    tainted_vars,
                    assigned_literals,
                    module_aliases,
                    function_aliases,
                    request_names,
                    argv_names,
                    truthy_vars,
                )
                if stmt.value is not None and self._current_func_qual_name:
                    qn = self._current_func_qual_name
                    non_param_tainted = tainted_vars - self._current_call_tainted_params
                    if self._is_expr_tainted(
                        stmt.value, non_param_tainted, request_names, argv_names, module_aliases
                    ):
                        self._func_returns_tainted[qn] = True
                    for param_name in self._current_all_params:
                        if _references_any_var(stmt.value, {param_name}):
                            self._func_return_param_deps.setdefault(qn, set()).add(param_name)
                    ret_lits = extract_literal_strings(stmt.value, assigned_literals)
                    if ret_lits:
                        existing_lits = self._func_return_literals.setdefault(qn, [])
                        for lit in ret_lits:
                            if lit not in existing_lits:
                                existing_lits.append(lit)
                continue

            # 9. Standard statement: Check sinks in calls within statement
            self._check_calls_in_node(
                stmt,
                tainted_vars,
                assigned_literals,
                module_aliases,
                function_aliases,
                request_names,
                argv_names,
                truthy_vars,
            )

            # 9. Update variable taint & literal tracking from assignments
            if isinstance(stmt, ast.Assign):
                if len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                    t_name = stmt.targets[0].id
                    if _is_truthy(stmt.value, truthy_vars):
                        truthy_vars.add(t_name)
                    else:
                        truthy_vars.discard(t_name)
                # Tuple unpacking assignment: a, b = x, y
                if isinstance(stmt.value, (ast.Tuple, ast.List)):
                    for target in stmt.targets:
                        if isinstance(target, (ast.Tuple, ast.List)) and len(target.elts) == len(
                            stmt.value.elts
                        ):
                            for t_elt, v_elt in zip(target.elts, stmt.value.elts, strict=False):
                                is_t = is_expr_tainted(
                                    v_elt,
                                    tainted_vars,
                                    request_names,
                                    argv_names,
                                    module_aliases,
                                )
                                lits = extract_literal_strings(v_elt, assigned_literals)
                                self._assign_target(
                                    t_elt, is_t, lits, tainted_vars, assigned_literals
                                )
                        else:
                            is_t = is_expr_tainted(
                                stmt.value,
                                tainted_vars,
                                request_names,
                                argv_names,
                                module_aliases,
                            )
                            lits = extract_literal_strings(stmt.value, assigned_literals)
                            self._assign_target(target, is_t, lits, tainted_vars, assigned_literals)
                else:
                    is_t = self._is_expr_tainted(
                        stmt.value, tainted_vars, request_names, argv_names, module_aliases
                    )
                    lits = extract_literal_strings(stmt.value, assigned_literals)
                    for target in stmt.targets:
                        self._assign_target(target, is_t, lits, tainted_vars, assigned_literals)
                        if (
                            isinstance(target, ast.Name)
                            and isinstance(stmt.value, ast.Call)
                            and isinstance(stmt.value.func, ast.Name)
                            and stmt.value.func.id in self._class_names
                        ):
                            self._var_class_types[target.id] = stmt.value.func.id
                        elif isinstance(target, ast.Name):
                            self._var_class_types.pop(target.id, None)
                        if (
                            isinstance(target, ast.Name)
                            and not is_t
                            and _is_dynamic_sql_param_expr(
                                stmt.value, self._param_vars, self._param_sql_vars
                            )
                        ):
                            self._param_sql_vars.add(target.id)

            elif isinstance(stmt, ast.AnnAssign):
                if stmt.value is not None:
                    is_t = self._is_expr_tainted(
                        stmt.value, tainted_vars, request_names, argv_names, module_aliases
                    )
                    lits = extract_literal_strings(stmt.value, assigned_literals)
                    self._assign_target(stmt.target, is_t, lits, tainted_vars, assigned_literals)
                    if (
                        isinstance(stmt.target, ast.Name)
                        and not is_t
                        and _is_dynamic_sql_param_expr(
                            stmt.value, self._param_vars, self._param_sql_vars
                        )
                    ):
                        self._param_sql_vars.add(stmt.target.id)

            elif isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Name):
                is_t = is_expr_tainted(
                    stmt.value, tainted_vars, request_names, argv_names, module_aliases
                )
                if is_t:
                    tainted_vars.add(stmt.target.id)
                lits = extract_literal_strings(stmt.value, assigned_literals)
                if stmt.target.id in assigned_literals:
                    assigned_literals[stmt.target.id].extend(lits)
                else:
                    assigned_literals[stmt.target.id] = lits

    def _assign_target(
        self,
        target: ast.AST,
        is_tainted: bool,
        literals: list[str],
        tainted_vars: set[str],
        assigned_literals: dict[str, list[str]],
    ) -> None:
        """Assign taint state and literals to target variables."""
        if isinstance(target, ast.Name):
            if is_tainted:
                tainted_vars.add(target.id)
            else:
                tainted_vars.discard(target.id)
            self._param_vars.discard(target.id)
            self._param_sql_vars.discard(target.id)
            assigned_literals[target.id] = literals

        elif (attr_key := _attr_key(target)) is not None:
            if is_tainted:
                tainted_vars.add(attr_key)
            else:
                tainted_vars.discard(attr_key)
            assigned_literals[attr_key] = literals

        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                if isinstance(elt, ast.Name):
                    if is_tainted:
                        tainted_vars.add(elt.id)
                    else:
                        tainted_vars.discard(elt.id)
                    self._param_vars.discard(elt.id)
                    self._param_sql_vars.discard(elt.id)
                    assigned_literals[elt.id] = literals
                elif (elt_attr := _attr_key(elt)) is not None:
                    if is_tainted:
                        tainted_vars.add(elt_attr)
                    else:
                        tainted_vars.discard(elt_attr)
                    assigned_literals[elt_attr] = literals

    @staticmethod
    def _collect_calls_and_named_exprs(
        node: ast.AST,
    ) -> tuple[list[ast.NamedExpr], list[ast.Call]]:
        """Collect all NamedExpr and Call nodes in pre-order without entering nested defs/classes."""
        named_exprs: list[ast.NamedExpr] = []
        calls: list[ast.Call] = []
        stack: list[ast.AST] = [node]
        while stack:
            cur = stack.pop()
            if isinstance(cur, ast.NamedExpr):
                named_exprs.append(cur)
            elif isinstance(cur, ast.Call):
                calls.append(cur)
            children = [
                child
                for child in ast.iter_child_nodes(cur)
                if not isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
            ]
            if children:
                stack.extend(reversed(children))
        return named_exprs, calls

    def _check_calls_in_node(
        self,
        node: ast.AST,
        tainted_vars: set[str],
        assigned_literals: dict[str, list[str]],
        module_aliases: dict[str, str],
        function_aliases: dict[str, tuple[str, str]],
        request_names: set[str],
        argv_names: set[str],
        truthy_vars: set[str] | None = None,
    ) -> None:
        """Find and evaluate all Call nodes and NamedExpr nodes within an AST subtree."""
        named_exprs, calls = self._collect_calls_and_named_exprs(node)
        for named in named_exprs:
            if isinstance(named.target, ast.Name):
                is_t = is_expr_tainted(
                    named.value, tainted_vars, request_names, argv_names, module_aliases
                )
                lits = extract_literal_strings(named.value, assigned_literals)
                self._assign_target(named.target, is_t, lits, tainted_vars, assigned_literals)
                if not is_t and _is_dynamic_sql_param_expr(
                    named.value, self._param_vars, self._param_sql_vars
                ):
                    self._param_sql_vars.add(named.target.id)

        for call in calls:
            self._record_call_taint_edges(
                call,
                tainted_vars,
                request_names,
                argv_names,
                module_aliases,
            )
            # 1. SQL Injection check
            self._evaluate_sql_sink(
                call,
                tainted_vars,
                assigned_literals,
                request_names,
                argv_names,
                module_aliases,
            )
            # 2. Shell Command Injection check
            self._evaluate_shell_sink(
                call,
                tainted_vars,
                module_aliases,
                function_aliases,
                request_names,
                argv_names,
                truthy_vars,
            )
            # 3. Code Injection (eval/exec) check
            self._evaluate_code_sink(
                call,
                tainted_vars,
                module_aliases,
                function_aliases,
                request_names,
                argv_names,
            )
            # 4. Unsafe Deserialization (pickle/yaml/marshal) check
            self._evaluate_deser_sink(
                call,
                tainted_vars,
                module_aliases,
                function_aliases,
                request_names,
                argv_names,
            )

    def _resolve_call_target(
        self, call: ast.Call
    ) -> tuple[str, ast.FunctionDef | ast.AsyncFunctionDef, bool] | None:
        """Resolve a Call node to (qualified_name, function_def, skip_first_self) if in-module."""
        fn_name: str | None = None
        skip_first = False
        if isinstance(call.func, ast.Name):
            fn_name = call.func.id
        elif isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name):
            recv = call.func.value.id
            if recv in ("self", "cls") and self._current_class_name:
                fn_name = f"{self._current_class_name}.{call.func.attr}"
                skip_first = True
            elif recv in self._var_class_types:
                fn_name = f"{self._var_class_types[recv]}.{call.func.attr}"
                skip_first = True
            elif recv in self._class_names:
                fn_name = f"{recv}.{call.func.attr}"
                skip_first = True

        if fn_name is None or fn_name not in self._func_defs:
            return None
        return fn_name, self._func_defs[fn_name], skip_first

    def _is_helper_call_tainted(
        self,
        call: ast.Call,
        tainted_vars: set[str],
        request_names: set[str],
        argv_names: set[str],
        module_aliases: dict[str, str],
    ) -> bool:
        """Return True if a call to an in-module helper returns tainted data."""
        resolved = self._resolve_call_target(call)
        if resolved is None:
            return False
        fn_name, fn_def, skip_first = resolved
        if self._func_returns_tainted.get(fn_name):
            return True
        param_deps = self._func_return_param_deps.get(fn_name)
        if not param_deps:
            return False

        pos_params = list(fn_def.args.posonlyargs) + list(fn_def.args.args)
        if skip_first and pos_params and pos_params[0].arg in ("self", "cls"):
            pos_params = pos_params[1:]

        for idx, arg in enumerate(call.args):
            if (
                idx < len(pos_params)
                and pos_params[idx].arg in param_deps
                and self._is_expr_tainted(
                    arg, tainted_vars, request_names, argv_names, module_aliases
                )
            ):
                return True
        return any(
            kw.arg in param_deps
            and self._is_expr_tainted(
                kw.value, tainted_vars, request_names, argv_names, module_aliases
            )
            for kw in call.keywords
        )

    def _is_expr_tainted(
        self,
        expr: ast.AST | None,
        tainted_vars: set[str],
        request_names: set[str],
        argv_names: set[str],
        module_aliases: dict[str, str],
    ) -> bool:
        """Check expression taint including in-module helper return summaries."""
        return is_expr_tainted(
            expr,
            tainted_vars,
            request_names,
            argv_names,
            module_aliases,
            helper_call_tainted=lambda c: self._is_helper_call_tainted(
                c, tainted_vars, request_names, argv_names, module_aliases
            ),
        )

    def _record_call_taint_edges(
        self,
        call: ast.Call,
        tainted_vars: set[str],
        request_names: set[str],
        argv_names: set[str],
        module_aliases: dict[str, str],
    ) -> None:
        """Record tainted arguments passed to same-module helper functions."""
        resolved = self._resolve_call_target(call)
        if resolved is None:
            return
        fn_name, fn_def, skip_first = resolved
        pos_params = list(fn_def.args.posonlyargs) + list(fn_def.args.args)
        if skip_first and pos_params and pos_params[0].arg in ("self", "cls"):
            pos_params = pos_params[1:]

        target_tainted = self._callee_tainted_params.setdefault(fn_name, set())
        for idx, arg in enumerate(call.args):
            if idx < len(pos_params) and self._is_expr_tainted(
                arg, tainted_vars, request_names, argv_names, module_aliases
            ):
                target_tainted.add(pos_params[idx].arg)

        valid_names = {
            a.arg
            for a in (
                list(fn_def.args.posonlyargs)
                + list(fn_def.args.args)
                + list(fn_def.args.kwonlyargs)
            )
        }
        for kw in call.keywords:
            if (
                kw.arg
                and kw.arg in valid_names
                and self._is_expr_tainted(
                    kw.value, tainted_vars, request_names, argv_names, module_aliases
                )
            ):
                target_tainted.add(kw.arg)

    def _evaluate_sql_sink(
        self,
        call: ast.Call,
        tainted_vars: set[str],
        assigned_literals: dict[str, list[str]],
        request_names: set[str],
        argv_names: set[str],
        module_aliases: dict[str, str],
    ) -> None:
        """Evaluate if call is a vulnerable SQL injection sink."""
        if not isinstance(call.func, ast.Attribute):
            return

        method = call.func.attr
        if method not in ("execute", "executemany", "executescript", "raw", "query"):
            return

        # Extract query argument
        query_arg: ast.AST | None = None
        if call.args:
            query_arg = call.args[0]
        elif call.keywords:
            for kw in call.keywords:
                if kw.arg in ("operation", "query", "sql", "statement", "raw_query", "stmt"):
                    query_arg = kw.value
                    break

        if query_arg is None:
            return

        raw_query_arg = query_arg
        query_arg = _unwrap_sql_query_arg(query_arg)
        was_text_wrapped = query_arg is not raw_query_arg

        # Check receiver & query keyword false-positive controls
        try:
            receiver_str = ast.unparse(call.func.value).lower()
        except Exception:
            receiver_str = ""

        tokens = set(re.split(r"[._]", receiver_str))

        query_literals = extract_literal_strings(query_arg, assigned_literals)
        if isinstance(query_arg, ast.Call):
            resolved_q = self._resolve_call_target(query_arg)
            if resolved_q is not None:
                query_literals.extend(self._func_return_literals.get(resolved_q[0], ()))
        combined_text = " ".join(query_literals).upper()
        has_sql_keyword = any(re.search(r"\b" + kw + r"\b", combined_text) for kw in SQL_KEYWORDS)

        if has_sql_keyword:
            # Explicit SQL keyword present (e.g. SELECT, INSERT, etc.)
            pass
        elif (
            method != "query"
            and not query_literals
            and (bool(tokens & STRONG_DB_RECEIVERS) or was_text_wrapped)
        ):
            # Dynamic query variable without literal strings, passed to strong DB receiver or text()
            pass
        else:
            # Query has literal strings without SQL keywords, or query has no literals
            # and receiver is not a strong DB receiver.
            return

        expr_tainted = self._is_expr_tainted(
            query_arg, tainted_vars, request_names, argv_names, module_aliases
        )
        if expr_tainted and _is_sql_sanitized_expr(query_arg):
            expr_tainted = False
        param_sql_interpolated = (
            not expr_tainted
            and has_sql_keyword
            and _is_dynamic_sql_param_expr(query_arg, self._param_vars, self._param_sql_vars)
        )
        if not expr_tainted and not param_sql_interpolated:
            return

        col_offset = getattr(call, "col_offset", 0)
        call_key = (call.lineno, col_offset)
        if call_key in self._seen_sql_calls:
            if expr_tainted and call_key in self._sql_finding_by_key:
                existing = self._sql_finding_by_key[call_key]
                if existing.confidence != Confidence.HIGH or existing.severity != Severity.HIGH:
                    upgraded = dataclasses.replace(
                        existing, severity=Severity.HIGH, confidence=Confidence.HIGH
                    )
                    self._sql_finding_by_key[call_key] = upgraded
                    for idx, item in enumerate(self.sql_findings):
                        if item is existing:
                            self.sql_findings[idx] = upgraded
                            break
            return
        self._seen_sql_calls.add(call_key)

        evidence = self._format_evidence(call)
        fp = compute_fingerprint(
            rule_id="SAST001",
            file_path=self.file.rel_path,
            line_number=call.lineno,
            identity_hint=f"col:{col_offset}",
        )
        finding = Finding(
            rule_id="SAST001",
            title="Python SQL Injection",
            description=(
                "Unsanitized dynamic value formatted into SQL query string and executed by database driver."
            ),
            severity=Severity.HIGH if expr_tainted else Severity.MEDIUM,
            confidence=Confidence.HIGH if expr_tainted else Confidence.MEDIUM,
            category=FindingCategory.SAST,
            file_path=self.file.rel_path,
            line_number=call.lineno,
            evidence=evidence,
            impact=(
                "An attacker can manipulate SQL queries to bypass authentication, read or modify sensitive database records, or execute administrative operations."
            ),
            remediation=(
                "Use parameterized queries or prepared statements (e.g. cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))) instead of formatting strings."
            ),
            references=[
                "https://cwe.mitre.org/data/definitions/89.html",
                "https://owasp.org/www-community/attacks/SQL_Injection",
            ],
            fingerprint=fp,
            detected_by="caulk-engine",
            column=col_offset,
            content=self._normalized_content(call),
        )
        self._sql_finding_by_key[call_key] = finding
        self.sql_findings.append(finding)

    def _evaluate_shell_sink(
        self,
        call: ast.Call,
        tainted_vars: set[str],
        module_aliases: dict[str, str],
        function_aliases: dict[str, tuple[str, str]],
        request_names: set[str],
        argv_names: set[str],
        truthy_vars: set[str] | None = None,
    ) -> None:
        """Evaluate if call is a vulnerable command injection sink."""
        target_mod: str | None = None
        target_func: str | None = None

        if isinstance(call.func, ast.Attribute):
            target_func = call.func.attr
            if isinstance(call.func.value, ast.Name):
                target_mod = module_aliases.get(call.func.value.id, call.func.value.id)
        elif isinstance(call.func, ast.Name):
            func_name = call.func.id
            if func_name in function_aliases:
                target_mod, target_func = function_aliases[func_name]
            else:
                target_func = func_name

        if not target_func:
            return

        target = (target_mod or "", target_func)
        cmd_arg: ast.AST | None = None

        if target in ALWAYS_SHELL_SINKS:
            if call.args:
                cmd_arg = call.args[0]
            elif call.keywords:
                for kw in call.keywords:
                    if kw.arg in ("cmd", "command", "args"):
                        cmd_arg = kw.value
                        break

        elif target in SUBPROCESS_SHELL_SINKS:
            shell_true = False
            for kw in call.keywords:
                if kw.arg == "shell" and _is_truthy(kw.value, truthy_vars):
                    shell_true = True
                    break

            if not shell_true:
                return

            if call.args:
                cmd_arg = call.args[0]
            elif call.keywords:
                for kw in call.keywords:
                    if kw.arg == "args":
                        cmd_arg = kw.value
                        break
        else:
            return

        if cmd_arg is None:
            return

        def _is_shlex_quote(expr: ast.AST) -> bool:
            if not isinstance(expr, ast.Call):
                return False
            if isinstance(expr.func, ast.Attribute) and isinstance(expr.func.value, ast.Name):
                mod = module_aliases.get(expr.func.value.id, expr.func.value.id)
                return mod == "shlex" and expr.func.attr == "quote"
            if isinstance(expr.func, ast.Name):
                resolved = function_aliases.get(expr.func.id)
                return resolved == ("shlex", "quote")
            return False

        def _references_unsanitized_param(expr: ast.AST) -> bool:
            if _is_shlex_quote(expr):
                return False
            if isinstance(expr, ast.Name):
                return expr.id in self._param_vars
            if isinstance(expr, ast.JoinedStr):
                return any(
                    _references_unsanitized_param(v.value)
                    for v in expr.values
                    if isinstance(v, ast.FormattedValue)
                )
            if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Mod)):
                return _references_unsanitized_param(expr.left) or _references_unsanitized_param(
                    expr.right
                )
            if (
                isinstance(expr, ast.Call)
                and isinstance(expr.func, ast.Attribute)
                and expr.func.attr == "format"
            ):
                return any(_references_unsanitized_param(a) for a in expr.args) or any(
                    _references_unsanitized_param(kw.value) for kw in expr.keywords
                )
            if isinstance(expr, (ast.Tuple, ast.List, ast.Set)):
                return any(_references_unsanitized_param(e) for e in expr.elts)
            if isinstance(expr, ast.Dict):
                return any(v is not None and _references_unsanitized_param(v) for v in expr.values)
            return False

        is_tainted = is_expr_tainted(
            cmd_arg, tainted_vars, request_names, argv_names, module_aliases
        )
        is_param_only = not is_tainted and _references_unsanitized_param(cmd_arg)
        if not (is_tainted or is_param_only):
            return
        if _is_shlex_quote(cmd_arg):
            return

        col_offset = getattr(call, "col_offset", 0)
        call_key = (call.lineno, col_offset)
        existing = self._shell_finding_by_key.get(call_key)
        if existing is not None:
            if is_tainted and existing.severity == Severity.MEDIUM:
                idx = self.shell_findings.index(existing)
                upgraded = dataclasses.replace(
                    existing, severity=Severity.HIGH, confidence=Confidence.HIGH
                )
                self.shell_findings[idx] = upgraded
                self._shell_finding_by_key[call_key] = upgraded
            return
        self._seen_shell_calls.add(call_key)

        evidence = self._format_evidence(call)
        fp = compute_fingerprint(
            rule_id="SAST002",
            file_path=self.file.rel_path,
            line_number=call.lineno,
            identity_hint=f"col:{col_offset}",
        )
        finding = Finding(
            rule_id="SAST002",
            title="Command Injection via Shell Execution",
            description=(
                "Unsanitized dynamic value passed to shell execution function (e.g. os.system, subprocess with shell=True)."
            ),
            severity=Severity.HIGH if is_tainted else Severity.MEDIUM,
            confidence=Confidence.HIGH if is_tainted else Confidence.MEDIUM,
            category=FindingCategory.SAST,
            file_path=self.file.rel_path,
            line_number=call.lineno,
            evidence=evidence,
            impact=(
                "An attacker can inject arbitrary shell commands leading to complete host compromise, unauthorized file access, or lateral movement."
            ),
            remediation=(
                "Avoid shell=True and pass command arguments as a list of strings directly to subprocess.run or subprocess.Popen without invoking the shell."
            ),
            references=[
                "https://cwe.mitre.org/data/definitions/78.html",
                "https://owasp.org/www-community/attacks/Command_Injection",
            ],
            fingerprint=fp,
            detected_by="caulk-engine",
            column=col_offset,
            content=self._normalized_content(call),
        )
        self._shell_finding_by_key[call_key] = finding
        self.shell_findings.append(finding)

    def _evaluate_code_sink(
        self,
        call: ast.Call,
        tainted_vars: set[str],
        module_aliases: dict[str, str],
        function_aliases: dict[str, tuple[str, str]],
        request_names: set[str],
        argv_names: set[str],
    ) -> None:
        """Evaluate if call passes tainted or non-constant input to eval(), exec(), or compile()."""
        if id(call) in self._suppressed_nested_code_calls:
            return

        target_mod: str | None = None
        target_func: str | None = None

        if isinstance(call.func, ast.Name):
            fname = call.func.id
            if fname in function_aliases:
                target_mod, target_func = function_aliases[fname]
            elif fname in self._module_rebound_builtins:
                return
            else:
                target_func = fname
        elif isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name):
            target_mod = module_aliases.get(call.func.value.id, call.func.value.id)
            target_func = call.func.attr

        if target_func not in ("eval", "exec", "compile"):
            return
        if target_mod not in (None, "", "builtins"):
            return

        code_arg: ast.AST | None = call.args[0] if call.args else None
        if code_arg is None:
            for kw in call.keywords:
                if kw.arg == "source":
                    code_arg = kw.value
                    break
        if code_arg is None:
            return

        taint_target = code_arg
        if isinstance(code_arg, ast.Call):
            inner_mod: str | None = None
            inner_func: str | None = None
            if isinstance(code_arg.func, ast.Name):
                if code_arg.func.id in function_aliases:
                    inner_mod, inner_func = function_aliases[code_arg.func.id]
                elif code_arg.func.id not in self._module_rebound_builtins:
                    inner_func = code_arg.func.id
            elif isinstance(code_arg.func, ast.Attribute) and isinstance(
                code_arg.func.value, ast.Name
            ):
                inner_mod = module_aliases.get(code_arg.func.value.id, code_arg.func.value.id)
                inner_func = code_arg.func.attr
            if inner_func in ("compile", "eval", "exec") and inner_mod in (None, "", "builtins"):
                inner_arg = code_arg.args[0] if code_arg.args else None
                if inner_arg is None:
                    for kw in code_arg.keywords:
                        if kw.arg == "source":
                            inner_arg = kw.value
                            break
                if inner_arg is not None:
                    taint_target = inner_arg

        is_tainted = is_expr_tainted(
            code_arg, tainted_vars, request_names, argv_names, module_aliases
        ) or (
            taint_target is not code_arg
            and is_expr_tainted(
                taint_target, tainted_vars, request_names, argv_names, module_aliases
            )
        )
        is_const = isinstance(code_arg, ast.Constant)
        if not is_tainted and is_const:
            return

        for sub in ast.walk(code_arg):
            if isinstance(sub, ast.Call) and sub is not call:
                self._suppressed_nested_code_calls.add(id(sub))

        col_offset = getattr(call, "col_offset", 0)
        call_key = (call.lineno, col_offset)
        existing_code = self._code_finding_by_key.get(call_key)
        if existing_code is not None:
            if is_tainted and existing_code.severity == Severity.MEDIUM:
                idx = self.code_findings.index(existing_code)
                upgraded_code = dataclasses.replace(
                    existing_code, severity=Severity.CRITICAL, confidence=Confidence.HIGH
                )
                self.code_findings[idx] = upgraded_code
                self._code_finding_by_key[call_key] = upgraded_code
            return
        self._seen_code_calls.add(call_key)

        evidence = self._format_evidence(call)
        fp = compute_fingerprint(
            rule_id="SAST003",
            file_path=self.file.rel_path,
            line_number=call.lineno,
            identity_hint=f"col:{col_offset}",
        )
        code_finding = Finding(
            rule_id="SAST003",
            title="Python Code Injection via eval/exec",
            description=(
                f"Unsanitized dynamic value passed to {target_func}(), enabling arbitrary Python code execution."
            ),
            severity=Severity.CRITICAL if is_tainted else Severity.MEDIUM,
            confidence=Confidence.HIGH if is_tainted else Confidence.MEDIUM,
            category=FindingCategory.SAST,
            file_path=self.file.rel_path,
            line_number=call.lineno,
            evidence=evidence,
            impact=(
                "An attacker can execute arbitrary Python code in the application process, "
                "compromising the host, secrets, and connected databases."
            ),
            remediation=(
                "Avoid eval() and exec() on untrusted input. Use ast.literal_eval() for safe "
                "data parsing, or explicit dispatch tables/parsers."
            ),
            references=[
                "https://cwe.mitre.org/data/definitions/95.html",
                "https://docs.python.org/3/library/ast.html#ast.literal_eval",
            ],
            fingerprint=fp,
            detected_by="caulk-engine",
            column=col_offset,
            content=self._normalized_content(call),
        )
        self._code_finding_by_key[call_key] = code_finding
        self.code_findings.append(code_finding)

    def _is_local_safe_yaml_loader(
        self,
        class_name: str,
        module_aliases: dict[str, str],
        function_aliases: dict[str, tuple[str, str]],
        _visited: set[str] | None = None,
    ) -> bool:
        """Return True if class_name is a local class transitively inheriting a safe YAML loader."""
        safe_loaders = {"SafeLoader", "CSafeLoader", "BaseLoader"}
        visited = _visited if _visited is not None else set()
        if class_name in visited or class_name not in self._local_class_bases:
            return False
        visited.add(class_name)
        for base in self._local_class_bases[class_name]:
            if isinstance(base, ast.Name):
                if base.id in function_aliases:
                    mod, sym = function_aliases[base.id]
                    if mod == "yaml" and sym in safe_loaders:
                        return True
                elif base.id in safe_loaders or (
                    base.id in self._local_class_bases
                    and self._is_local_safe_yaml_loader(
                        base.id, module_aliases, function_aliases, visited
                    )
                ):
                    return True
            elif isinstance(base, ast.Attribute) and isinstance(base.value, ast.Name):
                target_mod = module_aliases.get(base.value.id, base.value.id)
                if target_mod == "yaml" and base.attr in safe_loaders:
                    return True
        return False

    def _evaluate_deser_sink(
        self,
        call: ast.Call,
        tainted_vars: set[str],
        module_aliases: dict[str, str],
        function_aliases: dict[str, tuple[str, str]],
        request_names: set[str],
        argv_names: set[str],
    ) -> None:
        """Evaluate if call performs unsafe deserialization (pickle/marshal/yaml.load)."""
        target_mod: str | None = None
        target_func: str | None = None

        if isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name):
            target_mod = module_aliases.get(call.func.value.id, call.func.value.id)
            target_func = call.func.attr
        elif isinstance(call.func, ast.Name):
            fname = call.func.id
            if fname in function_aliases:
                target_mod, target_func = function_aliases[fname]

        if not target_mod or not target_func:
            return

        is_unsafe_yaml = False
        is_tainted_pickle = False
        is_nontainted_pickle = False

        if target_mod == "yaml" and target_func == "load":
            safe_loaders = {"SafeLoader", "CSafeLoader", "BaseLoader"}
            loader_node: ast.AST | None = call.args[1] if len(call.args) >= 2 else None
            if loader_node is None:
                for kw in call.keywords:
                    if kw.arg == "Loader":
                        loader_node = kw.value
                        break

            has_safe_loader = False
            if loader_node is not None:
                loader_name = ""
                if isinstance(loader_node, ast.Name):
                    if loader_node.id in function_aliases:
                        loader_name = function_aliases[loader_node.id][1]
                    else:
                        loader_name = loader_node.id
                elif isinstance(loader_node, ast.Attribute):
                    loader_name = loader_node.attr
                if loader_name in safe_loaders or (
                    isinstance(loader_node, ast.Name)
                    and self._is_local_safe_yaml_loader(
                        loader_node.id, module_aliases, function_aliases
                    )
                ):
                    has_safe_loader = True
            if not has_safe_loader:
                is_unsafe_yaml = True
        elif (target_mod in ("pickle", "_pickle", "cPickle", "marshal")) and target_func in (
            "load",
            "loads",
        ):
            data_arg = call.args[0] if call.args else None
            if data_arg is not None:
                is_const = isinstance(data_arg, ast.Constant) or (
                    isinstance(data_arg, ast.Call)
                    and isinstance(data_arg.func, ast.Name)
                    and data_arg.func.id == "bytes"
                    and all(isinstance(a, ast.Constant) for a in data_arg.args)
                )
                if is_expr_tainted(
                    data_arg, tainted_vars, request_names, argv_names, module_aliases
                ):
                    is_tainted_pickle = True
                elif not is_const:
                    is_nontainted_pickle = True
        else:
            return

        if not (is_unsafe_yaml or is_tainted_pickle or is_nontainted_pickle):
            return

        col_offset = getattr(call, "col_offset", 0)
        call_key = (call.lineno, col_offset)
        existing_deser = self._deser_finding_by_key.get(call_key)
        if existing_deser is not None:
            if (is_unsafe_yaml or is_tainted_pickle) and existing_deser.severity == Severity.MEDIUM:
                idx = self.deser_findings.index(existing_deser)
                upgraded_deser = dataclasses.replace(
                    existing_deser, severity=Severity.HIGH, confidence=Confidence.HIGH
                )
                self.deser_findings[idx] = upgraded_deser
                self._deser_finding_by_key[call_key] = upgraded_deser
            return
        self._seen_deser_calls.add(call_key)

        evidence = self._format_evidence(call)
        fp = compute_fingerprint(
            rule_id="SAST004",
            file_path=self.file.rel_path,
            line_number=call.lineno,
            identity_hint=f"col:{col_offset}",
        )
        deser_sev = Severity.HIGH if (is_unsafe_yaml or is_tainted_pickle) else Severity.MEDIUM
        deser_conf = Confidence.HIGH if (is_unsafe_yaml or is_tainted_pickle) else Confidence.MEDIUM
        deser_finding = Finding(
            rule_id="SAST004",
            title="Unsafe Deserialization",
            description=(
                "Unsafe deserialization call (pickle/marshal on untrusted input or yaml.load without SafeLoader)."
            ),
            severity=deser_sev,
            confidence=deser_conf,
            category=FindingCategory.SAST,
            file_path=self.file.rel_path,
            line_number=call.lineno,
            evidence=evidence,
            impact=(
                "Deserializing untrusted payloads with pickle, marshal, or unsafe YAML loaders "
                "allows attackers to trigger arbitrary code execution."
            ),
            remediation=(
                "Use JSON (json.loads) for untrusted data, or yaml.safe_load() / Loader=yaml.SafeLoader for YAML."
            ),
            references=[
                "https://cwe.mitre.org/data/definitions/502.html",
                "https://pyyaml.org/wiki/PyYAMLDocumentation",
            ],
            fingerprint=fp,
            detected_by="caulk-engine",
            column=col_offset,
            content=self._normalized_content(call),
        )
        self._deser_finding_by_key[call_key] = deser_finding
        self.deser_findings.append(deser_finding)

    def _normalized_content(self, call: ast.Call) -> str:
        """Return untruncated whitespace-normalized AST expression for baseline fingerprinting."""
        try:
            return " ".join(ast.unparse(call).split())
        except Exception:
            if 0 < call.lineno <= len(self.lines):
                end_lineno = getattr(call, "end_lineno", call.lineno) or call.lineno
                snippet_lines = [self.lines[i].strip() for i in range(call.lineno - 1, end_lineno)]
                return " ".join(snippet_lines)
            return "sink_call(...)"

    def _format_evidence(self, call: ast.Call) -> str:
        """Create bounded, safe evidence snippet for finding reporting."""
        raw_snippet = ""
        try:
            unparsed = ast.unparse(call)
            raw_snippet = " ".join(unparsed.split())
        except Exception:
            pass

        if not raw_snippet:
            if 0 < call.lineno <= len(self.lines):
                end_lineno = getattr(call, "end_lineno", call.lineno) or call.lineno
                max_lines = min(end_lineno, call.lineno + 2)
                snippet_lines = [self.lines[i].strip() for i in range(call.lineno - 1, max_lines)]
                raw_snippet = " ".join(snippet_lines)
            else:
                raw_snippet = "sink_call(...)"

        if len(raw_snippet) > 120:
            raw_snippet = raw_snippet[:117] + "..."

        return sanitize_evidence(raw_snippet)


def run_sast_analysis(
    file: DiscoveredFile, context: ScanContext
) -> tuple[list[Finding], list[Finding]]:
    """Execute SAST analysis on a file, caching results in ScanContext for efficiency."""
    if file.path in context._sast_cache:
        sql, shell = context._sast_cache[file.path]
        return list(sql), list(shell)

    tree = context.get_ast(file)
    if tree is None:
        context._sast_cache[file.path] = ([], [])
        context._sast_ext_cache[file.path] = ([], [])
        return ([], [])

    analyzer = PythonASTSecurityAnalyzer(file, context)
    sql_findings, shell_findings = analyzer.analyze(tree)
    context._sast_cache[file.path] = (list(sql_findings), list(shell_findings))
    context._sast_ext_cache[file.path] = (
        list(analyzer.code_findings),
        list(analyzer.deser_findings),
    )
    return list(sql_findings), list(shell_findings)


def run_extended_sast_analysis(
    file: DiscoveredFile, context: ScanContext
) -> tuple[list[Finding], list[Finding]]:
    """Return SAST003 (code injection) and SAST004 (unsafe deserialization) findings."""
    if file.path not in context._sast_ext_cache:
        run_sast_analysis(file, context)
    code_f, deser_f = context._sast_ext_cache.get(file.path, ([], []))
    return list(code_f), list(deser_f)


class SQLInjectionRule(Rule):
    """Detects SQL queries dynamically constructed with unsanitized dynamic inputs."""

    rule_id = "SAST001"
    title = "Python SQL Injection"
    description = (
        "Unsanitized dynamic value formatted into SQL query string and executed by database driver."
    )
    severity = Severity.HIGH
    confidence = Confidence.HIGH
    category = FindingCategory.SAST
    impact = "An attacker can manipulate SQL queries to bypass authentication, read or modify sensitive database records, or execute administrative operations."
    remediation = "Use parameterized queries or prepared statements (e.g. cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))) instead of formatting strings."
    references = [
        "https://cwe.mitre.org/data/definitions/89.html",
        "https://owasp.org/www-community/attacks/SQL_Injection",
    ]
    file_patterns = ["*.py"]
    supported_ecosystems: list[str] = []

    def scan_file(self, file: DiscoveredFile, context: ScanContext) -> list[Finding]:
        sql_findings, _ = run_sast_analysis(file, context)
        return list(sql_findings)


class ShellCommandInjectionRule(Rule):
    """Detects shell commands dynamically constructed with unsanitized inputs."""

    rule_id = "SAST002"
    title = "Command Injection via Shell Execution"
    description = "Unsanitized dynamic value passed to shell execution function (e.g. os.system, subprocess with shell=True)."
    severity = Severity.HIGH
    confidence = Confidence.HIGH
    category = FindingCategory.SAST
    impact = "An attacker can inject arbitrary shell commands leading to complete host compromise, unauthorized file access, or lateral movement."
    remediation = "Avoid shell=True and pass command arguments as a list of strings directly to subprocess.run or subprocess.Popen without invoking the shell."
    references = [
        "https://cwe.mitre.org/data/definitions/78.html",
        "https://owasp.org/www-community/attacks/Command_Injection",
    ]
    file_patterns = ["*.py"]
    supported_ecosystems: list[str] = []

    def scan_file(self, file: DiscoveredFile, context: ScanContext) -> list[Finding]:
        _, shell_findings = run_sast_analysis(file, context)
        return list(shell_findings)


class CodeInjectionRule(Rule):
    """Detects untrusted input reaching eval() or exec()."""

    rule_id = "SAST003"
    title = "Python Code Injection via eval/exec"
    description = (
        "Unsanitized dynamic value passed to eval() or exec(), enabling arbitrary code execution."
    )
    severity = Severity.CRITICAL
    confidence = Confidence.HIGH
    category = FindingCategory.SAST
    impact = "An attacker can execute arbitrary Python code in the application process."
    remediation = (
        "Avoid eval() and exec() on untrusted input. Use ast.literal_eval() for safe data parsing."
    )
    references = [
        "https://cwe.mitre.org/data/definitions/95.html",
        "https://docs.python.org/3/library/ast.html#ast.literal_eval",
    ]
    file_patterns = ["*.py"]
    supported_ecosystems: list[str] = []

    def scan_file(self, file: DiscoveredFile, context: ScanContext) -> list[Finding]:
        code_findings, _ = run_extended_sast_analysis(file, context)
        return list(code_findings)


class UnsafeDeserializationRule(Rule):
    """Detects unsafe pickle/marshal deserialization or yaml.load without SafeLoader."""

    rule_id = "SAST004"
    title = "Unsafe Deserialization"
    description = "Unsafe deserialization call (pickle/marshal on untrusted input or yaml.load without SafeLoader)."
    severity = Severity.HIGH
    confidence = Confidence.HIGH
    category = FindingCategory.SAST
    impact = "Deserializing untrusted payloads with pickle, marshal, or unsafe YAML loaders allows arbitrary code execution."
    remediation = "Use json.loads() for untrusted data, or yaml.safe_load() / Loader=yaml.SafeLoader for YAML."
    references = [
        "https://cwe.mitre.org/data/definitions/502.html",
        "https://pyyaml.org/wiki/PyYAMLDocumentation",
    ]
    file_patterns = ["*.py"]
    supported_ecosystems: list[str] = []

    def scan_file(self, file: DiscoveredFile, context: ScanContext) -> list[Finding]:
        _, deser_findings = run_extended_sast_analysis(file, context)
        return list(deser_findings)
