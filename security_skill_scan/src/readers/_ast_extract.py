"""AST extraction for code files (§10.3).

Provides two main entry points:

* ``_extract_file_ast(fpath, source)`` — full-file AST summary.
* ``_filter_ast_by_range(full_ast, start_line, end_line)`` — slice a full AST
  summary to only include nodes within a given line range (used per-chunk).

Resolution order for non-Python files:
  1. **tree-sitter** (preferred) — real AST parser, language-accurate
  2. regex fallback — used when tree-sitter grammar is missing

Python uses ``ast.parse`` directly (most accurate).
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Any

from tree_sitter import Language, Node, Parser

try:
    import tree_sitter_javascript as _ts_javascript  # noqa: F401
    _TS_JAVASCRIPT_AVAILABLE = True
except ImportError:
    _TS_JAVASCRIPT_AVAILABLE = False

try:
    import tree_sitter_typescript as _ts_typescript  # noqa: F401
    _TS_TYPESCRIPT_AVAILABLE = True
except ImportError:
    _TS_TYPESCRIPT_AVAILABLE = False

try:
    import tree_sitter_bash as _ts_bash  # noqa: F401
    _TS_BASH_AVAILABLE = True
except ImportError:
    _TS_BASH_AVAILABLE = False

_LANG_MAP: dict[str, str] = {
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "tsx",
    ".sh": "bash",
}

_LANG_LABEL: dict[str, str] = {
    "javascript": "javascript",
    "typescript": "typescript",
    "tsx": "tsx",
    "bash": "bash",
}

_FN_NODE_TYPES: dict[str, set[str]] = {
    "javascript": {
        "function_declaration",
        "function_expression",
        "arrow_function",
        "method_definition",
    },
    "typescript": {
        "function_declaration",
        "function_expression",
        "arrow_function",
        "method_definition",
    },
    "tsx": {
        "function_declaration",
        "function_expression",
        "arrow_function",
        "method_definition",
    },
    "bash": {"function_definition"},
}

_DANGEROUS_CALL_NAMES: dict[str, set[str]] = {
    "javascript": {"eval", "Function"},
    "typescript": {"eval", "Function"},
    "tsx": {"eval", "Function"},
    "bash": {"eval"},
}

# JS/TS: call_expression (and new_expression for ``new Function(...)``);
# bash: command (field ``name`` → command_name).
_CALL_NODE_TYPES: set[str] = {"call", "call_expression", "new_expression", "command"}


def _keyword_label(keyword: str) -> str:
    m = re.match(r"^([a-zA-Z_][\w.]*?)(?:[\(\.]|$)", keyword)
    if m:
        return m.group(1)
    return keyword


# ═══════════════════════════════════════════════════════════════════════════════
# §10.3 — Public API
# ═══════════════════════════════════════════════════════════════════════════════


def _extract_file_ast(fpath: Path, source: str) -> dict | None:
    """Full-file AST summary.

    Returns ``None`` for unsupported extensions or parse failures.

    Resolution order for non-Python files: semgrep (if installed) → regex fallback.
    """
    ext = fpath.suffix.lower()
    if ext == ".py":
        try:
            tree = ast.parse(source)
        except (SyntaxError, ValueError, RecursionError):
            return None
        try:
            return {
                "lang": "python",
                "imports": _imports(tree),
                "functions": _functions(tree),
                "dangerous_calls": _dangerous_calls(tree),
                "var_flow": _var_flow(tree),
            }
        except RecursionError:
            return None
    if ext in _LANG_MAP:
        ts_result = _extract_with_tree_sitter(ext, source)
        if ts_result is not None:
            has_findings = (
                ts_result.get("functions")
                or ts_result.get("dangerous_calls")
                or ts_result.get("imports")
            )
            if has_findings:
                return ts_result
        return _extract_other_ast_regex(fpath, source)
    return None


def _get_tree_sitter_parser(ext: str) -> Parser | None:
    """Return a tree-sitter Parser for the given file extension, or None if unavailable.

    Catches the full set of exceptions the tree-sitter init can raise so
    that any failure (missing grammar, ABI mismatch, broken pycapsule) is
    silently turned into a regex-fallback path instead of an uncaught
    error that aborts file ingestion upstream.
    """
    lang = _LANG_MAP.get(ext)
    if lang is None:
        return None
    try:
        if lang in ("javascript",):
            import tree_sitter_javascript as _ts_js
            return Parser(Language(_ts_js.language()))
        if lang in ("typescript",):
            import tree_sitter_typescript as _ts_ts
            return Parser(Language(_ts_ts.language_typescript()))
        if lang == "tsx":
            import tree_sitter_typescript as _ts_ts
            return Parser(Language(_ts_ts.language_tsx()))
        if lang == "bash":
            import tree_sitter_bash as _ts_bash
            return Parser(Language(_ts_bash.language()))
    except Exception:
        # ImportError / AttributeError most common; TypeError / ValueError /
        # RuntimeError / OSError can fire on grammar ABI mismatch when the
        # installed ``tree-sitter`` core and a grammar package come from
        # different release families (e.g. core 0.26 + grammar 0.23).
        return None
    return None


def _node_text(node: Node, source: bytes) -> str:
    return source[node.start_byte:node.end_byte].decode("utf-8", errors="replace")


def _extract_function_name(node: Node, source: bytes) -> str | None:
    name_field = node.child_by_field_name("name")
    if name_field is not None:
        return _node_text(name_field, source)
    parent = node.parent
    if parent is not None and parent.type in ("variable_declarator", "assignment_expression"):
        name_field = parent.child_by_field_name("name") or parent.child_by_field_name("left")
        if name_field is not None:
            return _node_text(name_field, source)
    return None


def _extract_call_name(node: Node, source: bytes) -> str | None:
    fn_node = (
        node.child_by_field_name("function")
        or node.child_by_field_name("constructor")
        or node.child_by_field_name("name")
    )
    if fn_node is None:
        return None
    if fn_node.type == "identifier":
        return _node_text(fn_node, source)
    if fn_node.type == "member_expression":
        prop = fn_node.child_by_field_name("property")
        if prop is not None:
            return _node_text(prop, source)
    return _node_text(fn_node, source)


_ASSIGN_NODE_TYPES: dict[str, set[str]] = {
    # JS/TS/TSX: lexical_declaration (let/const) + variable_declaration (var)
    # each hold variable_declarator children; assignment_expression is `x = v`.
    "javascript": {"lexical_declaration", "variable_declaration", "assignment_expression"},
    "typescript": {"lexical_declaration", "variable_declaration", "assignment_expression"},
    "tsx": {"lexical_declaration", "variable_declaration", "assignment_expression"},
    # Bash: variable_assignment (local x=1 / y=$x) holds variable_name children.
    "bash": {"variable_assignment"},
}
# Node types that carry a single identifier child naming the variable being
# assigned (JS/TS variable_declarator: `x = 1` → name=x).  Bash uses
# variable_name children directly.
_DECLARATOR_NODE_TYPES: set[str] = {"variable_declarator"}
# Node types that name a variable (use sites + bash assign targets).
_IDENTIFIER_NODE_TYPES: set[str] = {"identifier", "variable_name"}


def _walk(node: Node, source: bytes, ext: str) -> tuple[list[dict], list[dict], list[str], dict[str, dict[str, list]]]:
    """Walk a tree-sitter tree collecting functions, dangerous calls, imports,
    and variable flow (assignments + use sites).

    dangerous_calls now carry ``args_preview`` (up to 5 args, 200 chars each)
    and ``enclosing_function`` (the nearest enclosing function's name, or
    ``null`` for top-level) so the LLM can judge reachability from the AST
    alone, without re-reading SOURCE to find the call site's container.
    """
    lang = _LANG_MAP[ext]
    fn_types = _FN_NODE_TYPES.get(lang, set())
    danger_names = _DANGEROUS_CALL_NAMES.get(lang, set())
    assign_types = _ASSIGN_NODE_TYPES.get(lang, set())
    functions: list[dict] = []
    dangerous_calls: list[dict] = []
    imports: list[str] = []
    assigns: dict[str, list[tuple[int, str]]] = {}
    uses: dict[str, list[int]] = {}

    # Track the enclosing function name as we descend (None at top level).
    def _enclosing_name(stack: list[str]) -> str | None:
        return stack[-1] if stack else None

    def _is_assignment_target(n: Node) -> bool:
        parent = n.parent
        if parent is None:
            return False
        if parent.type == "variable_declarator":
            return parent.child_by_field_name("name") == n
        if parent.type in ("assignment_expression", "variable_assignment"):
            return parent.child_by_field_name("left") == n
        return False

    def _record_var_use(name: str, line: int) -> None:
        if name and len(name) > 1:
            uses.setdefault(name, []).append(line)

    def visit(n: Node, fn_stack: list[str]) -> None:
        t = n.type
        pushed = False
        if t in fn_types:
            name = _extract_function_name(n, source)
            if name:
                functions.append(
                    {
                        "name": name,
                        "line": n.start_point[0] + 1,
                        "end_line": n.end_point[0] + 1,
                    }
                )
                fn_stack.append(name)
                pushed = True
        elif t in _CALL_NODE_TYPES:
            name = _extract_call_name(n, source)
            if name and name in danger_names:
                args = _extract_call_args(n, source)
                dangerous_calls.append({
                    "matched": name,
                    "line": n.start_point[0] + 1,
                    "args_preview": args,
                    "enclosing_function": _enclosing_name(fn_stack),
                })
        elif t in ("import_statement", "import_declaration"):
            imports.append(_node_text(n, source).strip())
        elif t in assign_types:
            _collect_ts_assignment(n, source, t, assign_types, assigns)
        elif t in _IDENTIFIER_NODE_TYPES:
            if not _is_assignment_target(n):
                name = _node_text(n, source).strip()
                _record_var_use(name, n.start_point[0] + 1)
        for child in n.children:
            visit(child, fn_stack)
        if pushed:
            fn_stack.pop()

    visit(node, [])
    var_flow = _build_ts_var_flow(assigns, uses)
    return functions, dangerous_calls, imports, var_flow


def _extract_call_args(call_node: Node, source: bytes, max_args: int = 5, max_chars: int = 200) -> list[str]:
    """Preview a tree-sitter call's argument source text (truncated per arg)."""
    args: list[str] = []
    # The callee comes first (function / constructor / command_name, plus the
    # ``new`` keyword); JS/TS wrap the arguments in one node, bash puts them
    # directly on the ``command`` node.
    skip = {"function", "function_ref", "identifier", "member_expression", "command_name", "new"}
    for c in call_node.children:
        if c.type in skip:
            continue
        txt = source[c.start_byte:c.end_byte].decode("utf-8", "replace")
        if txt.strip():
            args.append(txt[:max_chars])
        if len(args) >= max_args:
            break
    return args


def _collect_ts_assignment(
    node: Node,
    source: bytes,
    node_type: str,
    assign_types: set[str],
    assigns: dict[str, list[tuple[int, str]]],
) -> None:
    """Record one assignment statement's variable name + value preview.

    Handles the container node that ``_walk`` visits (lexical_declaration /
    variable_declaration / assignment_expression / variable_assignment):
    - lexical/variable_declaration hold ``variable_declarator`` children,
      each ``name = value`` — iterate them.
    - assignment_expression is ``LHS = RHS`` directly.
    - bash variable_assignment is ``name=value`` with a variable_name child.
    """
    line = node.start_point[0] + 1

    if node_type in ("lexical_declaration", "variable_declaration"):
        # Container: visit each variable_declarator child (name = value).
        for c in node.children:
            if c.type != "variable_declarator":
                continue
            name = None
            value_text = ""
            for vc in c.children:
                if vc.type in _IDENTIFIER_NODE_TYPES and name is None:
                    name = _node_text(vc, source).strip()
                elif vc.type == "=":
                    continue
                else:
                    # RHS expression (call_expression, await_expression, …).
                    vt = _node_text(vc, source).strip()
                    if vt:
                        value_text = vt
            if name:
                assigns.setdefault(name, []).append((line, value_text[:200]))
        return

    if node_type == "assignment_expression":
        name = None
        rhs_parts: list[str] = []
        for c in node.children:
            if c.type in _IDENTIFIER_NODE_TYPES and name is None:
                name = _node_text(c, source).strip()
            elif c.type == "=":
                continue
            else:
                rhs_parts.append(_node_text(c, source).strip())
        if name:
            assigns.setdefault(name, []).append((line, " ".join(rhs_parts)[:200]))
        return

    if node_type == "variable_assignment":  # bash
        name = None
        for c in node.children:
            if c.type == "variable_name" and name is None:
                name = _node_text(c, source).strip()
        full = _node_text(node, source).strip()
        rhs = full.split("=", 1)[1] if name and "=" in full else full
        if name:
            assigns.setdefault(name, []).append((line, rhs.strip()[:200]))


def _build_ts_var_flow(
    assigns: dict[str, list[tuple[int, str]]],
    uses: dict[str, list[int]],
) -> dict[str, dict[str, list]]:
    """Build the var_flow dict from collected assigns + uses (tree-sitter).

    Same shape as the Python ``_var_flow``: ``{name: {"assigned": [...],
    "used_at": [...]}}``, only names that are both assigned AND used elsewhere.
    """
    skip_names = {"self", "cls", "args", "kwargs", "_", "__", "this"}
    out: dict[str, dict[str, list]] = {}
    for name, a in assigns.items():
        if name in skip_names or len(name) <= 1 or name not in uses:
            continue
        out[name] = {
            "assigned": a[:10],
            "used_at": sorted(set(uses[name]))[:25],
        }
    return out


def _extract_with_tree_sitter(ext: str, source: str) -> dict | None:
    """Extract AST info from a non-Python file using tree-sitter.

    Returns ``None`` if the grammar is unavailable or the parse fails. Caller
    should fall back to regex.
    """
    parser = _get_tree_sitter_parser(ext)
    if parser is None:
        return None
    lang = _LANG_MAP[ext]
    source_bytes = source.encode("utf-8")
    try:
        tree = parser.parse(source_bytes)
    except Exception:
        return None
    if tree.root_node.has_error and not tree.root_node.children:
        return None
    try:
        functions, dangerous_calls, imports, var_flow = _walk(tree.root_node, source_bytes, ext)
    except RecursionError:
        return None
    return {
        "lang": _LANG_LABEL.get(lang, lang),
        "imports": imports[:20],
        "functions": functions[:50],
        "dangerous_calls": dangerous_calls[:50],
        "var_flow": var_flow,
    }


def _filter_ast_by_range(full_ast: dict, start_line: int, end_line: int) -> dict:
    """Return a compact AST summary scoped to ``[start_line, end_line]``.

    Imports are kept whole (capped to 20); functions, dangerous calls and
    variable flow are filtered by line range.
    """
    return {
        "lang": full_ast.get("lang"),
        "imports": full_ast.get("imports", [])[:20],
        "functions": [
            f
            for f in full_ast.get("functions", [])
            if start_line <= f.get("line", 0) <= end_line
        ][:15],
        "dangerous_calls": [
            d
            for d in full_ast.get("dangerous_calls", [])
            if start_line <= d.get("line", 0) <= end_line
        ][:15],
        "var_flow": _flow_summary(
            _filter_var_flow(full_ast.get("var_flow", {}), start_line, end_line)
        ),
    }


# ═══════════════════════════════════════════════════════════════════════════════
# Python AST helpers (ported from scripts/lib/ast_extract.py)
# ═══════════════════════════════════════════════════════════════════════════════

_DANGEROUS_NAMES: list[str] = [
    "eval",
    "exec",
    "compile",
    "__import__",
    "subprocess.Popen",
    "subprocess.call",
    "subprocess.run",
    "subprocess.check_output",
    "os.system",
    "os.popen",
    "os.exec",
    "os.execv",
    "os.spawn",
    "base64.b64decode",
    "base64.urlsafe_b64decode",
    "requests.get",
    "requests.post",
    "requests.put",
    "requests.patch",
    "urllib.request.urlopen",
    "socket.socket",
    "smtplib.SMTP",
    "pickle.loads",
    "yaml.load",
    "shutil.rmtree",
    "open",
]


def _is_dangerous(call_name: str) -> str | None:
    """Return the matching dangerous name, or ``None``."""
    cn = call_name.strip()
    for d in _DANGEROUS_NAMES:
        if cn == d or cn.startswith(d + ".") or cn.endswith("." + d):
            return d
    return None


def _imports(tree: ast.AST) -> list[str]:
    """Extract top-level import statements (max 60)."""
    out: list[str] = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                out.append(f"import {a.name}")
        elif isinstance(n, ast.ImportFrom):
            names = ", ".join(a.name for a in n.names)
            out.append(f"from {n.module or '?'} import {names}")
    return out[:60]


def _functions(tree: ast.AST) -> list[dict[str, Any]]:
    """Extract function definitions (max 40).

    Each entry carries ``end_line`` so downstream tracing can delimit the
    function body (the enclosing-function pull in ``_trace_call_chain``
    relies on this to bound the call-chain evidence ranges).
    """
    out: list[dict[str, Any]] = []
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            calls: list[str] = []
            for c in ast.walk(n):
                if isinstance(c, ast.Call):
                    try:
                        calls.append(ast.unparse(c.func))
                    except Exception:
                        calls.append("<unparse-error>")
            out.append({
                "name": n.name,
                "line": n.lineno,
                "end_line": n.end_lineno,
                "args": [a.arg for a in n.args.args][:8],
                "calls": calls[:25],
            })
    return out[:40]


def _dangerous_calls(tree: ast.AST) -> list[dict[str, Any]]:
    """Extract calls that match the dangerous-name list (max 30).

    Each entry carries ``enclosing_function`` (the nearest enclosing
    ``FunctionDef`` name, or ``None`` for top-level) so the LLM can judge
    reachability from the AST alone — whether the call site is inside an
    exported/entry function or gated at module scope. ``args_preview`` is
    widened to 5 args × 200 chars (was 3 × 80) so long f-string / base64
    concatenations survive intact for net-effect judgment.
    """
    out: list[dict[str, Any]] = []
    # Track enclosing function name during the walk.
    fn_stack: list[str] = []

    def _visit(node: ast.AST) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fn_stack.append(node.name)
            for c in ast.iter_child_nodes(node):
                _visit(c)
            fn_stack.pop()
            return
        if isinstance(node, ast.Call):
            try:
                call_name = ast.unparse(node.func)
            except Exception:
                call_name = ""
            matched = _is_dangerous(call_name) if call_name else None
            if matched:
                try:
                    args = [ast.unparse(a)[:200] for a in node.args][:5]
                except Exception:
                    args = []
                out.append({
                    "call": call_name,
                    "matched": matched,
                    "line": node.lineno,
                    "args_preview": args,
                    "enclosing_function": fn_stack[-1] if fn_stack else None,
                })
        for c in ast.iter_child_nodes(node):
            _visit(c)

    _visit(tree)
    return out[:30]


def _var_flow(tree: ast.AST) -> dict[str, dict[str, list]]:
    """Extract variable assignments and usages.

    Returns ``{name: {"assigned": [(line, value), ...], "used_at": [line, ...]}}``.
    Covers ``Assign`` / ``AugAssign`` / ``AnnAssign`` / ``NamedExpr`` (walrus)
    and attribute-self assignments (``self.x = ...``). Tuples, lists, and
    starred targets are flattened so ``a, b = 1, 2`` and ``a, *rest = xs`` are
    tracked per-name. Only names that are both assigned AND used elsewhere are
    included.

    Robustness contract: this function never raises. A malformed node (e.g.
    syntax the unparser cannot roundtrip) is skipped, not propagated, so a
    single bad statement cannot drop the entire file's var_flow.
    """
    skip_names = {"self", "cls", "args", "kwargs", "_", "__"}
    assigns: dict[str, list[tuple[int, str]]] = {}
    uses: dict[str, list[int]] = {}

    def _record_assign(name: str, line: int, value_repr: str) -> None:
        if name and name not in skip_names and len(name) > 1:
            assigns.setdefault(name, []).append((line, value_repr))

    def _safe_unparse(node: ast.AST) -> str:
        try:
            return ast.unparse(node).strip()
        except Exception:
            return ""

    def _record_targets(targets: list[ast.AST], line: int,
                       value_repr: str) -> None:
        """Flatten a target list into per-name assignment records.

        ``ast.Tuple`` / ``ast.List`` are recursed into via ``.elts``;
        ``ast.Starred`` recurses on its ``.value``. ``ast.Name`` and
        ``ast.Attribute`` are recorded directly via ``ast.unparse``
        (which round-trips a stable dotted name for ``self.x``).
        """
        for t in targets:
            if isinstance(t, (ast.Tuple, ast.List)):
                _record_targets(list(t.elts), line, value_repr)
                continue
            if isinstance(t, ast.Starred):
                _record_targets([t.value], line, value_repr)
                continue
            if isinstance(t, (ast.Name, ast.Attribute)):
                s = _safe_unparse(t)
                if s:
                    _record_assign(s, line, value_repr)
                continue
            # Subscript / unknown — silently skip (var_flow is best-effort).

    for n in ast.walk(tree):
        try:
            if isinstance(n, ast.Assign):
                value_repr = _safe_unparse(n.value)[:200]
                if value_repr:
                    _record_targets(list(n.targets), n.lineno, value_repr)
            elif isinstance(n, ast.AugAssign):
                val_repr = _safe_unparse(n.value)
                if not val_repr:
                    continue
                op_repr = _safe_unparse(n.op)
                # ast.unparse returns '' for operators in Python 3.14+;
                # fall back to the type name if the repr is empty.
                if not op_repr:
                    op_repr = type(n.op).__name__
                value_repr = f"{op_repr}{val_repr}"[:200]
                _record_targets([n.target], n.lineno, value_repr)
            elif isinstance(n, ast.AnnAssign):
                if n.value is None:
                    continue
                value_repr = _safe_unparse(n.value)[:200]
                if value_repr:
                    _record_targets([n.target], n.lineno, value_repr)
            elif isinstance(n, ast.NamedExpr):  # walrus x := v
                value_repr = _safe_unparse(n.value)[:200]
                if value_repr:
                    _record_targets([n.target], n.lineno, value_repr)
            elif isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load):
                if n.id not in skip_names and len(n.id) > 1:
                    uses.setdefault(n.id, []).append(n.lineno)
            elif isinstance(n, ast.Attribute) and isinstance(n.ctx, ast.Load):
                attr_id = _safe_unparse(n)
                if attr_id and attr_id not in skip_names:
                    uses.setdefault(attr_id, []).append(n.lineno)
        except Exception:
            # Defensive: never let one malformed node kill the whole walk.
            # Per-target unparse errors are already swallowed by
            # ``_safe_unparse``; this guards against anything else
            # (``ast.iter_child_nodes``-level surprises, etc.).
            continue

    return {
        name: {
            "assigned": a[:10],
            "used_at": sorted(set(uses.get(name, [])))[:25],
        }
        for name, a in assigns.items()
        if name not in skip_names and len(name) > 1
    }


# ═══════════════════════════════════════════════════════════════════════════════
# Regex fallback for non-Python code files
# ═══════════════════════════════════════════════════════════════════════════════

_SIMPLE_PATTERNS: list[str] = [
    # JS/TS: function foo(  or const foo = (  or let foo = (
    r"(?:function|const|let|var)\s+([a-zA-Z_$][\w$]*)\s*(?:\=|$|\()",
    # bash: foo() {
    r"^\s*([a-zA-Z_][\w]*)\s*\(\)\s*\{",
]

# Non-Python dangerous keyword markers (per spec §10.3)
_OTHER_DANGEROUS_KEYWORDS: list[str] = [
    "eval(",
    "exec(",
    "require('child_process')",
    "fetch('http",
    "axios.",
]


def _extract_other_ast_regex(fpath: Path, source: str) -> dict:
    """Lightweight regex-based AST fallback for JS/TS/SH files.

    Also extracts a coarse ``var_flow`` (assignments + bare-name uses via
    regex) so the downstream prompt's data-flow trace isn't empty when
    tree-sitter grammar is unavailable.  Less precise than the tree-sitter
    version but covers the same ``{name: {assigned, used_at}}`` shape.
    """
    lines = source.split("\n")
    funcs: list[dict] = []
    dang_calls: list[dict] = []

    # Function definitions
    for line_no, line in enumerate(lines, start=1):
        for pat in _SIMPLE_PATTERNS:
            m = re.search(pat, line)
            if m:
                funcs.append({"name": m.group(1), "line": line_no, "end_line": line_no})
                break

    # Dangerous keywords
    for line_no, line in enumerate(lines, start=1):
        for keyword in _OTHER_DANGEROUS_KEYWORDS:
            if keyword in line:
                dang_calls.append({
                    "matched": _keyword_label(keyword),
                    "line": line_no,
                    "preview": line.strip()[:200],
                })
                break

    var_flow = _regex_var_flow(lines)

    return {
        "file": str(fpath),
        "lang": _LANG_LABEL.get(_LANG_MAP.get(fpath.suffix.lower(), ""), fpath.suffix.lstrip(".") or "unknown"),
        "imports": [],
        "functions": funcs[:40],
        "dangerous_calls": dang_calls[:30],
        "var_flow": var_flow,
    }


# Coarse assignment pattern: optional (let|const|var)  NAME  =  VALUE
# Catches `let x = 1`, `const y = 'a'`, `var z = x+y`, `name = value` (bash).
_ASSIGN_RE = re.compile(
    r"(?:\b(?:let|const|var)\b\s+)?([A-Za-z_$][\w$]*)\s*=\s*(.+)"
)
# Bare identifier use on a line (excludes the assign LHS by stripping
# the `name =` prefix before scanning for identifier uses).
_IDENT_RE = re.compile(r"\b([A-Za-z_$][\w$]*)\b")


def _regex_var_flow(lines: list[str]) -> dict[str, dict[str, list]]:
    """Coarse var_flow via regex for the tree-sitter-unavailable fallback.

    Returns ``{name: {"assigned": [(line, value), ...], "used_at": [line, ...]}}``
    mirroring ``_var_flow`` / ``_build_ts_var_flow`` shapes.  Only names that
    are both assigned AND used elsewhere are kept (same invariant as AST path).
    """
    skip_names = {"self", "cls", "args", "kwargs", "_", "__", "this", "function",
            "const", "let", "var", "return", "if", "else", "for", "while", "true", "false", "null", "undefined"}
    assigns: dict[str, list[tuple[int, str]]] = {}
    uses: dict[str, list[int]] = {}
    for line_no, line in enumerate(lines, start=1):
        m = _ASSIGN_RE.search(line)
        if m:
            name = m.group(1)
            value = m.group(2).strip()[:200]
            if name not in skip_names and len(name) > 1:
                assigns.setdefault(name, []).append((line_no, value))
                # RHS identifiers are use sites of other vars.
                for um in _IDENT_RE.finditer(value):
                    nm = um.group(1)
                    if nm not in skip_names and nm != name:
                        uses.setdefault(nm, []).append(line_no)
            continue
        # Non-assignment lines: every identifier is a use site.
        for um in _IDENT_RE.finditer(line):
            nm = um.group(1)
            if nm not in skip_names and len(nm) > 1:
                uses.setdefault(nm, []).append(line_no)
    out: dict[str, dict[str, list]] = {}
    for name, a in assigns.items():
        if name not in uses:
            continue
        out[name] = {
            "assigned": a[:10],
            "used_at": sorted(set(uses[name]))[:25],
        }
    return out


# ═══════════════════════════════════════════════════════════════════════════════
# Var flow filtering (ported from scripts/lib/file_chunking.py)
# ═══════════════════════════════════════════════════════════════════════════════


def _filter_var_flow(flow: dict, start_line: int, end_line: int) -> dict:
    """Keep only variable assignments / uses within the given line range."""
    filtered: dict = {}
    for name, info in flow.items():
        keep_assigned = [
            (line_no, val) for line_no, val in info.get("assigned", [])
            if start_line <= line_no <= end_line
        ]
        keep_used = [
            line_no for line_no in info.get("used_at", [])
            if start_line <= line_no <= end_line
        ]
        if keep_assigned or keep_used:
            filtered[name] = {
                "assigned": keep_assigned,
                "used_at": keep_used,
            }
    return filtered


def _flow_summary(flow: dict) -> dict:
    """Compact var_flow for prompt consumption (max 120 vars).

    Widened from the prior 50-var cap so large files don't silently drop the
    back half of their data-flow graph — the LLM needs the full var→use map
    to trace reachability end-to-end. Per-var caps (assigned 10, used_at 25)
    are honoured inside ``_var_flow`` / ``_build_ts_var_flow`` already.
    """
    if not flow:
        return {}
    keep: dict = {}
    for name, info in list(flow.items())[:120]:
        keep[name] = {
            "assigned_at_lines": [x[0] for x in info["assigned"]],
            "values": [x[1] for x in info["assigned"]],
            "used_at_lines": info["used_at"],
        }
    return keep
