# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Global signature map for Strategy A — header injection into chunked LLM processing.

Builds a compact map of top-level skill signatures (imports, functions, classes)
and provides helpers to inject them as a comment header into each chunk.

Usage::

    sig_map = build_signature_map(ctx)
    for path, chunks in ctx.chunks.items():
        for chunk in chunks:
            injected = apply_signature_injection(chunk, sig_map)
            # injected.content now has a header with all skill signatures
"""

from __future__ import annotations

import ast
import re as _re
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from tree_sitter import Node

from security_skill_scan.core.types import (
    CompressionStatus,
    FileChunk,
    SkillContext,
)
from security_skill_scan.readers._ast_extract import (
    _LANG_MAP,
    _extract_function_name,
    _get_tree_sitter_parser,
    _node_text,
)

# ─── Public types ─────────────────────────────────────────────────────────

SignatureKind = Literal["import", "function", "class", "method"]


@dataclass(frozen=True)
class Signature:
    """A single top-level signature extracted from a skill file."""

    kind: SignatureKind
    """``"import"`` | ``"function"`` | ``"class"`` | ``"method"``."""

    name: str
    """The declared name (identifier)."""

    file_path: str
    """Relative path within the skill directory."""

    line: int
    """1-based line number in the source file."""

    signature: str
    """One-line stub, e.g. ``"def foo(a: int) -> bool"`` or ``"class Bar(Base)"``."""


@dataclass(frozen=True)
class SignatureMap:
    """A compact global signature map of a skill."""

    signatures: list[Signature]
    """All extracted signatures across the skill."""

    header_text: str
    """Raw concatenation of ``signature`` fields (one per line, no comment markers)."""


# ─── Comment-style helpers ────────────────────────────────────────────────

_EXT_TO_LANG: dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "tsx",
    ".sh": "bash",
}

_COMMENT_PREFIX: dict[str, str] = {
    "python": "#",
    "javascript": "//",
    "typescript": "//",
    "tsx": "//",
    "bash": "#",
}

# Tree-sitter node types considered top-level for signature extraction.
_TS_TOP_LEVEL_TYPES: dict[str, frozenset[str]] = {
    "javascript": frozenset({
        "function_declaration", "class_declaration",
        "import_statement", "lexical_declaration", "export_statement",
    }),
    "typescript": frozenset({
        "function_declaration", "class_declaration",
        "import_statement", "import_declaration", "lexical_declaration",
        "export_statement",
    }),
    "tsx": frozenset({
        "function_declaration", "class_declaration",
        "import_statement", "import_declaration", "lexical_declaration",
        "export_statement",
    }),
    "bash": frozenset({"function_definition"}),
}

# Regex patterns for text-based fallback extraction.
_RE_FN = _re.compile(
    r"^(?:export\s+)?(?:function|const|let|var)\s+([a-zA-Z_$][\w$]*)"
)
_RE_SH_FN = _re.compile(r"^\s*([a-zA-Z_][\w]*)\s*\(\)")
_RE_CLASS = _re.compile(
    r"^\s*(?:export\s+)?class\s+([a-zA-Z_$][\w$]*)"
)
_RE_IMPORT = _re.compile(r"^\s*import\s+")


# ═══════════════════════════════════════════════════════════════════════════
# §1 — build_signature_map
# ═══════════════════════════════════════════════════════════════════════════


def build_signature_map(ctx: SkillContext) -> SignatureMap:
    """Walk all files in *ctx.chunks* and build a global ``SignatureMap``.

    For each code file with a recognised extension:
    - ``.py`` files use ``ast.parse`` for accurate top-level extraction.
    - ``.js`` / ``.ts`` / ``.tsx`` / ``.sh`` files try tree-sitter first,
      then fall back to text-based regex.
    """
    signatures: list[Signature] = []

    for rel_path in ctx.chunks:
        full_path = ctx.skill_path / rel_path
        ext = full_path.suffix.lower()

        if ext == ".py":
            sigs = _extract_python_signatures(full_path, rel_path)
        elif ext in _LANG_MAP:
            sigs = _extract_non_python_signatures(full_path, rel_path, ext)
        else:
            continue  # text / unknown — skip

        signatures.extend(sigs)

    header_text = "\n".join(s.signature for s in signatures)
    return SignatureMap(signatures=signatures, header_text=header_text)


# ═══════════════════════════════════════════════════════════════════════════
# §2 — Python extraction (ast.parse)
# ═══════════════════════════════════════════════════════════════════════════


def _extract_python_signatures(fpath: Path, rel_path: str) -> list[Signature]:
    """Top-level import / function / class extraction via ``ast.parse``."""
    try:
        source = fpath.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []

    signatures: list[Signature] = []
    source_lines = source.split("\n")

    for node in ast.iter_child_nodes(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                sig = f"import {alias.name}"
                if alias.asname:
                    sig += f" as {alias.asname}"
                signatures.append(Signature(
                    kind="import",
                    name=alias.name,
                    file_path=rel_path,
                    line=node.lineno,
                    signature=sig,
                ))

        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            name_parts: list[str] = []
            for a in node.names:
                part = a.name
                if a.asname:
                    part += f" as {a.asname}"
                name_parts.append(part)
            sig = f"from {module} import {', '.join(name_parts)}"
            first_name = node.names[0].name if node.names else module
            signatures.append(Signature(
                kind="import",
                name=first_name,
                file_path=rel_path,
                line=node.lineno,
                signature=sig,
            ))

        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            sig = _build_python_fn_signature(node, source_lines)
            signatures.append(Signature(
                kind="function",
                name=node.name,
                file_path=rel_path,
                line=node.lineno,
                signature=sig[:80],
            ))

        elif isinstance(node, ast.ClassDef):
            sig = _build_python_class_sig(node)
            signatures.append(Signature(
                kind="class",
                name=node.name,
                file_path=rel_path,
                line=node.lineno,
                signature=sig[:80],
            ))

    return signatures


def _build_python_fn_signature(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    source_lines: list[str],
) -> str:
    """Build a 1-line signature for a Python function definition."""
    prefix = "async def " if isinstance(node, ast.AsyncFunctionDef) else "def "

    # Try to grab the actual ``def`` line from source.
    idx = node.lineno - 1
    if 0 <= idx < len(source_lines):
        line = source_lines[idx]
        stripped = line.strip()
        if stripped.startswith("def ") or stripped.startswith("async def "):
            sig = stripped
            if sig.endswith(":"):
                sig = sig[:-1]
            return sig[:80]

    # Fallback: reconstruct from AST.
    try:
        args_str = ast.unparse(node.args)
        result = f"{prefix}{node.name}{args_str}"
        if node.returns:
            ret_str = ast.unparse(node.returns)
            result += f" -> {ret_str}"
        return result[:80]
    except Exception:  # pragma: no cover
        return f"{prefix}{node.name}(...)"


def _build_python_class_sig(node: ast.ClassDef) -> str:
    """Build a 1-line signature for a Python class."""
    try:
        bases = []
        for b in node.bases:
            bases.append(ast.unparse(b))
        if bases:
            return f"class {node.name}({', '.join(bases)})"
        return f"class {node.name}"
    except Exception:  # pragma: no cover
        return f"class {node.name}"


# ═══════════════════════════════════════════════════════════════════════════
# §3 — Non-Python extraction (tree-sitter → regex fallback)
# ═══════════════════════════════════════════════════════════════════════════


def _extract_non_python_signatures(
    fpath: Path, rel_path: str, ext: str,
) -> list[Signature]:
    """Extract signatures for JS / TS / TSX / Bash via tree-sitter or regex."""
    try:
        source = fpath.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []

    ts_sigs = _extract_ts_signatures(source, rel_path, ext)
    if ts_sigs is not None:
        return ts_sigs
    return _extract_regex_signatures(source, rel_path, ext)


def _extract_ts_signatures(
    source: str, rel_path: str, ext: str,
) -> list[Signature] | None:
    """Try tree-sitter extraction; returns ``None`` on failure."""
    parser = _get_tree_sitter_parser(ext)
    if parser is None:
        return None

    source_bytes = source.encode("utf-8")
    try:
        tree = parser.parse(source_bytes)
    except Exception:
        return None

    lang = _LANG_MAP.get(ext, "")
    top_types = _TS_TOP_LEVEL_TYPES.get(lang, frozenset())
    if not top_types:
        return None

    signatures: list[Signature] = []

    for child in tree.root_node.children:
        if child.type not in top_types:
            continue

        nodes = child.children if child.type == "export_statement" else [child]
        for node in nodes:
            if node.type in {"import_statement", "import_declaration"}:
                _handle_ts_import(node, source_bytes, rel_path, signatures)
            elif node.type == "function_declaration":
                _handle_ts_function(node, source_bytes, rel_path, signatures)
            elif node.type == "class_declaration":
                _handle_ts_class(node, source_bytes, rel_path, signatures)
            elif node.type == "function_definition":
                _handle_ts_function(node, source_bytes, rel_path, signatures)
            elif node.type == "lexical_declaration":
                _handle_ts_lexical(node, source_bytes, rel_path, signatures)

    return signatures


def _handle_ts_import(
    node: Node, source: bytes, rel_path: str, out: list[Signature],
) -> None:
    sig = _node_text(node, source).strip()
    if len(sig) > 80:
        sig = sig[:77] + "..."

    module_name = _ts_import_name(sig)

    out.append(Signature(
        kind="import",
        name=module_name,
        file_path=rel_path,
        line=node.start_point[0] + 1,
        signature=sig,
    ))


def _ts_import_name(sig: str) -> str:
    """Best-effort extraction of the imported name/module."""
    # ``import { … } from "mod"`` → "mod"
    m = _re.search(r'from\s+[\'"]([^\'"]+)[\'"]', sig)
    if m:
        return m.group(1)
    # ``import foo from …`` → "foo"
    m = _re.match(r"import\s+(\w+)", sig)
    if m:
        return m.group(1)
    return sig[:40]


def _handle_ts_function(
    node: Node, source: bytes, rel_path: str, out: list[Signature],
) -> None:
    name = _extract_function_name(node, source) or "anonymous"
    sig_text = _node_text(node, source).strip()
    brace = sig_text.find("{")
    if brace != -1:
        sig_text = sig_text[:brace].strip()
    if len(sig_text) > 80:
        sig_text = sig_text[:77] + "..."

    out.append(Signature(
        kind="function",
        name=name,
        file_path=rel_path,
        line=node.start_point[0] + 1,
        signature=sig_text,
    ))


def _handle_ts_class(
    node: Node, source: bytes, rel_path: str, out: list[Signature],
) -> None:
    name = _extract_function_name(node, source) or "anonymous"
    sig_text = _node_text(node, source).strip()
    brace = sig_text.find("{")
    if brace != -1:
        sig_text = sig_text[:brace].strip()
    if len(sig_text) > 80:
        sig_text = sig_text[:77] + "..."

    out.append(Signature(
        kind="class",
        name=name,
        file_path=rel_path,
        line=node.start_point[0] + 1,
        signature=sig_text,
    ))


def _handle_ts_lexical(
    node: Node, source: bytes, rel_path: str, out: list[Signature],
) -> None:
    """Handle ``const x = () => …`` / ``const x = function() …``."""
    sig_text = _node_text(node, source).strip()
    if "=>" not in sig_text and "function" not in sig_text:
        return  # not a function-like declaration
    m = _re.match(r"(?:const|let|var)\s+(\w+)", sig_text)
    name = m.group(1) if m else "anonymous"
    brace = sig_text.find("{")
    if brace != -1:
        sig_text = sig_text[:brace].strip()
    if len(sig_text) > 80:
        sig_text = sig_text[:77] + "..."

    out.append(Signature(
        kind="function",
        name=name,
        file_path=rel_path,
        line=node.start_point[0] + 1,
        signature=sig_text,
    ))


# ═══════════════════════════════════════════════════════════════════════════
# §4 — Regex fallback for non-Python code files
# ═══════════════════════════════════════════════════════════════════════════


def _extract_regex_signatures(
    source: str, rel_path: str, ext: str,
) -> list[Signature]:
    """Text-based signature extraction when tree-sitter is unavailable."""
    signatures: list[Signature] = []

    for line_no, line in enumerate(source.split("\n"), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//")):
            continue

        # Import statements
        if _RE_IMPORT.match(stripped):
            sig = stripped[:80]
            name = stripped[7:].split()[0] if len(stripped) > 7 else ""
            signatures.append(Signature(
                kind="import",
                name=name,
                file_path=rel_path,
                line=line_no,
                signature=sig,
            ))
            continue

        # JS/TS: function, const, let, var
        m = _RE_FN.match(stripped)
        if m:
            brace = stripped.find("{")
            sig = stripped[:brace].strip() if brace != -1 else stripped[:80]
            signatures.append(Signature(
                kind="function",
                name=m.group(1),
                file_path=rel_path,
                line=line_no,
                signature=sig[:80],
            ))
            continue

        # Class declaration
        m = _RE_CLASS.match(stripped)
        if m:
            brace = stripped.find("{")
            sig = stripped[:brace].strip() if brace != -1 else stripped[:80]
            signatures.append(Signature(
                kind="class",
                name=m.group(1),
                file_path=rel_path,
                line=line_no,
                signature=sig[:80],
            ))
            continue

        # Bash function definition: foo() {
        if ext == ".sh":
            m = _RE_SH_FN.match(stripped)
            if m:
                signatures.append(Signature(
                    kind="function",
                    name=m.group(1),
                    file_path=rel_path,
                    line=line_no,
                    signature=stripped[:80],
                ))

    return signatures


# ═══════════════════════════════════════════════════════════════════════════
# §5 — Header formatting for chunk injection
# ═══════════════════════════════════════════════════════════════════════════


def _language_for_chunk(chunk: FileChunk) -> str:
    """Derive language name from a chunk's file extension."""
    ext = Path(chunk.file_path).suffix.lower()
    return _EXT_TO_LANG.get(ext, "python")


def header_for_chunk(
    chunk: FileChunk,
    sig_map: SignatureMap,
    language: str | None = None,
) -> str:
    """Format the global signature map as a comment-prefixed header.

    The header uses the comment style appropriate for *language*:
    - ``python`` / ``bash`` → ``# …``
    - ``javascript`` / ``typescript`` / ``tsx`` → ``// …``

    If *language* is omitted it is inferred from ``chunk.file_path``.
    """
    if language is None:
        language = _language_for_chunk(chunk)
    prefix = _COMMENT_PREFIX.get(language, "#")

    lines: list[str] = [
        f"{prefix} === skill signatures ===",
    ]
    for sig in sig_map.signatures:
        lines.append(f"{prefix} {sig.signature}")
    lines.append(f"{prefix} === end signatures ===")

    return "\n".join(lines) + "\n"


def _trim_signatures(
    signatures: list[Signature],
    language: str,
    max_size_tokens: int,
) -> list[Signature]:
    """Drop low-priority signatures to fit within the token cap.

    Priority order (highest → lowest): imports > functions > classes.
    """
    max_chars = max_size_tokens * 4

    # Build header from a given subset to check length.
    def _header_len(sigs: list[Signature]) -> int:
        prefix = _COMMENT_PREFIX.get(language, "#")
        total = len(f"{prefix} === skill signatures ===") + 1  # + \n
        for s in sigs:
            total += len(f"{prefix} {s.signature}") + 1
        total += len(f"{prefix} === end signatures ===") + 1
        return total

    if _header_len(signatures) <= max_chars:
        return list(signatures)

    imports = [s for s in signatures if s.kind == "import"]
    functions = [s for s in signatures if s.kind == "function"]
    classes = [s for s in signatures if s.kind == "class"]
    methods = [s for s in signatures if s.kind == "method"]

    # Try keeping everything.
    keep = imports + functions + classes + methods
    if _header_len(keep) <= max_chars:
        return keep

    # Drop methods (unlikely at top-level, but handle it).
    keep = imports + functions + classes
    if _header_len(keep) <= max_chars:
        return keep

    # Drop classes.
    keep = imports + functions
    if _header_len(keep) <= max_chars:
        return keep

    # Drop functions one by one from the end.
    while _header_len(keep) > max_chars and len(keep) > len(imports):
        keep = keep[:-1]

    # If still too long, drop imports too.
    while _header_len(keep) > max_chars and keep:
        keep = keep[:-1]

    return keep


# ═══════════════════════════════════════════════════════════════════════════
# §6 — apply_signature_injection
# ═══════════════════════════════════════════════════════════════════════════


def apply_signature_injection(
    chunk: FileChunk,
    sig_map: SignatureMap,
    max_size_tokens: int = 500,
) -> FileChunk:
    """Return a new ``FileChunk`` with the signature header prepended.

    The header is trimmed to approximately ``max_size_tokens * 4`` characters.
    The returned chunk's ``start_line`` is *unchanged* — the caller must use
    :func:`remap_injected_line` to map findings back to original content lines.
    """
    language = _language_for_chunk(chunk)
    trimmed_sigs = _trim_signatures(sig_map.signatures, language, max_size_tokens)

    # Build header from trimmed set.
    prefix = _COMMENT_PREFIX.get(language, "#")
    lines: list[str] = [f"{prefix} === skill signatures ==="]
    for s in trimmed_sigs:
        lines.append(f"{prefix} {s.signature}")
    lines.append(f"{prefix} === end signatures ===")
    header = "\n".join(lines) + "\n"

    new_content = header + chunk.content
    header_lines = header.rstrip("\n").count("\n") + 1  # total lines in header

    # Store header_lines as an extra attribute so the consumer can retrieve it
    # without counting.  This is a backwards-compatible monkey-patch on the
    # returned dataclass (FileChunk is not frozen).
    new_chunk = FileChunk(
        file_path=chunk.file_path,
        start_line=chunk.start_line,
        end_line=chunk.end_line,
        is_code=chunk.is_code,
        content=new_content,
        ast_summary=chunk.ast_summary,
        is_truncated=chunk.is_truncated,
        compression_status=CompressionStatus.RAW,
        compressed_content=None,
    )
    # Attach metadata for the remapping helper.
    object.__setattr__(new_chunk, "_header_lines", header_lines)

    return new_chunk


# ═══════════════════════════════════════════════════════════════════════════
# §7 — Line remapping helper
# ═══════════════════════════════════════════════════════════════════════════


def remap_injected_line(compressed_line: int, header_lines: int) -> int:
    """Map a 1-based line from an injected chunk back to the original content.

    Args:
        compressed_line: Line number in the injected chunk (header + content).
        header_lines: Number of lines in the injected header.

    Returns:
        0 if the line falls within the header (unmappable);
        otherwise the 1-based line within the original chunk content.
    """
    if compressed_line <= header_lines:
        return 0
    return compressed_line - header_lines


def get_header_lines(injected_chunk: FileChunk) -> int:
    """Retrieve the header line count stored by :func:`apply_signature_injection`.

    Returns 0 if the chunk was not produced by signature injection.
    """
    return getattr(injected_chunk, "_header_lines", 0)
