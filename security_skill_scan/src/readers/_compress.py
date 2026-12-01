"""Code serialization/compression using tree-sitter and Python tokenizer.

Drops comments and blank lines while preserving line correspondence between
original and compressed source. Outputs a ``CompressionResult`` that maps
compressed line numbers back to original line numbers — so findings generated
on compressed code can be remapped to original source locations.
"""
from __future__ import annotations

import io
import tokenize
from dataclasses import dataclass, field

from security_skill_scan.readers._ast_extract import _LANG_MAP, _get_tree_sitter_parser

# Tree-sitter node type names that represent comments per language.
_COMMENT_NODE_TYPES: dict[str, set[str]] = {
    "javascript": {"comment"},
    "typescript": {"comment"},
    "tsx": {"comment"},
    "bash": {"comment"},
}


@dataclass
class CompressionResult:
    compressed_text: str
    line_map: dict[int, int] = field(default_factory=dict)
    original_lines: int = 0
    compressed_lines: int = 0
    dropped_comment_lines: int = 0
    dropped_blank_lines: int = 0
    original_size: int = 0
    compressed_size: int = 0

    @property
    def compression_ratio(self) -> float:
        if self.original_size == 0:
            return 1.0
        return self.compressed_size / self.original_size


def _find_python_comments(source: str) -> list[tuple[int, int, int, int]]:
    """Locate Python comments as (start_line, start_col, end_line, end_col)."""
    comments: list[tuple[int, int, int, int]] = []
    try:
        # Tokenization is lazy: TokenError / IndentationError surface while
        # iterating, not when the generator is created.
        for tok in tokenize.generate_tokens(io.StringIO(source).readline):
            if tok.type == tokenize.COMMENT:
                comments.append((tok.start[0], tok.start[1], tok.end[0], tok.end[1]))
    except (tokenize.TokenError, SyntaxError):
        pass
    return comments


def _find_ts_comments(ext: str, source: str) -> list[tuple[int, int, int, int]]:
    """Locate comments via tree-sitter for JS/TS/TSX/Bash.

    Robustness: any failure (parser unavailable, parse error, walker
    exception) is caught and reported as ``[]``. ``serialize_code`` then
    falls back to its regex-only path — never an uncaught crash.
    """
    parser = _get_tree_sitter_parser(ext)
    if parser is None:
        return []
    lang = _LANG_MAP[ext]
    comment_types = _COMMENT_NODE_TYPES.get(lang, {"comment"})
    try:
        tree = parser.parse(source.encode("utf-8"))
    except Exception:
        return []
    comments: list[tuple[int, int, int, int]] = []

    def visit(node) -> None:
        try:
            if node.type in comment_types:
                start_line = node.start_point[0] + 1
                start_col = node.start_point[1]
                end_line = node.end_point[0] + 1
                end_col = node.end_point[1]
                comments.append((start_line, start_col, end_line, end_col))
            for child in node.children:
                visit(child)
        except Exception:
            # Pathological subtree — skip and continue siblings.
            return

    try:
        visit(tree.root_node)
    except Exception:
        return []
    comments.sort()
    return comments


def _ranges_to_line_indices(ranges: list[tuple[int, int, int, int]]) -> set[int]:
    """Return set of 1-based line numbers fully occupied by these ranges."""
    lines: set[int] = set()
    for sl, sc, el, ec in ranges:
        if sl == el:
            lines.add(sl)
        else:
            lines.update(range(sl, el + 1))
    return lines


def _is_pure_comment_line(line: str, markers: tuple[str, ...] = ("#", "//")) -> bool:
    stripped = line.lstrip()
    return any(stripped.startswith(m) for m in markers)


def _serialize_python(source: str) -> tuple[str, dict[int, int]]:
    """Drop pure-comment lines + blank lines; strip trailing inline comments."""
    comment_ranges = _find_python_comments(source)
    lines = source.split("\n")
    line_action: dict[int, str] = {}
    for sl, sc, el, ec in comment_ranges:
        line = lines[sl - 1] if 0 <= sl - 1 < len(lines) else ""
        line_action[sl] = "drop" if _is_pure_comment_line(line, ("#",)) else "strip"
        for covered_line in range(sl + 1, el + 1):
            line_action[covered_line] = "drop"
    new_lines: list[str] = []
    line_map: dict[int, int] = {}
    new_line_no = 0
    for old_line_no, line in enumerate(lines, start=1):
        action = line_action.get(old_line_no)
        if action == "drop":
            continue
        if not line.strip() and action is None:
            continue
        if action == "strip":
            for sl, sc, el, ec in comment_ranges:
                if sl == old_line_no:
                    line = line[:sc].rstrip()
                    break
            if not line.strip():
                continue
        new_line_no += 1
        line_map[new_line_no] = old_line_no
        new_lines.append(line)
    return "\n".join(new_lines), line_map


def _serialize_ts(ext: str, source: str) -> tuple[str, dict[int, int]]:
    """Drop JS/TS/Bash pure-comment lines + blank lines; strip trailing comments."""
    comment_ranges = _find_ts_comments(ext, source)
    lines = source.split("\n")
    line_action: dict[int, str] = {}
    for sl, sc, el, ec in comment_ranges:
        line = lines[sl - 1] if 0 <= sl - 1 < len(lines) else ""
        line_action[sl] = "drop" if _is_pure_comment_line(line, ("#", "//")) else "strip"
        for covered_line in range(sl + 1, el + 1):
            line_action[covered_line] = "drop"
    new_lines: list[str] = []
    line_map: dict[int, int] = {}
    new_line_no = 0
    for old_line_no, line in enumerate(lines, start=1):
        action = line_action.get(old_line_no)
        if action == "drop":
            continue
        if not line.strip() and action is None:
            continue
        if action == "strip":
            for sl, sc, el, ec in comment_ranges:
                if sl == old_line_no:
                    line = line[:sc].rstrip()
                    break
            if not line.strip():
                continue
        new_line_no += 1
        line_map[new_line_no] = old_line_no
        new_lines.append(line)
    return "\n".join(new_lines), line_map


def serialize_code(source: str, ext: str) -> CompressionResult:
    """Serialize code with comment + blank-line removal. Preserve line mapping.

    Args:
        source: Original source text.
        ext: File extension (e.g., ``.py``, ``.js``, ``.sh``).

    Returns:
        CompressionResult with compressed text and line_map (new → original).
    """
    original_size = len(source.encode("utf-8"))
    original_lines = source.count("\n") + (0 if source.endswith("\n") else 1)

    if ext == ".py":
        compressed, line_map = _serialize_python(source)
    elif ext in _LANG_MAP:
        compressed, line_map = _serialize_ts(ext, source)
    else:
        compressed = source
        line_map = {i: i for i in range(1, original_lines + 1)}

    blank_dropped = sum(1 for ln in source.split("\n") if not ln.strip())
    comment_dropped = original_lines - len(line_map) - blank_dropped

    return CompressionResult(
        compressed_text=compressed,
        line_map=line_map,
        original_lines=original_lines,
        compressed_lines=len(line_map),
        dropped_comment_lines=max(0, comment_dropped),
        dropped_blank_lines=max(0, blank_dropped - max(0, -comment_dropped)),
        original_size=original_size,
        compressed_size=len(compressed.encode("utf-8")),
    )


def remap_line(compressed_line: int, line_map: dict[int, int]) -> int:
    """Map a compressed-source line number back to original-source line number."""
    if not line_map:
        return compressed_line
    nearest = min(line_map.keys(), key=lambda k: abs(k - compressed_line), default=None)
    if nearest is None:
        return compressed_line
    return line_map[nearest]
