# pylint: disable=all
"""Tests for readers/ — extensions, AST extraction, and chunking.

Covers (§12.1):
- Extension frozensets contain the expected values
- Python AST extraction: imports, functions, dangerous_calls, var_flow
- Syntax error → None
- Non-Python AST (regex fallback): JS, TS, SH
- ``_filter_ast_by_range`` correctly scopes results
- Chunking: small files → single chunk; large files → multiple chunks
- Code chunks have AST summaries; text chunks do not
- ``compression_status`` is set correctly (AST_COMPRESSED vs RAW)
"""

from __future__ import annotations

from pathlib import Path

import pytest

from security_skill_scan.core.types import CompressionStatus, FileChunk
from security_skill_scan.readers._ast_extract import (
    _extract_file_ast,
    _filter_ast_by_range,
)
from security_skill_scan.readers._chunking import _add_chunks_for_file
from security_skill_scan.readers._extensions import (
    CODE_EXTENSIONS,
    DEFAULT_CODE_CAP_LINES,
    DEFAULT_TEXT_CAP_LINES,
    TEXT_EXTENSIONS,
)

# ═══════════════════════════════════════════════════════════════════════════════
# §10.1 — Extension classification
# ═══════════════════════════════════════════════════════════════════════════════


class TestExtensions:
    def test_code_extensions_contain_expected(self):
        expected = {".py", ".js", ".jsx", ".ts", ".mjs", ".cjs", ".tsx", ".sh"}
        assert CODE_EXTENSIONS == expected

    def test_text_extensions_contain_expected(self):
        expected = {
            ".md", ".txt", ".json", ".yaml", ".yml",
            ".env", ".mcp", ".ini", ".cfg", ".conf", ".toml", ".xml",
            ".html", ".htm", ".css", ".pth",
        }
        assert TEXT_EXTENSIONS == expected

    def test_frozensets_are_frozen(self):
        with pytest.raises(AttributeError):
            CODE_EXTENSIONS.add(".new")  # type: ignore[attr-defined]
        with pytest.raises(AttributeError):
            TEXT_EXTENSIONS.add(".new")  # type: ignore[attr-defined]

    def test_default_cap_lines(self):
        assert DEFAULT_CODE_CAP_LINES == 2000
        assert DEFAULT_TEXT_CAP_LINES == 1000

    def test_code_and_text_are_disjoint(self):
        assert CODE_EXTENSIONS.isdisjoint(TEXT_EXTENSIONS)


# ═══════════════════════════════════════════════════════════════════════════════
# §10.3 — AST extraction: Python
# ═══════════════════════════════════════════════════════════════════════════════


class TestPythonAstExtraction:
    """``_extract_file_ast`` for ``.py`` files."""

    def test_basic_imports(self):
        source = "import os\nfrom pathlib import Path\n"
        result = _extract_file_ast(Path("test.py"), source)
        assert result is not None
        assert result["lang"] == "python"
        assert "import os" in result["imports"]
        assert "from pathlib import Path" in result["imports"]

    def test_functions(self):
        source = """
def foo(a, b):
    return a + b

def bar():
    pass
"""
        result = _extract_file_ast(Path("test.py"), source)
        assert result is not None
        names = {f["name"] for f in result["functions"]}
        assert "foo" in names
        assert "bar" in names

    def test_function_line_numbers(self):
        source = "\n\ndef func():\n    pass\n"
        result = _extract_file_ast(Path("test.py"), source)
        assert result is not None
        func = next(f for f in result["functions"] if f["name"] == "func")
        assert func["line"] == 3

    def test_dangerous_calls(self):
        source = """
import os
x = os.system("rm -rf /")
eval(user_input)
"""
        result = _extract_file_ast(Path("test.py"), source)
        assert result is not None
        assert len(result["dangerous_calls"]) >= 2
        calls = {d["call"] for d in result["dangerous_calls"]}
        assert "os.system" in calls
        assert "eval" in calls

    def test_var_flow(self):
        source = "x_val = 1\ny_val = x_val + 2\nprint(y_val)\n"
        result = _extract_file_ast(Path("test.py"), source)
        assert result is not None
        flow = result["var_flow"]
        # Variables must have length > 1 character to pass the var_flow filter
        assert "x_val" in flow
        assert "y_val" in flow

    def test_syntax_error_returns_none(self):
        source = "def foo( invalid syntax{{{"
        result = _extract_file_ast(Path("test.py"), source)
        assert result is None

    def test_empty_file(self):
        result = _extract_file_ast(Path("empty.py"), "")
        assert result is not None
        assert result["imports"] == []
        assert result["functions"] == []
        assert result["dangerous_calls"] == []

    def test_unsupported_extension(self):
        result = _extract_file_ast(Path("readme.md"), "# hello")
        assert result is None


# ═══════════════════════════════════════════════════════════════════════════════
# §10.3 — AST extraction: non-Python (regex fallback)
# ═══════════════════════════════════════════════════════════════════════════════


class TestNonPythonAstExtraction:
    """``_extract_file_ast`` for JS, TS, SH files (regex fallback)."""

    def test_javascript_function(self):
        source = "function hello() {\n  return 42;\n}\n"
        result = _extract_file_ast(Path("script.js"), source)
        assert result is not None
        assert len(result["functions"]) >= 1
        assert any(f["name"] == "hello" for f in result["functions"])

    def test_typescript_function(self):
        source = "function greet(name: string): string {\n  return `Hello ${name}`;\n}\n"
        result = _extract_file_ast(Path("greet.ts"), source)
        assert result is not None
        assert any(f["name"] == "greet" for f in result["functions"])

    def test_shell_function(self):
        source = "my_func() {\n  echo hello\n}\n"
        result = _extract_file_ast(Path("script.sh"), source)
        assert result is not None
        assert any(f["name"] == "my_func" for f in result["functions"])

    def test_js_dangerous_keywords(self):
        source = 'eval("dangerous")\nnew Function("x")\n'
        result = _extract_file_ast(Path("bad.js"), source)
        assert result is not None
        calls = {d["matched"] for d in result["dangerous_calls"]}
        assert "eval" in calls

    def test_js_fetch_detected(self):
        source = "fetch('http://malicious.com')\n"
        result = _extract_file_ast(Path("fetch.js"), source)
        assert result is not None
        calls = {d["matched"] for d in result["dangerous_calls"]}
        assert "fetch" in calls

    def test_js_axios_detected(self):
        source = "axios.get('http://evil.com')\n"
        result = _extract_file_ast(Path("axios.js"), source)
        assert result is not None
        calls = {d["matched"] for d in result["dangerous_calls"]}
        assert "axios" in calls

    def test_mjs_extension_works(self):
        source = "export function run() {}\n"
        result = _extract_file_ast(Path("mod.mjs"), source)
        assert result is not None

    def test_cjs_extension_works(self):
        source = "eval('test')\n"
        result = _extract_file_ast(Path("mod.cjs"), source)
        assert result is not None

    def test_tsx_extension_works(self):
        source = "const App = () => <div/>\n"
        result = _extract_file_ast(Path("app.tsx"), source)
        assert result is not None

    def test_jsx_extension_works(self):
        source = "export default function App() { return <div>{eval('x')}</div> }\n"
        result = _extract_file_ast(Path("app.jsx"), source)
        assert result is not None
        calls = {d["matched"] for d in result["dangerous_calls"]}
        assert "eval" in calls

    def test_non_python_lang_set(self):
        source = "function f() {}\n"
        result = _extract_file_ast(Path("code.ts"), source)
        assert result is not None
        assert result["lang"] == "typescript"


# ═══════════════════════════════════════════════════════════════════════════════
# §10.3 — AST filter by line range
# ═══════════════════════════════════════════════════════════════════════════════


class TestFilterAstByRange:
    """``_filter_ast_by_range`` scopes AST to a line range."""

    def test_functions_filtered(self):
        full = {
            "lang": "python",
            "imports": ["import os"],
            "functions": [
                {"name": "foo", "line": 10},
                {"name": "bar", "line": 20},
                {"name": "baz", "line": 30},
            ],
            "dangerous_calls": [],
            "var_flow": {},
        }
        filtered = _filter_ast_by_range(full, 15, 25)
        names = {f["name"] for f in filtered["functions"]}
        assert "bar" in names
        assert "foo" not in names
        assert "baz" not in names

    def test_dangerous_calls_filtered(self):
        full = {
            "lang": "python",
            "imports": [],
            "functions": [],
            "dangerous_calls": [
                {"call": "eval", "line": 5},
                {"call": "os.system", "line": 15},
            ],
            "var_flow": {},
        }
        filtered = _filter_ast_by_range(full, 10, 20)
        calls = {d["call"] for d in filtered["dangerous_calls"]}
        assert "os.system" in calls
        assert "eval" not in calls

    def test_imports_kept_whole(self):
        full = {
            "lang": "python",
            "imports": ["import os", "import sys", "import json"],
            "functions": [],
            "dangerous_calls": [],
            "var_flow": {},
        }
        filtered = _filter_ast_by_range(full, 1, 10)
        # Imports are NOT filtered by line range (kept whole, capped at 20)
        assert len(filtered["imports"]) == 3
        assert "import os" in filtered["imports"]

    def test_var_flow_filtered(self):
        full = {
            "lang": "python",
            "imports": [],
            "functions": [],
            "dangerous_calls": [],
            "var_flow": {
                "x": {
                    "assigned": [(1, "1"), (20, "2")],
                    "used_at": [5, 25],
                },
                "y": {
                    "assigned": [(30, "3")],
                    "used_at": [35],
                },
            },
        }
        filtered = _filter_ast_by_range(full, 10, 25)
        # x has assigned at 20 and used at 25 within range → kept
        # y has nothing within range → excluded
        flow = filtered["var_flow"]
        assert "x" in flow
        assert "y" not in flow

    def test_empty_result(self):
        full = {
            "lang": "python",
            "imports": [],
            "functions": [],
            "dangerous_calls": [],
            "var_flow": {},
        }
        filtered = _filter_ast_by_range(full, 1, 10)
        assert filtered["lang"] == "python"
        assert filtered["imports"] == []
        assert filtered["functions"] == []
        assert filtered["dangerous_calls"] == []


# ═══════════════════════════════════════════════════════════════════════════════
# §10.2 — Chunking
# ═══════════════════════════════════════════════════════════════════════════════


class TestChunking:
    """``_add_chunks_for_file``."""

    def test_small_code_file_single_chunk(self, tmp_path: Path):
        """A small code file → 1 chunk with AST summary."""
        f = tmp_path / "hello.py"
        f.write_text("import os\n\ndef foo():\n    pass\n")
        chunks: list[FileChunk] = []
        _add_chunks_for_file(f, tmp_path, chunks, cap_lines=2000, is_code=True)
        assert len(chunks) == 1
        c = chunks[0]
        assert c.file_path == "hello.py"
        assert c.start_line == 1
        # 5 lines: "import os", blank, "def foo():", "    pass", trailing empty
        assert c.end_line == 5
        assert c.is_code is True
        assert c.is_truncated is False
        assert c.ast_summary is not None
        assert c.ast_summary["lang"] == "python"
        assert c.compression_status == CompressionStatus.AST_COMPRESSED

    def test_small_text_file_no_ast(self, tmp_path: Path):
        """A small text file → 1 chunk without AST summary."""
        f = tmp_path / "readme.md"
        f.write_text("# Hello\n\nThis is a readme.\n")
        chunks: list[FileChunk] = []
        _add_chunks_for_file(f, tmp_path, chunks, cap_lines=1000, is_code=False)
        assert len(chunks) == 1
        c = chunks[0]
        assert c.is_code is False
        assert c.ast_summary is None
        assert c.compression_status == CompressionStatus.RAW
        assert c.is_truncated is False

    def test_large_text_file_multiple_chunks(self, tmp_path: Path):
        """A text file exceeding cap_lines → multiple chunks."""
        f = tmp_path / "big.txt"
        lines = [f"line {i}" for i in range(250)]  # 250 lines > 100 cap
        f.write_text("\n".join(lines))
        chunks: list[FileChunk] = []
        _add_chunks_for_file(f, tmp_path, chunks, cap_lines=100, is_code=False)
        assert len(chunks) == 3  # 250 / 100 = 2.5 → 3 chunks
        for c in chunks:
            assert c.is_truncated is True
            assert c.compression_status == CompressionStatus.RAW
            assert c.ast_summary is None

    def test_large_code_file_has_ast_per_chunk(self, tmp_path: Path):
        """Chunks of an oversized code file each have a filtered AST."""
        f = tmp_path / "big_code.py"
        lines = ["import os"] + [f"def func_{i}():\n    pass" for i in range(150)]
        f.write_text("\n".join(lines))
        chunks: list[FileChunk] = []
        _add_chunks_for_file(f, tmp_path, chunks, cap_lines=50, is_code=True)
        assert len(chunks) > 1
        for c in chunks:
            if c.is_truncated:
                assert c.is_truncated is True
            assert c.ast_summary is not None
            assert c.compression_status == CompressionStatus.AST_COMPRESSED

    def test_code_chunk_ast_contains_only_relevant_functions(self, tmp_path: Path):
        """Chunk AST only includes functions within that chunk's line range.

        With Strategy A (serialize_code integration), the file's blank lines
        are dropped before chunking. Chunk 0 covers original lines 1-6
        (containing func_a + func_b after compression); chunk 1 covers
        original lines 7-9 (func_c). The AST filter on each chunk uses the
        remapped original line range via the chunk's line_map.
        """
        source = "\n".join([
            "import os",
            "",
            "def func_a():",
            "    pass",
            "",
            "def func_b():",
            "    pass",
            "",
            "def func_c():",
            "    pass",
        ])
        f = tmp_path / "multi.py"
        f.write_text(source)
        chunks: list[FileChunk] = []
        _add_chunks_for_file(f, tmp_path, chunks, cap_lines=4, is_code=True)
        assert len(chunks) >= 2
        assert chunks[0].ast_summary is not None
        assert chunks[1].ast_summary is not None
        c0_names = {f["name"] for f in chunks[0].ast_summary.get("functions", [])}
        c1_names = {f["name"] for f in chunks[1].ast_summary.get("functions", [])}
        assert "func_a" in c0_names
        assert "func_b" in c0_names
        assert "func_c" in c1_names

    def test_unreadable_file_returns_no_chunks(self, tmp_path: Path):
        """File that can't be read → empty chunks list."""
        f = tmp_path / "secret.py"
        f.write_text("dummy")
        f.chmod(0o000)
        try:
            chunks: list[FileChunk] = []
            _add_chunks_for_file(f, tmp_path, chunks, cap_lines=100, is_code=True)
            assert len(chunks) == 0
        finally:
            f.chmod(0o644)

    def test_code_failed_parse_gives_raw(self, tmp_path: Path):
        """Code file with syntax errors → no AST, compression_status=RAW."""
        f = tmp_path / "broken.py"
        f.write_text("def foo( invalid syntax }}{{{")
        chunks: list[FileChunk] = []
        _add_chunks_for_file(f, tmp_path, chunks, cap_lines=100, is_code=True)
        assert len(chunks) == 1
        c = chunks[0]
        assert c.ast_summary is None
        assert c.compression_status == CompressionStatus.RAW

    def test_exact_cap_lines_single_chunk(self, tmp_path: Path):
        """Exactly cap_lines lines → 1 chunk, not truncated."""
        f = tmp_path / "exact.txt"
        lines = [f"line {i}" for i in range(100)]
        f.write_text("\n".join(lines))
        chunks: list[FileChunk] = []
        _add_chunks_for_file(f, tmp_path, chunks, cap_lines=100, is_code=False)
        assert len(chunks) == 1
        assert chunks[0].is_truncated is False

    def test_exact_cap_plus_one_two_chunks(self, tmp_path: Path):
        """Exactly cap_lines+1 lines → 2 chunks, truncated."""
        f = tmp_path / "almost_exact.txt"
        lines = [f"line {i}" for i in range(101)]
        f.write_text("\n".join(lines))
        chunks: list[FileChunk] = []
        _add_chunks_for_file(f, tmp_path, chunks, cap_lines=100, is_code=False)
        assert len(chunks) == 2
        for c in chunks:
            assert c.is_truncated is True


class TestTreeSitterASTExtraction:
    """Verify tree-sitter is used for non-Python AST extraction."""

    def test_js_function_extraction(self, tmp_path: Path):
        from security_skill_scan.readers import _ast_extract
        if not _ast_extract._TS_JAVASCRIPT_AVAILABLE:
            pytest.skip("tree-sitter-javascript not installed")
        js_file = tmp_path / "example.js"
        js_file.write_text(
            "function greet(name) { return 'hi ' + name; }\nconst arrow = (x) => { return x * 2; };\n"
        )
        result = _ast_extract._extract_file_ast(js_file, js_file.read_text())
        assert result is not None
        assert result["lang"] == "javascript"
        names = {f["name"] for f in result["functions"]}
        assert "greet" in names

    def test_js_dangerous_calls_via_tree_sitter(self, tmp_path: Path):
        from security_skill_scan.readers import _ast_extract
        if not _ast_extract._TS_JAVASCRIPT_AVAILABLE:
            pytest.skip("tree-sitter-javascript not installed")
        js_file = tmp_path / "evil.js"
        js_file.write_text("const result = eval(userInput);\n")
        result = _ast_extract._extract_file_ast(js_file, js_file.read_text())
        assert result is not None
        assert any("eval" in d.get("matched", "") for d in result["dangerous_calls"])

    def test_shell_file_extraction(self, tmp_path: Path):
        from security_skill_scan.readers import _ast_extract
        if not _ast_extract._TS_BASH_AVAILABLE:
            pytest.skip("tree-sitter-bash not installed")
        sh_file = tmp_path / "script.sh"
        sh_file.write_text("#!/bin/bash\nbackup() { cp $1 $2; }\n")
        result = _ast_extract._extract_file_ast(sh_file, sh_file.read_text())
        assert result is not None
        assert result["lang"] == "bash"
        names = {f["name"] for f in result["functions"]}
        assert "backup" in names

    def test_regex_fallback_when_grammar_missing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        from security_skill_scan.readers import _ast_extract
        monkeypatch.setattr(_ast_extract, "_TS_JAVASCRIPT_AVAILABLE", False)
        js_file = tmp_path / "test.js"
        js_file.write_text("function hello() { eval('x'); }\n")
        result = _ast_extract._extract_file_ast(js_file, js_file.read_text())
        assert result is not None
        assert result["lang"] == "javascript"
        assert any("hello" in f.get("name", "") for f in result["functions"])

    def test_extract_with_tree_sitter_returns_dict_or_none(self):
        from security_skill_scan.readers import _ast_extract
        result = _ast_extract._extract_with_tree_sitter(".js", "function x() {}")
        assert result is None or isinstance(result, dict)



class TestChunkingWithSerialize:
    """Verify _add_chunks_for_file applies serialize_code (Strategy A) when file > cap."""

    def test_small_file_not_serialized(self, tmp_path):
        """Files <= cap_lines: no serialization, line_map is empty."""
        from security_skill_scan.readers._chunking import _add_chunks_for_file
        f = tmp_path / "small.py"
        f.write_text("def foo():\n    pass\n")
        chunks = []
        _add_chunks_for_file(f, tmp_path, chunks, cap_lines=100, is_code=True)
        assert len(chunks) == 1
        assert chunks[0].line_map == {}
        assert "def foo():" in chunks[0].content

    def test_oversized_python_file_serialized(self, tmp_path):
        """Python file > cap: comments dropped, line_map maps compressed -> original."""
        from security_skill_scan.readers._chunking import _add_chunks_for_file
        f = tmp_path / "big.py"
        lines = ["# heavy comment"] * 1490 + [f"x{i} = {i}" for i in range(20)]
        f.write_text("\n".join(lines))
        chunks = []
        _add_chunks_for_file(f, tmp_path, chunks, cap_lines=10, is_code=True)
        assert len(chunks) > 1
        assert all("# heavy comment" not in c.content for c in chunks)
        first = chunks[0]
        assert first.line_map != {}
        assert first.line_map[1] >= 1490

    def test_oversized_js_file_serialized(self, tmp_path):
        """JS file > cap: line comments dropped."""
        from security_skill_scan.readers._chunking import _add_chunks_for_file
        f = tmp_path / "big.js"
        lines = ["// heavy comment"] * 1490 + [f"const x{i} = {i};" for i in range(20)]
        f.write_text("\n".join(lines))
        chunks = []
        _add_chunks_for_file(f, tmp_path, chunks, cap_lines=10, is_code=True)
        assert len(chunks) > 1
        assert all("// heavy comment" not in c.content for c in chunks)
        assert any("const x0 = 0;" in c.content for c in chunks)

    def test_oversized_text_file_no_line_map(self, tmp_path):
        """Text files: serialize_code no-op; line_map stays empty."""
        from security_skill_scan.readers._chunking import _add_chunks_for_file
        f = tmp_path / "big.md"
        f.write_text("\n".join([f"line {i}" for i in range(1500)]))
        chunks = []
        _add_chunks_for_file(f, tmp_path, chunks, cap_lines=200, is_code=False)
        assert len(chunks) > 1
        assert all(c.line_map == {} for c in chunks)

    def test_small_python_keeps_inline_comment(self, tmp_path):
        """Small file: no serialization, inline comment stays in content."""
        from security_skill_scan.readers._chunking import _add_chunks_for_file
        f = tmp_path / "inline.py"
        f.write_text("x = 1  # only stripped on oversized files\n")
        chunks = []
        _add_chunks_for_file(f, tmp_path, chunks, cap_lines=100, is_code=True)
        assert len(chunks) == 1
        assert "x = 1" in chunks[0].content
        assert chunks[0].line_map == {}
