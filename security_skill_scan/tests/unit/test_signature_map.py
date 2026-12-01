"""Tests for readers/_signature_map.py — global signature map (Strategy A).

Covers:
- ``Signature`` / ``SignatureMap`` dataclass structure
- Python top-level extraction (imports, functions, async functions, classes)
- JS/TS/Bash extraction via tree-sitter (preferred) → regex fallback
- ``header_for_chunk`` formatting per language
- Token-cap trimming (prioritise imports > functions > classes)
- ``apply_signature_injection`` — new FileChunk with header prepended
- ``remap_injected_line`` mapping
- End-to-end ``build_signature_map`` with a ``tmp_path``-based ``SkillContext``
"""

from __future__ import annotations

from pathlib import Path

import pytest

from security_skill_scan.core.types import FileChunk, SkillContext, CompressionStatus
from security_skill_scan.readers._signature_map import (
    Signature,
    SignatureMap,
    apply_signature_injection,
    build_signature_map,
    get_header_lines,
    header_for_chunk,
    remap_injected_line,
)


# ═══════════════════════════════════════════════════════════════════════════
# Fixtures
# ═══════════════════════════════════════════════════════════════════════════


@pytest.fixture
def minimal_signature_map() -> SignatureMap:
    return SignatureMap(
        signatures=[
            Signature(kind="import", name="os", file_path="mod.py", line=1, signature="import os"),
            Signature(
                kind="function",
                name="greet",
                file_path="mod.py",
                line=3,
                signature="def greet(name: str) -> str",
            ),
            Signature(
                kind="class",
                name="Greeter",
                file_path="mod.py",
                line=6,
                signature="class Greeter(Base)",
            ),
        ],
        header_text="import os\ndef greet(name: str) -> str\nclass Greeter(Base)",
    )


@pytest.fixture
def tmp_skill_dir(tmp_path: Path) -> Path:
    """Build a 3-file skill at *tmp_path* for end-to-end tests."""
    # Python file
    (tmp_path / "main.py").write_text(
        "import os\n"
        "from pathlib import Path\n"
        "\n"
        "def greet(name: str) -> str:\n"
        "    return f'Hello {name}'\n"
        "\n"
        "class Greeter:\n"
        "    def __init__(self, prefix: str = 'Hello'):\n"
        "        self.prefix = prefix\n"
    )
    # JS file
    (tmp_path / "utils.js").write_text(
        "import { readFile } from 'fs';\n"
        "function add(a, b) {\n"
        "  return a + b;\n"
        "}\n"
        "const double = (x) => x * 2;\n"
    )
    # Shell file
    (tmp_path / "run.sh").write_text(
        "#!/bin/bash\n"
        "backup() {\n"
        "  cp $1 $2\n"
        "}\n"
        "cleanup() {\n"
        "  rm -rf /tmp/*\n"
        "}\n"
    )
    return tmp_path


def make_skill_context(skill_path: Path) -> SkillContext:
    """Create a minimal SkillContext with FileChunks for all code files."""
    code_exts = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".sh"}
    chunks: dict[str, list[FileChunk]] = {}
    for fpath in sorted(skill_path.rglob("*")):
        if not fpath.is_file() or fpath.suffix.lower() not in code_exts:
            continue
        rel = str(fpath.relative_to(skill_path))
        source = fpath.read_text(errors="ignore")
        lines = source.split("\n")
        is_code = fpath.suffix.lower() in (".py", ".js", ".ts", ".tsx", ".sh")
        chunks[rel] = [
            FileChunk(
                file_path=rel,
                start_line=1,
                end_line=len(lines),
                is_code=is_code,
                content=source,
                compression_status=CompressionStatus.AST_COMPRESSED if is_code else CompressionStatus.RAW,
            )
        ]
    # Build a minimal SkillContext (we only need skill_path and chunks).
    return SkillContext(
        skill_path=skill_path,
        files=[],
        raw_files={},
        chunks=chunks,
        chunks_by_ext={},
        dir_hash="",
        config=None,  # type: ignore[arg-type]
    )


# ═══════════════════════════════════════════════════════════════════════════
# §1 — Dataclass structure
# ═══════════════════════════════════════════════════════════════════════════


class TestSignature:
    @staticmethod
    def test_fields():
        sig = Signature(
            kind="function",
            name="foo",
            file_path="mod.py",
            line=5,
            signature="def foo(a: int) -> bool",
        )
        assert sig.kind == "function"
        assert sig.name == "foo"
        assert sig.file_path == "mod.py"
        assert sig.line == 5
        assert sig.signature == "def foo(a: int) -> bool"

    @staticmethod
    def test_frozen():
        sig = Signature(kind="import", name="os", file_path="x.py", line=1, signature="import os")
        with pytest.raises(AttributeError):
            sig.name = "sys"  # type: ignore[misc]

    @staticmethod
    def test_kind_literal():
        for k in ("import", "function", "class", "method"):
            sig = Signature(kind=k, name="x", file_path="x.py", line=1, signature="x")
            assert sig.kind == k


class TestSignatureMap:
    @staticmethod
    def test_fields(minimal_signature_map):
        sm = minimal_signature_map
        assert len(sm.signatures) == 3
        assert sm.header_text == "import os\ndef greet(name: str) -> str\nclass Greeter(Base)"

    @staticmethod
    def test_frozen(minimal_signature_map):
        with pytest.raises(AttributeError):
            minimal_signature_map.signatures = []  # type: ignore[misc]

    @staticmethod
    def test_empty():
        sm = SignatureMap(signatures=[], header_text="")
        assert sm.signatures == []
        assert sm.header_text == ""


# ═══════════════════════════════════════════════════════════════════════════
# §2 — Python extraction
# ═══════════════════════════════════════════════════════════════════════════


class TestBuildSignatureMapPython:
    @staticmethod
    def test_imports(tmp_skill_dir):
        ctx = make_skill_context(tmp_skill_dir)
        sm = build_signature_map(ctx)
        py_sigs = [s for s in sm.signatures if s.file_path == "main.py"]
        import_sigs = [s for s in py_sigs if s.kind == "import"]
        names = {s.name for s in import_sigs}
        assert "os" in names
        assert "Path" in names

    @staticmethod
    def test_functions(tmp_skill_dir):
        ctx = make_skill_context(tmp_skill_dir)
        sm = build_signature_map(ctx)
        py_sigs = [s for s in sm.signatures if s.file_path == "main.py"]
        func_sigs = [s for s in py_sigs if s.kind == "function"]
        names = {s.name for s in func_sigs}
        assert "greet" in names

    @staticmethod
    def test_function_signature_string(tmp_skill_dir):
        ctx = make_skill_context(tmp_skill_dir)
        sm = build_signature_map(ctx)
        greet = next(
            s for s in sm.signatures if s.file_path == "main.py" and s.name == "greet"
        )
        # Should contain the def line without the colon
        assert greet.signature == "def greet(name: str) -> str"

    @staticmethod
    def test_classes(tmp_skill_dir):
        ctx = make_skill_context(tmp_skill_dir)
        sm = build_signature_map(ctx)
        py_sigs = [s for s in sm.signatures if s.file_path == "main.py"]
        class_sigs = [s for s in py_sigs if s.kind == "class"]
        names = {s.name for s in class_sigs}
        assert "Greeter" in names

    @staticmethod
    def test_class_signature(tmp_skill_dir):
        ctx = make_skill_context(tmp_skill_dir)
        sm = build_signature_map(ctx)
        greeter = next(
            s for s in sm.signatures if s.file_path == "main.py" and s.kind == "class"
        )
        assert greeter.signature == "class Greeter"

    @staticmethod
    def test_async_function(tmp_path):
        f = tmp_path / "async_mod.py"
        f.write_text(
            "import asyncio\n\n"
            "async def fetch(url: str) -> bytes:\n"
            "    return b''\n"
        )
        ctx = make_skill_context(tmp_path)
        sm = build_signature_map(ctx)
        fetch = next(s for s in sm.signatures if s.name == "fetch")
        assert fetch.kind == "function"
        assert "async def fetch" in fetch.signature

    @staticmethod
    def test_import_from(tmp_path):
        f = tmp_path / "imp.py"
        f.write_text("from typing import Optional, List\nfrom os.path import join\n")
        ctx = make_skill_context(tmp_path)
        sm = build_signature_map(ctx)
        sigs = [s for s in sm.signatures if s.kind == "import"]
        texts = {s.signature for s in sigs}
        assert any("from typing import Optional, List" in t for t in texts)
        assert any("from os.path import join" in t for t in texts)

    @staticmethod
    def test_import_as(tmp_path):
        f = tmp_path / "alias.py"
        f.write_text("import numpy as np\n")
        ctx = make_skill_context(tmp_path)
        sm = build_signature_map(ctx)
        sigs = [s for s in sm.signatures if s.kind == "import"]
        assert any("np" in s.signature for s in sigs)

    @staticmethod
    def test_syntax_error_returns_empty(tmp_path):
        f = tmp_path / "broken.py"
        f.write_text("def foo( invalid syntax }}}{{{")
        ctx = make_skill_context(tmp_path)
        sm = build_signature_map(ctx)
        assert len(sm.signatures) == 0

    @staticmethod
    def test_empty_file(tmp_path):
        f = tmp_path / "empty.py"
        f.write_text("")
        ctx = make_skill_context(tmp_path)
        sm = build_signature_map(ctx)
        py_sigs = [s for s in sm.signatures if s.file_path == "empty.py"]
        assert len(py_sigs) == 0


# ═══════════════════════════════════════════════════════════════════════════
# §3 — Non-Python extraction
# ═══════════════════════════════════════════════════════════════════════════


class TestBuildSignatureMapJavaScript:
    @staticmethod
    def test_function_detected(tmp_skill_dir):
        ctx = make_skill_context(tmp_skill_dir)
        sm = build_signature_map(ctx)
        js_sigs = [s for s in sm.signatures if s.file_path == "utils.js"]
        assert any(s.name == "add" for s in js_sigs)

    @staticmethod
    def test_import_detected(tmp_skill_dir):
        ctx = make_skill_context(tmp_skill_dir)
        sm = build_signature_map(ctx)
        js_sigs = [s for s in sm.signatures if s.file_path == "utils.js"]
        assert any(s.kind == "import" for s in js_sigs)

    @staticmethod
    def test_arrow_function_detected(tmp_skill_dir):
        ctx = make_skill_context(tmp_skill_dir)
        sm = build_signature_map(ctx)
        js_sigs = [s for s in sm.signatures if s.file_path == "utils.js"]
        assert any("double" in s.name for s in js_sigs)

    @staticmethod
    def test_regex_fallback(tmp_skill_dir, monkeypatch):
        from security_skill_scan.readers import _signature_map
        # Disable tree-sitter by making parser return None
        original = getattr(_signature_map, "_get_tree_sitter_parser")
        monkeypatch.setattr(
            _signature_map, "_get_tree_sitter_parser",
            lambda ext: None,
        )
        ctx = make_skill_context(tmp_skill_dir)
        sm = build_signature_map(ctx)
        js_sigs = [s for s in sm.signatures if s.file_path == "utils.js"]
        assert any(s.name == "add" for s in js_sigs)


class TestBuildSignatureMapTypeScript:
    @staticmethod
    def test_function_detected(tmp_path):
        f = tmp_path / "greet.ts"
        f.write_text(
            "import { greet } from './helpers';\n"
            "function formatName(first: string, last: string): string {\n"
            "  return `${first} ${last}`;\n"
            "}\n"
        )
        ctx = make_skill_context(tmp_path)
        sm = build_signature_map(ctx)
        ts_sigs = [s for s in sm.signatures if s.file_path == "greet.ts"]
        names = {s.name for s in ts_sigs}
        assert "formatName" in names

    @staticmethod
    def test_class_detected(tmp_path):
        f = tmp_path / "store.ts"
        f.write_text(
            "class Store<T> {\n"
            "  private items: T[] = [];\n"
            "  add(item: T): void { this.items.push(item); }\n"
            "}\n"
        )
        ctx = make_skill_context(tmp_path)
        sm = build_signature_map(ctx)
        ts_sigs = [s for s in sm.signatures if s.file_path == "store.ts"]
        assert any(s.kind == "class" for s in ts_sigs)


class TestBuildSignatureMapBash:
    @staticmethod
    def test_functions_detected(tmp_skill_dir):
        ctx = make_skill_context(tmp_skill_dir)
        sm = build_signature_map(ctx)
        sh_sigs = [s for s in sm.signatures if s.file_path == "run.sh"]
        names = {s.name for s in sh_sigs}
        assert "backup" in names
        assert "cleanup" in names

    @staticmethod
    def test_regex_fallback(tmp_skill_dir, monkeypatch):
        from security_skill_scan.readers import _signature_map
        monkeypatch.setattr(
            _signature_map, "_get_tree_sitter_parser",
            lambda ext: None,
        )
        ctx = make_skill_context(tmp_skill_dir)
        sm = build_signature_map(ctx)
        sh_sigs = [s for s in sm.signatures if s.file_path == "run.sh"]
        names = {s.name for s in sh_sigs}
        assert "backup" in names


# ═══════════════════════════════════════════════════════════════════════════
# §4 — header_for_chunk
# ═══════════════════════════════════════════════════════════════════════════


class TestHeaderForChunk:
    @staticmethod
    def test_python_style(minimal_signature_map):
        chunk = FileChunk(
            file_path="mod.py", start_line=1, end_line=10,
            is_code=True, content="x = 1\n",
        )
        header = header_for_chunk(chunk, minimal_signature_map)
        assert header.startswith("# === skill signatures ===")
        assert "# import os" in header
        assert "# def greet(name: str) -> str" in header
        assert "# class Greeter(Base)" in header
        assert header.endswith("# === end signatures ===\n")

    @staticmethod
    def test_javascript_style(minimal_signature_map):
        chunk = FileChunk(
            file_path="app.js", start_line=1, end_line=10,
            is_code=True, content="const x = 1;\n",
        )
        header = header_for_chunk(chunk, minimal_signature_map, language="javascript")
        assert header.startswith("// === skill signatures ===")
        assert "// import os" in header
        assert "// def greet(name: str) -> str" in header
        assert header.endswith("// === end signatures ===\n")

    @staticmethod
    def test_typescript_style(minimal_signature_map):
        chunk = FileChunk(
            file_path="app.ts", start_line=1, end_line=10,
            is_code=True, content="const x: number = 1;\n",
        )
        header = header_for_chunk(chunk, minimal_signature_map, language="typescript")
        assert header.startswith("// === skill signatures ===")

    @staticmethod
    def test_bash_style(minimal_signature_map):
        chunk = FileChunk(
            file_path="script.sh", start_line=1, end_line=10,
            is_code=True, content="echo hi\n",
        )
        header = header_for_chunk(chunk, minimal_signature_map, language="bash")
        assert header.startswith("# === skill signatures ===")

    @staticmethod
    def test_tsx_style(minimal_signature_map):
        chunk = FileChunk(
            file_path="comp.tsx", start_line=1, end_line=10,
            is_code=True, content="const x = 1;\n",
        )
        header = header_for_chunk(chunk, minimal_signature_map, language="tsx")
        assert header.startswith("// === skill signatures ===")

    @staticmethod
    def test_language_inferred_from_chunk():
        sig_map = SignatureMap(signatures=[], header_text="")
        chunk = FileChunk(
            file_path="foo.py", start_line=1, end_line=5,
            is_code=True, content="pass",
        )
        header = header_for_chunk(chunk, sig_map)
        assert header.startswith("# ===")

        chunk2 = FileChunk(
            file_path="foo.js", start_line=1, end_line=5,
            is_code=True, content="",
        )
        header2 = header_for_chunk(chunk2, sig_map)
        assert header2.startswith("// ===")

    @staticmethod
    def test_empty_signature_map():
        sig_map = SignatureMap(signatures=[], header_text="")
        chunk = FileChunk(
            file_path="mod.py", start_line=1, end_line=5,
            is_code=True, content="x = 1\n",
        )
        header = header_for_chunk(chunk, sig_map)
        assert header == "# === skill signatures ===\n# === end signatures ===\n"


# ═══════════════════════════════════════════════════════════════════════════
# §5 — Token-cap trimming
# ═══════════════════════════════════════════════════════════════════════════


class TestTokenCapTrimming:
    @staticmethod
    def test_fits_within_cap(minimal_signature_map):
        chunk = FileChunk(
            file_path="mod.py", start_line=1, end_line=10,
            is_code=True, content="x = 1\n",
        )
        injected = apply_signature_injection(chunk, minimal_signature_map, max_size_tokens=500)
        assert "# import os" in injected.content
        assert "# def greet(name: str) -> str" in injected.content

    @staticmethod
    def test_trim_with_low_cap():
        """Very small token cap should drop all but essential signatures."""
        sig_map = SignatureMap(
            signatures=[
                Signature(kind="import", name="os", file_path="x.py", line=1, signature="import os"),
                Signature(kind="import", name="sys", file_path="x.py", line=2, signature="import sys"),
                Signature(kind="function", name="foo", file_path="x.py", line=5, signature="def foo()"),
                Signature(kind="function", name="bar", file_path="x.py", line=8, signature="def bar()"),
                Signature(kind="class", name="MyClass", file_path="x.py", line=12, signature="class MyClass"),
            ],
            header_text="",
        )
        chunk = FileChunk(
            file_path="mod.py", start_line=1, end_line=10,
            is_code=True, content="x = 1\n",
        )
        # Cap at 1 token (4 chars) — should trim aggressively
        injected = apply_signature_injection(chunk, sig_map, max_size_tokens=1)
        # At minimum the header markers still present
        assert "# === skill signatures ===" in injected.content
        assert "# === end signatures ===" in injected.content

    @staticmethod
    def test_priority_order():
        """Imports should be kept over functions, functions over classes."""
        sig_map = SignatureMap(
            signatures=[
                Signature(kind="import", name="os", file_path="x.py", line=1, signature="import os"),
                Signature(kind="function", name="foo", file_path="x.py", line=3, signature="def foo()"),
                Signature(kind="class", name="MyClass", file_path="x.py", line=5, signature="class MyClass"),
            ],
            header_text="",
        )
        chunk = FileChunk(
            file_path="mod.py", start_line=1, end_line=10,
            is_code=True, content="x = 1\n",
        )
        # Cap at 16 tokens (64 chars) — marker + import fits, but function+class trimmed
        injected = apply_signature_injection(chunk, sig_map, max_size_tokens=16)
        content = injected.content
        assert "import os" in content
        assert "def foo" not in content
        assert "class MyClass" not in content

    @staticmethod
    def test_zero_cap_still_has_markers(minimal_signature_map):
        chunk = FileChunk(
            file_path="mod.py", start_line=1, end_line=10,
            is_code=True, content="x = 1\n",
        )
        injected = apply_signature_injection(chunk, minimal_signature_map, max_size_tokens=0)
        # Even with zero cap, header markers should be present
        assert "# === skill signatures ===" in injected.content
        assert "# === end signatures ===" in injected.content


# ═══════════════════════════════════════════════════════════════════════════
# §6 — apply_signature_injection
# ═══════════════════════════════════════════════════════════════════════════


class TestApplySignatureInjection:
    @staticmethod
    def test_returns_new_chunk(minimal_signature_map):
        chunk = FileChunk(
            file_path="mod.py", start_line=5, end_line=10,
            is_code=True, content="x = 1\ny = 2\n",
        )
        injected = apply_signature_injection(chunk, minimal_signature_map)
        assert injected is not chunk  # new instance
        assert injected.file_path == chunk.file_path
        assert injected.is_code == chunk.is_code

    @staticmethod
    def test_header_prepended(minimal_signature_map):
        chunk = FileChunk(
            file_path="mod.py", start_line=1, end_line=3,
            is_code=True, content="x = 1\n",
        )
        injected = apply_signature_injection(chunk, minimal_signature_map)
        assert injected.content.startswith("# === skill signatures ===")
        assert injected.content.endswith("x = 1\n")

    @staticmethod
    def test_original_content_preserved(minimal_signature_map):
        chunk = FileChunk(
            file_path="mod.py", start_line=1, end_line=3,
            is_code=True, content="x = 1\ny = 2\n",
        )
        injected = apply_signature_injection(chunk, minimal_signature_map)
        assert "x = 1" in injected.content
        assert "y = 2" in injected.content

    @staticmethod
    def test_start_line_unchanged(minimal_signature_map):
        chunk = FileChunk(
            file_path="mod.py", start_line=10, end_line=20,
            is_code=True, content="z = 3\n",
        )
        injected = apply_signature_injection(chunk, minimal_signature_map)
        assert injected.start_line == 10
        assert injected.end_line == 20

    @staticmethod
    def test_header_lines_stored(minimal_signature_map):
        chunk = FileChunk(
            file_path="mod.py", start_line=1, end_line=3,
            is_code=True, content="x = 1\n",
        )
        injected = apply_signature_injection(chunk, minimal_signature_map)
        lines = get_header_lines(injected)
        # header: "===...", 3 sig lines, "===...", ends with \n = 5 lines
        assert lines == 5

    @staticmethod
    def test_non_injected_chunk_returns_zero_header_lines():
        chunk = FileChunk(
            file_path="mod.py", start_line=1, end_line=3,
            is_code=True, content="x = 1\n",
        )
        assert get_header_lines(chunk) == 0

    @staticmethod
    def test_ast_summary_preserved(minimal_signature_map):
        chunk = FileChunk(
            file_path="mod.py", start_line=1, end_line=3,
            is_code=True, content="x = 1\n",
            ast_summary={"lang": "python"},
        )
        injected = apply_signature_injection(chunk, minimal_signature_map)
        assert injected.ast_summary == {"lang": "python"}


# ═══════════════════════════════════════════════════════════════════════════
# §7 — remap_injected_line
# ═══════════════════════════════════════════════════════════════════════════


class TestRemapInjectedLine:
    @staticmethod
    def test_line_in_header_returns_zero():
        assert remap_injected_line(1, 5) == 0
        assert remap_injected_line(3, 5) == 0
        assert remap_injected_line(5, 5) == 0

    @staticmethod
    def test_line_after_header():
        assert remap_injected_line(6, 5) == 1
        assert remap_injected_line(10, 5) == 5
        assert remap_injected_line(100, 5) == 95

    @staticmethod
    def test_zero_header_lines():
        assert remap_injected_line(1, 0) == 1
        assert remap_injected_line(5, 0) == 5

    @staticmethod
    def test_end_to_end_with_chunk(minimal_signature_map):
        """Line 1 of injected chunk's original content should map back."""
        chunk = FileChunk(
            file_path="mod.py", start_line=10, end_line=12,
            is_code=True, content="a = 1\nb = 2\nc = 3\n",
        )
        injected = apply_signature_injection(chunk, minimal_signature_map)
        h = get_header_lines(injected)
        # After injection: lines 1..h = header, line h+1 = "a = 1" (original line 1)
        original_line_1_in_chunk = remap_injected_line(h + 1, h)
        assert original_line_1_in_chunk == 1
        # Map to actual file line: chunk.start_line + original_line_1_in_chunk - 1
        assert chunk.start_line + original_line_1_in_chunk - 1 == 10

    @staticmethod
    def test_header_only_line_returns_zero(minimal_signature_map):
        chunk = FileChunk(
            file_path="mod.py", start_line=1, end_line=3,
            is_code=True, content="x = 1\n",
        )
        injected = apply_signature_injection(chunk, minimal_signature_map)
        h = get_header_lines(injected)
        # All lines up to h are in the header
        assert remap_injected_line(1, h) == 0
        assert remap_injected_line(h, h) == 0


# ═══════════════════════════════════════════════════════════════════════════
# §8 — End-to-end with real SkillContext (3-file skill)
# ═══════════════════════════════════════════════════════════════════════════


class TestBuildSignatureMapE2E:
    @staticmethod
    def test_all_files_scanned(tmp_skill_dir):
        ctx = make_skill_context(tmp_skill_dir)
        sm = build_signature_map(ctx)
        assert len(sm.signatures) >= 6  # 3 py + 2 js + 2 sh (at minimum)

    @staticmethod
    def test_header_text_concatenated(tmp_skill_dir):
        ctx = make_skill_context(tmp_skill_dir)
        sm = build_signature_map(ctx)
        assert sm.header_text  # non-empty
        assert "import os" in sm.header_text
        assert "def greet" in sm.header_text

    @staticmethod
    def test_inject_into_all_chunks(tmp_skill_dir):
        ctx = make_skill_context(tmp_skill_dir)
        sm = build_signature_map(ctx)
        for rel_path, chunks in ctx.chunks.items():
            for chunk in chunks:
                injected = apply_signature_injection(chunk, sm)
                assert "=== skill signatures ===" in injected.content
                assert injected.file_path == chunk.file_path
                assert injected.start_line == chunk.start_line

    @staticmethod
    def test_line_remapping_roundtrip(tmp_skill_dir):
        """Verify that after injection we can map back to original lines."""
        ctx = make_skill_context(tmp_skill_dir)
        sm = build_signature_map(ctx)
        for rel_path, chunks in ctx.chunks.items():
            for chunk in chunks:
                injected = apply_signature_injection(chunk, sm)
                h = get_header_lines(injected)
                # The first line of original content should be at line h+1
                original_first_line = remap_injected_line(h + 1, h)
                assert original_first_line == 1
                # Map to file: chunk.start_line + original_first_line - 1
                file_line = chunk.start_line + original_first_line - 1
                assert file_line == chunk.start_line
