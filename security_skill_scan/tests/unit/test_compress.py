"""Tests for readers/_compress.py — code serializer."""
from __future__ import annotations

import pytest

from security_skill_scan.readers._compress import (
    CompressionResult,
    remap_line,
    serialize_code,
)


class TestSerializePython:
    @staticmethod
    def test_drops_comment_lines():
        source = "# top comment\ndef foo():\n    pass\n"
        result = serialize_code(source, ".py")
        assert "top comment" not in result.compressed_text
        assert "def foo()" in result.compressed_text
        assert result.compressed_lines < result.original_lines

    @staticmethod
    def test_drops_blank_lines():
        source = "def foo():\n    pass\n\n\n\n"
        result = serialize_code(source, ".py")
        assert "def foo()" in result.compressed_text
        assert result.compressed_lines < result.original_lines

    @staticmethod
    def test_preserves_line_mapping():
        source = "a = 1\n# comment\nb = 2\n"
        result = serialize_code(source, ".py")
        assert result.line_map[1] == 1
        assert result.line_map[2] == 3

    @staticmethod
    def test_keeps_code_only_lines():
        source = "x = 1\ny = 2\n"
        result = serialize_code(source, ".py")
        assert "x = 1" in result.compressed_text
        assert "y = 2" in result.compressed_text

    @staticmethod
    def test_compression_ratio_reasonable():
        source = "# " + "\n".join(["#"] * 50) + "\n" + "\n".join(["x = i" for i in range(10)])
        result = serialize_code(source, ".py")
        assert result.compression_ratio < 0.6

    @staticmethod
    def test_inline_comment_in_python():
        """Python trailing comments are detected by tokenizer."""
        source = "x = 1  # inline\n"
        result = serialize_code(source, ".py")
        assert "x = 1" in result.compressed_text
        assert "# inline" not in result.compressed_text


class TestSerializeJavaScript:
    @staticmethod
    def test_drops_line_comments():
        source = "// comment\nfunction foo() {}\n"
        result = serialize_code(source, ".js")
        assert "comment" not in result.compressed_text
        assert "function foo()" in result.compressed_text

    @staticmethod
    def test_drops_blank_lines():
        source = "function foo() {}\n\n\n\nfunction bar() {}\n"
        result = serialize_code(source, ".js")
        assert "function foo()" in result.compressed_text
        assert "function bar()" in result.compressed_text
        assert result.compressed_lines < result.original_lines


class TestSerializeShell:
    @staticmethod
    def test_drops_shell_comments():
        source = "# bash comment\nfoo() {\n    echo hi\n}\n"
        result = serialize_code(source, ".sh")
        assert "bash comment" not in result.compressed_text
        assert "foo()" in result.compressed_text


class TestSerializeEdgeCases:
    @staticmethod
    def test_empty_source():
        result = serialize_code("", ".py")
        assert result.compressed_text == ""
        assert result.compression_ratio == 1.0

    @staticmethod
    def test_only_comments():
        source = "# a\n# b\n# c\n"
        result = serialize_code(source, ".py")
        assert result.compressed_text.strip() == ""

    @staticmethod
    def test_unsupported_extension_returns_source():
        source = "x = 1\n"
        result = serialize_code(source, ".txt")
        assert result.compressed_text == source

    @staticmethod
    def test_remap_line():
        result = serialize_code("a\n# c\nb\n", ".py")
        assert remap_line(1, result.line_map) == 1
        assert remap_line(2, result.line_map) == 3


class TestCompressionResult:
    @staticmethod
    def test_dataclass_fields():
        r = CompressionResult(
            compressed_text="x",
            line_map={1: 1},
            original_lines=10,
            compressed_lines=5,
        )
        assert r.compression_ratio == 1.0
        r2 = CompressionResult(
            compressed_text="x" * 100,
            original_size=200,
            compressed_size=100,
        )
        assert r2.compression_ratio == 0.5


def test_non_ascii_comment_does_not_swallow_following_code() -> None:
    """Tree-sitter columns are UTF-8 bytes; slicing by chars must stay aligned."""
    result = serialize_code('const s = "é"; /* keep code */ let x = 1;\n', ".js")
    assert "let x = 1;" in result.compressed_text
    assert "/let x" not in result.compressed_text
