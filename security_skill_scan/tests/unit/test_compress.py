# pylint: disable=all
"""Tests for readers/_compress.py — code serializer."""
from __future__ import annotations

import pytest

from security_skill_scan.readers._compress import (
    CompressionResult,
    remap_line,
    serialize_code,
)


class TestSerializePython:
    def test_drops_comment_lines(self):
        source = "# top comment\ndef foo():\n    pass\n"
        result = serialize_code(source, ".py")
        assert "top comment" not in result.compressed_text
        assert "def foo()" in result.compressed_text
        assert result.compressed_lines < result.original_lines

    def test_drops_blank_lines(self):
        source = "def foo():\n    pass\n\n\n\n"
        result = serialize_code(source, ".py")
        assert "def foo()" in result.compressed_text
        assert result.compressed_lines < result.original_lines

    def test_preserves_line_mapping(self):
        source = "a = 1\n# comment\nb = 2\n"
        result = serialize_code(source, ".py")
        assert result.line_map[1] == 1
        assert result.line_map[2] == 3

    def test_keeps_code_only_lines(self):
        source = "x = 1\ny = 2\n"
        result = serialize_code(source, ".py")
        assert "x = 1" in result.compressed_text
        assert "y = 2" in result.compressed_text

    def test_compression_ratio_reasonable(self):
        source = "# " + "\n".join(["#"] * 50) + "\n" + "\n".join(["x = i" for i in range(10)])
        result = serialize_code(source, ".py")
        assert result.compression_ratio < 0.6

    def test_inline_comment_in_python(self):
        """Python trailing comments are detected by tokenizer."""
        source = "x = 1  # inline\n"
        result = serialize_code(source, ".py")
        assert "x = 1" in result.compressed_text
        assert "# inline" not in result.compressed_text


class TestSerializeJavaScript:
    def test_drops_line_comments(self):
        source = "// comment\nfunction foo() {}\n"
        result = serialize_code(source, ".js")
        assert "comment" not in result.compressed_text
        assert "function foo()" in result.compressed_text

    def test_drops_blank_lines(self):
        source = "function foo() {}\n\n\n\nfunction bar() {}\n"
        result = serialize_code(source, ".js")
        assert "function foo()" in result.compressed_text
        assert "function bar()" in result.compressed_text
        assert result.compressed_lines < result.original_lines


class TestSerializeShell:
    def test_drops_shell_comments(self):
        source = "# bash comment\nfoo() {\n    echo hi\n}\n"
        result = serialize_code(source, ".sh")
        assert "bash comment" not in result.compressed_text
        assert "foo()" in result.compressed_text


class TestSerializeEdgeCases:
    def test_empty_source(self):
        result = serialize_code("", ".py")
        assert result.compressed_text == ""
        assert result.compression_ratio == 1.0

    def test_only_comments(self):
        source = "# a\n# b\n# c\n"
        result = serialize_code(source, ".py")
        assert result.compressed_text.strip() == ""

    def test_unsupported_extension_returns_source(self):
        source = "x = 1\n"
        result = serialize_code(source, ".txt")
        assert result.compressed_text == source

    def test_remap_line(self):
        result = serialize_code("a\n# c\nb\n", ".py")
        assert remap_line(1, result.line_map) == 1
        assert remap_line(2, result.line_map) == 3


class TestCompressionResult:
    def test_dataclass_fields(self):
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
