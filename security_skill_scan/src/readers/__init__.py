"""Readers — input layer for skill directory scanning.

Exports the key constants and functions used by ``SkillContextBuilder``.
"""

from __future__ import annotations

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

__all__ = [
    "CODE_EXTENSIONS",
    "DEFAULT_CODE_CAP_LINES",
    "DEFAULT_TEXT_CAP_LINES",
    "TEXT_EXTENSIONS",
    "_add_chunks_for_file",
    "_extract_file_ast",
    "_filter_ast_by_range",
]
