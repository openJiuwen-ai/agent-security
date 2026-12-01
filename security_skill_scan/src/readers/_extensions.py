"""File extension classification (§10.1).

Defines which file extensions are treated as code, text, or skipped entirely.
"""

from __future__ import annotations

from pathlib import PurePosixPath

# ─── Code extensions ───────────────────────────────────────────────────────

CODE_EXTENSIONS: frozenset[str] = frozenset({
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".mjs",
    ".cjs",
    ".tsx",
    ".sh",
})

# ─── Text / documentation extensions ───────────────────────────────────────

TEXT_EXTENSIONS: frozenset[str] = frozenset({
    ".md",
    ".txt",
    ".json",
    ".yaml",
    ".yml",
    # §coverage: credential / config plaintext formats commonly used in skills
    ".env",
    # MCP server/config plaintext files (e.g. sample.env.mcp)
    ".mcp",
    ".ini",
    ".cfg",
    ".conf",
    ".toml",
    ".xml",
    ".html",
    ".htm",
    ".css",
    # §coverage: a .pth file is plain text AND is executed by the interpreter
    # at startup, so a .pth shipped inside a wheel must reach the scanners
    # (the text-discovery prompt flags it as a startup execution hook).
    ".pth",
    # NOTE: data files (.csv/.tsv) are intentionally NOT included — they are
    # data payloads, not instruction carriers, and scanning them raises
    # noise without security value.
})

# ─── Binary / compiled / archive / encrypted — skip content ────────────────
#
# §coverage: UNKNOWN_SKIP was removed. All extensions not in CODE_EXTENSIONS
# or TEXT_EXTENSIONS now fall through to the ``unknown extension`` branch in
# ``SkillContextBuilder.build`` — metadata-only, with a TODO to emit a finding
# from ``FileIntegrityStage``. Rationale: the previous whitelist silently
# skipped binaries/archives/encrypted files (no audit trail), indistinguishable
# from "unknown extension not yet declared". Unifying the two paths lets
# ``FileIntegrityStage`` flag ALL non-scanned files uniformly; binary files
# get a low-severity finding (noise) rather than being silently dropped.
# Callers that previously imported UNKNOWN_SKIP should remove the import.


def extension_of(path: str | PurePosixPath) -> str:
    """Return the lowercase extension of *path* in a dotfile-aware way.

    ``Path(".env").suffix`` is ``""``, which would silently classify a
    ``.env`` credential file as an unknown extension.  ``.env`` and
    ``.env.*`` therefore map to ``.env``; other dotfiles keep their name
    (``.gitignore``).  Archive member keys (``pkg.zip!/inner.py``) are
    handled because only the final path component is inspected.
    """
    name = PurePosixPath(str(path)).name.lower()
    if name == ".env" or name.startswith(".env."):
        return ".env"
    if name.startswith(".") and name.count(".") == 1:
        return name
    return PurePosixPath(name).suffix.lower()


DEFAULT_CODE_CAP_LINES: int = 2000
"""Maximum lines per chunk for code files before splitting."""
DEFAULT_TEXT_CAP_LINES: int = 1000
"""Maximum lines per chunk for text files before splitting."""
