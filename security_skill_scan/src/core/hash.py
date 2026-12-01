"""Directory hashing for skill scan (§10.4).

Computes a SHA-256 hash of an entire skill directory by concatenating
``(rel_path, \\0, content, \\0)`` for every readable file, sorted by relative path.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

_HASH_BLOCK_BYTES = 1 << 20


def compute_dir_hash(skill_path: Path) -> str:
    """Compute a deterministic SHA-256 hash for *skill_path*.

    Includes **all** readable files — regardless of extension — so that any
    content change in the skill directory produces a different hash.

    Sorting is done by the relative path string to ensure cross-platform
    determinism (the filesystem walk order is irrelevant).

    §coverage: symlink-escape files (resolved path outside *skill_path*) are
    NOT special-cased here — their symlink path string contributes to the
    hash, but the target's bytes are read via ``read_bytes`` (follows the link).
    This is deliberate: ``FileIntegrityStage`` (planned) will emit a critical
    finding for symlink escapes, so the hash layer does not need to defend.
    Keeping the hash algorithm simple lets other modules reuse the same logic
    for skill-content comparison.
    """
    hasher = hashlib.sha256()

    for fpath in sorted(skill_path.rglob("*"), key=lambda p: str(p.relative_to(skill_path))):
        if not fpath.is_file():
            continue
        try:
            rel = str(fpath.relative_to(skill_path))
            with fpath.open("rb") as fh:
                hasher.update(rel.encode("utf-8"))
                hasher.update(b"\0")
                for block in iter(lambda: fh.read(_HASH_BLOCK_BYTES), b""):
                    hasher.update(block)
                hasher.update(b"\0")
        except (OSError, PermissionError, ValueError):
            # Permission denied, broken symlink, or path outside root
            continue

    return hasher.hexdigest()
