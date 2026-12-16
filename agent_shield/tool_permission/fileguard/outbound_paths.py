# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Shared path normalization for outbound file tools and their permission checks."""

import ast
import json
import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit


def normalize_file_path_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return []
        if text[0] in "[(" and text[-1] in ")]":
            for loader in (json.loads, ast.literal_eval):
                try:
                    parsed = loader(text)
                except (TypeError, ValueError, SyntaxError):
                    continue
                if isinstance(parsed, (list, tuple)):
                    return [str(item).strip() for item in parsed if str(item).strip()]
                if isinstance(parsed, str):
                    return [parsed.strip()] if parsed.strip() else []
                break
        return [text]
    if isinstance(value, (list, tuple, set)):
        return [str(item).strip() for item in value if str(item).strip()]
    return [str(value)]


def is_public_file_url(value: str) -> bool:
    return value.strip().lower().startswith(("http://", "https://"))


class InvalidFileArgument(ValueError):
    """A registered path has no unambiguous local representation."""


def is_unc_path(path: Path) -> bool:
    name = path.as_posix().lower()
    if name.startswith(("//?/", "//./")):
        return name[4:].startswith("unc/")
    return name.startswith("//")


def resolve_policy_path(path: Path) -> Path:
    """Never query a remote share to construct a permission subject."""
    if is_unc_path(path):
        return Path(os.path.normpath(path))
    return path.resolve()


def _decode_file_uri(value: str) -> Path | None:
    """Decode exactly once without accessing the file system."""
    text = value.strip()
    if not text.lower().startswith("file:"):
        return None
    try:
        if not text.lower().startswith("file://") or re.search(
            r"[\x00-\x1f\\?#]|%(?![\da-fA-F]{2})", text,
        ):
            raise ValueError
        uri = urlsplit(text)
        path = unquote(uri.path, errors="strict")
        single_root = path.startswith("/") and not path.startswith("//")
        if not single_root or "\\" in path or "\0" in path:
            raise ValueError
        host = uri.netloc
        if host and host.lower() != "localhost":
            if (not re.fullmatch(r"[\w-]+(?:\.[\w-]+)*", host)
                    or path.split("/")[1] in {"", ".", ".."} or ":" in path):
                raise ValueError
            path = f"//{host}{path}"
        elif os.name == "nt":
            if not re.match(r"^/[A-Za-z]:/", path) or ":" in path[3:]:
                raise ValueError
            path = path[1:]
        return Path(path)
    except ValueError as exc:
        raise InvalidFileArgument("Invalid local file URI") from exc


def file_uri_path(value: str) -> Path | None:
    path = _decode_file_uri(value)
    try:
        return resolve_policy_path(path) if path is not None else None
    except (OSError, RuntimeError, ValueError) as exc:
        raise InvalidFileArgument("Invalid local file URI") from exc


def resolve_outbound_path(value: str, base: Path | None = None) -> Path:
    """Resolve ``value`` against ``base``.

    An absolute ``value`` does not use ``base``. A relative ``value`` requires
    ``base``; the process working directory is not a substitute.
    """
    local = file_uri_path(value)
    if local is not None:
        return local
    path = Path(value)
    if path.is_absolute():
        return resolve_policy_path(path)
    if base is None:
        raise ValueError("relative outbound path requires a base directory")
    return resolve_policy_path(base / path)
