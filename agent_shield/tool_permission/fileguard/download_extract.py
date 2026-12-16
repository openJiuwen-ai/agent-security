# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Path-access extraction for downloaders and process-redirection commands.

Keeps remote URLs (``http://``, ``https://``, ``ftp://``) out of local path
checks while extracting explicit output files, upload/input files, and
``file://`` local reads with the right permission axis.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal
from urllib.parse import unquote, urlparse

from .command_sets import (
    PS_DOWNLOAD_READ_FLAGS,
    PS_DOWNLOAD_WRITE_FLAGS,
    PS_PROCESS_EXEC_FLAGS,
    PS_PROCESS_READ_FLAGS,
    PS_PROCESS_WRITE_FLAGS,
)

FileAction = Literal["read", "write", "exec"]
OperandResolver = Callable[[str, bool], Path | None]
PathResolver = Callable[[Path], Path]

_URL_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]+://")
_WIN_ABS_RE = re.compile(r"^[A-Za-z]:[\\/]")
_WIN_DRIVE_URL_PATH_RE = re.compile(r"^/[A-Za-z]:[\\/]")
_WIN_DRIVE_NETLOC_RE = re.compile(r"^[A-Za-z]:$")

_PS_WEB_CMDS = frozenset({
    "invoke-webrequest", "iwr", "invoke-restmethod", "irm",
})
_PROC_REDIRECT_CMDS = frozenset({"start-process", "saps", "start"})
_PS_PROC_VALUE_FLAGS = frozenset({
    "-argumentlist", "-args", "-workingdirectory", "-verb",
    "-credential", "-windowstyle",
})

_CURL_WRITE_LONG = frozenset({
    "--output", "--dump-header", "--cookie-jar", "--trace", "--trace-ascii",
})
_CURL_WRITE_SHORT = frozenset({"-o", "-D", "-c"})
_CURL_READ_FLAGS = frozenset({"-T", "--upload-file", "-K", "--config"})
_CURL_DATA_FLAGS = frozenset({
    "-d", "--data", "--data-ascii", "--data-binary", "--data-urlencode",
})
_CURL_LITERAL_DATA_FLAGS = frozenset({"--data-raw"})
_CURL_BOOL_SHORT = frozenset("sSLkfiIvgNJO#46q")

_WGET_WRITE_FLAGS = frozenset({
    "-O", "--output-document", "-o", "--output-file", "-a", "--append-output",
})
_WGET_READ_FLAGS = frozenset({"-i", "--input-file", "--post-file"})
_WGET_BOOL_SHORT = frozenset("qvcNrkpS46n")

_CERTUTIL_COPY_MODES = frozenset({
    "-decode", "/decode", "-decodehex", "/decodehex",
    "-encode", "/encode", "-encodehex", "/encodehex",
})
_CERTUTIL_URLCACHE_FLAGS = frozenset({"-urlcache", "/urlcache"})


@dataclass
class _CurlState:
    out: list[tuple[Path, FileAction]] = field(default_factory=list)
    explicit_outputs: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    remote_name: bool = False
    output_dir: Path | None = None


@dataclass
class _WgetState:
    out: list[tuple[Path, FileAction]] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    explicit_output: bool = False
    no_download: bool = False
    prefix_dir: Path | None = None


def _unquote(token: str) -> str:
    text = token.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        return text[1:-1]
    return text


def _file_url_to_path_text(raw: str) -> str | None:
    cleaned = _unquote(raw)
    if not cleaned.lower().startswith("file://"):
        return None
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() != "file":
        return None
    path_text = unquote(parsed.path or "")
    if parsed.netloc and parsed.netloc.lower() != "localhost":
        if _WIN_DRIVE_NETLOC_RE.match(parsed.netloc):
            path_text = f"{parsed.netloc}{path_text}"
        else:
            path_text = f"//{parsed.netloc}{path_text}"
    elif _WIN_DRIVE_URL_PATH_RE.match(path_text):
        path_text = path_text[1:]
    return path_text or None


def _is_remote_url(raw: str) -> bool:
    cleaned = _unquote(raw)
    if cleaned.lower().startswith("file://"):
        return False
    if _WIN_ABS_RE.match(cleaned):
        return False
    return bool(_URL_SCHEME_RE.match(cleaned))


def _url_filename(url: str, *, decode: bool = True) -> str | None:
    parsed = urlparse(_unquote(url))
    raw_path = unquote(parsed.path or "") if decode else (parsed.path or "")
    name = raw_path.rstrip("/").rsplit("/", 1)[-1]
    return name or None


def _split_ps_flag(raw: str) -> tuple[str, str | None]:
    bare = _unquote(raw)
    if not bare.startswith("-"):
        return "", None
    if ":" in bare:
        flag, value = bare.split(":", 1)
        # PowerShell accepts both -Name:value and -Name: value.
        return flag.lower(), value or None
    return bare.lower(), None


def _consume_flag_value(
    tokens: list[str],
    idx: int,
    inline_val: str | None,
) -> tuple[str | None, int]:
    if inline_val is not None:
        return inline_val, idx + 1
    if idx + 1 < len(tokens):
        return tokens[idx + 1], idx + 2
    return None, idx + 1


def _append_resolved(
    out: list[tuple[Path, FileAction]],
    raw: str | None,
    action: FileAction,
    resolve_operand: OperandResolver,
    *,
    bare: bool = True,
    ignore_dash: bool = True,
) -> None:
    if not raw:
        return
    cleaned = _unquote(raw)
    if not cleaned or (ignore_dash and cleaned == "-"):
        return
    if _is_remote_url(cleaned):
        return
    file_url_path = _file_url_to_path_text(cleaned)
    target = file_url_path if file_url_path is not None else raw
    path = resolve_operand(target, bare)
    if path is not None:
        out.append((path, action))


def _append_file_url_read(
    out: list[tuple[Path, FileAction]],
    raw: str,
    resolve_operand: OperandResolver,
) -> None:
    path_text = _file_url_to_path_text(raw)
    if path_text is None:
        return
    path = resolve_operand(path_text, True)
    if path is not None:
        out.append((path, "read"))


def _default_resolve_path(path: Path) -> Path:
    if os.name != "nt" and _WIN_ABS_RE.match(str(path)):
        text = str(path).strip().strip('"').strip("'")
        while len(text) > 3 and text.endswith(("\\", "/")):
            text = text[:-1]
        return Path(text)
    return path.resolve()


def _resolve_in_dir(
    name: str | None,
    target_dir: Path | None,
    resolve_operand: OperandResolver,
    *,
    literal_name: bool = False,
    resolve_path: PathResolver = _default_resolve_path,
) -> Path | None:
    if name:
        if literal_name and target_dir is not None:
            return resolve_path(target_dir / name)
        candidate = str(target_dir / name) if target_dir is not None else name
        return resolve_operand(candidate, True)
    return target_dir


def _extract_ps_web(
    tokens: list[str],
    resolve_operand: OperandResolver,
) -> list[tuple[Path, FileAction]]:
    out: list[tuple[Path, FileAction]] = []
    idx = 1
    while idx < len(tokens):
        flag, inline = _split_ps_flag(tokens[idx])
        if flag in PS_DOWNLOAD_WRITE_FLAGS:
            val, idx = _consume_flag_value(tokens, idx, inline)
            _append_resolved(out, val, "write", resolve_operand)
        elif flag in PS_DOWNLOAD_READ_FLAGS:
            val, idx = _consume_flag_value(tokens, idx, inline)
            _append_resolved(out, val, "read", resolve_operand)
        elif flag == "-uri":
            val, idx = _consume_flag_value(tokens, idx, inline)
            if val is not None:
                _append_file_url_read(out, val, resolve_operand)
        else:
            _append_file_url_read(out, tokens[idx], resolve_operand)
            idx += 1
    return out


def _extract_start_process(
    cmd0: str,
    tokens: list[str],
    resolve_operand: OperandResolver,
) -> list[tuple[Path, FileAction]]:
    out: list[tuple[Path, FileAction]] = []
    saw_filepath = False
    positional_target: str | None = None
    idx = 1
    while idx < len(tokens):
        raw = tokens[idx]
        flag, inline = _split_ps_flag(raw)
        if flag in PS_PROCESS_WRITE_FLAGS:
            val, idx = _consume_flag_value(tokens, idx, inline)
            _append_resolved(out, val, "write", resolve_operand)
        elif flag in PS_PROCESS_READ_FLAGS:
            val, idx = _consume_flag_value(tokens, idx, inline)
            _append_resolved(out, val, "read", resolve_operand)
        elif flag in PS_PROCESS_EXEC_FLAGS:
            saw_filepath = True
            val, idx = _consume_flag_value(tokens, idx, inline)
            _append_resolved(out, val, "exec", resolve_operand, bare=False)
        elif flag in _PS_PROC_VALUE_FLAGS:
            _, idx = _consume_flag_value(tokens, idx, inline)
        elif flag or _is_windows_flag(raw):
            idx += 1
        else:
            cleaned = _unquote(raw)
            is_cmd_title = (
                cmd0 == "start"
                and positional_target is None
                and raw.startswith(('"', "'"))
                and (not cleaned or (resolve_operand(raw, False) is None))
            )
            if not is_cmd_title and positional_target is None and cleaned:
                positional_target = raw
            idx += 1
    if not saw_filepath and positional_target is not None:
        _append_resolved(out, positional_target, "exec", resolve_operand, bare=False)
    return out


def _extract_bits_transfer(
    tokens: list[str],
    resolve_operand: OperandResolver,
) -> list[tuple[Path, FileAction]]:
    out: list[tuple[Path, FileAction]] = []
    saw_named = False
    positionals: list[str] = []
    idx = 1
    while idx < len(tokens):
        flag, inline = _split_ps_flag(tokens[idx])
        if flag in {"-destination", "-destinationpath"}:
            saw_named = True
            val, idx = _consume_flag_value(tokens, idx, inline)
            _append_resolved(out, val, "write", resolve_operand)
        elif flag == "-source":
            saw_named = True
            val, idx = _consume_flag_value(tokens, idx, inline)
            _append_resolved(out, val, "read", resolve_operand)
        elif flag:
            idx += 1
        else:
            positionals.append(tokens[idx])
            idx += 1
    if not saw_named and len(positionals) >= 2:
        _append_resolved(out, positionals[0], "read", resolve_operand)
        _append_resolved(out, positionals[1], "write", resolve_operand)
    return out


def _parse_curl_short_group(bare: str) -> tuple[bool, bool, str | None]:
    """Return ``(has_remote_name, needs_next_output, attached_output)``."""
    body = bare[1:]
    remote_name = False
    for pos, ch in enumerate(body):
        if ch == "o":
            attached = body[pos + 1:]
            return remote_name, not attached, attached or None
        if ch == "O":
            remote_name = True
        elif ch not in _CURL_BOOL_SHORT:
            return False, False, None
    return remote_name, False, None


def _step_curl_option(
    tokens: list[str],
    idx: int,
    state: _CurlState,
    resolve_operand: OperandResolver,
) -> int | None:
    raw = tokens[idx]
    bare = _unquote(raw)
    ps_flag, ps_inline = _split_ps_flag(raw)
    if ps_flag in PS_DOWNLOAD_WRITE_FLAGS:
        val, next_idx = _consume_flag_value(tokens, idx, ps_inline)
        if val is not None:
            state.explicit_outputs.append(val)
        return next_idx
    if ps_flag in PS_DOWNLOAD_READ_FLAGS:
        val, next_idx = _consume_flag_value(tokens, idx, ps_inline)
        _append_resolved(state.out, val, "read", resolve_operand)
        return next_idx
    opt, has_eq, eq_val = bare.partition("=")
    inline = eq_val if has_eq else None
    if opt in _CURL_WRITE_LONG or bare in _CURL_WRITE_SHORT:
        val, next_idx = _consume_flag_value(tokens, idx, inline)
        if opt in {"-o", "--output"}:
            if val is not None:
                state.explicit_outputs.append(val)
        else:
            _append_resolved(state.out, val, "write", resolve_operand)
        return next_idx
    if opt == "--output-dir":
        val, next_idx = _consume_flag_value(tokens, idx, inline)
        if val is not None:
            state.output_dir = resolve_operand(val, True)
        return next_idx
    if opt in {"-O", "--remote-name", "--remote-name-all"}:
        state.remote_name = True
        return idx + 1
    if opt in _CURL_READ_FLAGS:
        val, next_idx = _consume_flag_value(tokens, idx, inline)
        _append_resolved(state.out, val, "read", resolve_operand)
        return next_idx
    if opt in _CURL_LITERAL_DATA_FLAGS:
        _, next_idx = _consume_flag_value(tokens, idx, inline)
        return next_idx
    if opt in _CURL_DATA_FLAGS:
        val, next_idx = _consume_flag_value(tokens, idx, inline)
        cleaned = _unquote(val) if val is not None else ""
        if cleaned.startswith("@") and cleaned != "@-":
            _append_resolved(state.out, cleaned[1:], "read", resolve_operand)
        return next_idx
    return None


def _finalize_curl_outputs(
    state: _CurlState,
    resolve_operand: OperandResolver,
    base: Path | None,
    resolve_path: PathResolver = _default_resolve_path,
) -> list[tuple[Path, FileAction]]:
    target_dir = state.output_dir if state.output_dir is not None else base
    for output_tok in state.explicit_outputs:
        cleaned = _unquote(output_tok)
        if not cleaned or cleaned == "-":
            continue
        is_abs = Path(cleaned).is_absolute() or bool(_WIN_ABS_RE.match(cleaned))
        if state.output_dir is not None and not is_abs:
            path = _resolve_in_dir(cleaned, state.output_dir, resolve_operand, resolve_path=resolve_path)
            if path is not None:
                state.out.append((path, "write"))
        else:
            _append_resolved(state.out, output_tok, "write", resolve_operand)
    if state.remote_name and not state.explicit_outputs:
        if state.urls:
            for url in state.urls:
                path = _resolve_in_dir(
                    _url_filename(url, decode=False),
                    target_dir,
                    resolve_operand,
                    literal_name=True,
                    resolve_path=resolve_path,
                )
                if path is not None:
                    state.out.append((path, "write"))
        elif target_dir is not None:
            state.out.append((target_dir, "write"))
    return state.out


def _extract_curl(
    tokens: list[str],
    resolve_operand: OperandResolver,
    base: Path | None,
    resolve_path: PathResolver = _default_resolve_path,
) -> list[tuple[Path, FileAction]]:
    state = _CurlState()
    idx = 1
    while idx < len(tokens):
        raw = tokens[idx]
        bare = _unquote(raw)
        if bare == "--":
            for tail in tokens[idx + 1:]:
                _append_file_url_read(state.out, tail, resolve_operand)
                if _is_remote_url(tail):
                    state.urls.append(tail)
            break
        handled = _step_curl_option(tokens, idx, state, resolve_operand)
        if handled is not None:
            idx = handled
            continue
        if bare.startswith("-") and not bare.startswith("--") and len(bare) > 1:
            grp_remote, needs_next, attached = _parse_curl_short_group(bare)
            state.remote_name = state.remote_name or grp_remote
            if attached is not None:
                state.explicit_outputs.append(attached)
                idx += 1
                continue
            if needs_next:
                val, idx = _consume_flag_value(tokens, idx, None)
                if val is not None:
                    state.explicit_outputs.append(val)
                continue
        _append_file_url_read(state.out, raw, resolve_operand)
        if _is_remote_url(raw):
            state.urls.append(raw)
        idx += 1
    return _finalize_curl_outputs(state, resolve_operand, base, resolve_path=resolve_path)


def _parse_wget_short_group(bare: str) -> tuple[bool, str | None]:
    """Return ``(has_output_flag, attached_value_or_none)`` for ``-qO...``."""
    body = bare[1:]
    for pos, ch in enumerate(body):
        if ch == "O":
            attached = body[pos + 1:]
            return True, attached or None
        if ch not in _WGET_BOOL_SHORT:
            return False, None
    return False, None


def _step_wget_option(
    tokens: list[str],
    idx: int,
    state: _WgetState,
    resolve_operand: OperandResolver,
) -> int | None:
    raw = tokens[idx]
    bare = _unquote(raw)
    ps_flag, ps_inline = _split_ps_flag(raw)
    if ps_flag in PS_DOWNLOAD_WRITE_FLAGS:
        state.explicit_output = True
        val, next_idx = _consume_flag_value(tokens, idx, ps_inline)
        _append_resolved(state.out, val, "write", resolve_operand)
        return next_idx
    if ps_flag in PS_DOWNLOAD_READ_FLAGS:
        val, next_idx = _consume_flag_value(tokens, idx, ps_inline)
        _append_resolved(state.out, val, "read", resolve_operand)
        return next_idx
    opt, has_eq, eq_val = bare.partition("=")
    inline = eq_val if has_eq else None
    if opt in {"--spider", "--version", "-V", "--help", "-h"}:
        state.no_download = True
        return idx + 1
    if opt in _WGET_WRITE_FLAGS:
        if opt in {"-O", "--output-document"}:
            state.explicit_output = True
        val, next_idx = _consume_flag_value(tokens, idx, inline)
        _append_resolved(state.out, val, "write", resolve_operand)
        return next_idx
    if opt in {"-P", "--directory-prefix"}:
        val, next_idx = _consume_flag_value(tokens, idx, inline)
        if val is not None:
            state.prefix_dir = resolve_operand(val, True)
        return next_idx
    if bare.startswith("-P") and len(bare) > 2:
        state.prefix_dir = resolve_operand(bare[2:], True)
        return idx + 1
    if opt in _WGET_READ_FLAGS:
        val, next_idx = _consume_flag_value(tokens, idx, inline)
        _append_resolved(state.out, val, "read", resolve_operand)
        return next_idx
    return None


def _extract_wget(
    tokens: list[str],
    resolve_operand: OperandResolver,
    base: Path | None,
) -> list[tuple[Path, FileAction]]:
    state = _WgetState()
    idx = 1
    while idx < len(tokens):
        raw = tokens[idx]
        bare = _unquote(raw)
        handled = _step_wget_option(tokens, idx, state, resolve_operand)
        if handled is not None:
            idx = handled
            continue
        if bare.startswith("-") and not bare.startswith("--") and len(bare) > 1:
            has_o, attached = _parse_wget_short_group(bare)
            if has_o:
                state.explicit_output = True
                if attached is not None:
                    _append_resolved(state.out, attached, "write", resolve_operand)
                    idx += 1
                else:
                    val, idx = _consume_flag_value(tokens, idx, None)
                    _append_resolved(state.out, val, "write", resolve_operand)
                continue
        _append_file_url_read(state.out, raw, resolve_operand)
        if _is_remote_url(raw):
            state.urls.append(raw)
        idx += 1

    if state.urls and not state.explicit_output and not state.no_download:
        target_dir = state.prefix_dir if state.prefix_dir is not None else base
        for url in state.urls:
            name = _url_filename(url) or "index.html"
            path = _resolve_in_dir(name, target_dir, resolve_operand)
            if path is not None:
                state.out.append((path, "write"))
    return state.out


def _is_windows_flag(token: str) -> bool:
    bare = _unquote(token)
    if bare.startswith("-"):
        return True
    return bare.startswith("/") and "\\" not in bare and bare.count("/") == 1


def _extract_certutil(
    tokens: list[str],
    resolve_operand: OperandResolver,
) -> list[tuple[Path, FileAction]]:
    out: list[tuple[Path, FileAction]] = []
    lowered = [_unquote(tok).lower() for tok in tokens[1:]]
    positionals = [tok for tok in tokens[1:] if not _is_windows_flag(tok)]
    if any(tok in _CERTUTIL_URLCACHE_FLAGS for tok in lowered):
        for tok in positionals:
            _append_file_url_read(out, tok, resolve_operand)
        if len(positionals) >= 2:
            _append_resolved(out, positionals[-1], "write", resolve_operand)
        return out
    if any(tok in _CERTUTIL_COPY_MODES for tok in lowered) and len(positionals) >= 2:
        _append_resolved(out, positionals[0], "read", resolve_operand)
        _append_resolved(out, positionals[1], "write", resolve_operand)
    return out


def _extract_bitsadmin(
    tokens: list[str],
    resolve_operand: OperandResolver,
) -> list[tuple[Path, FileAction]]:
    out: list[tuple[Path, FileAction]] = []
    lowered = [_unquote(tok).lower() for tok in tokens[1:]]
    if "/transfer" not in lowered and "-transfer" not in lowered:
        return out
    positionals: list[str] = []
    idx = 1
    while idx < len(tokens):
        bare = _unquote(tokens[idx]).lower()
        if bare in {"/priority", "-priority"}:
            idx += 2
        elif _is_windows_flag(tokens[idx]):
            idx += 1
        else:
            positionals.append(tokens[idx])
            idx += 1
    for tok in positionals:
        _append_file_url_read(out, tok, resolve_operand)
    if len(positionals) >= 3:
        _append_resolved(out, positionals[-1], "write", resolve_operand)
    return out


def extract_download_or_process_accesses(
    cmd0: str,
    tokens: list[str],
    resolve_operand: OperandResolver,
    *,
    base: Path | None,
    resolve_path: PathResolver = _default_resolve_path,
) -> list[tuple[Path, FileAction]]:
    """Extract file accesses for registered download / process-redirect tools."""
    if cmd0 in _PS_WEB_CMDS:
        return _extract_ps_web(tokens, resolve_operand)
    if cmd0 in _PROC_REDIRECT_CMDS:
        return _extract_start_process(cmd0, tokens, resolve_operand)
    if cmd0 == "start-bitstransfer":
        return _extract_bits_transfer(tokens, resolve_operand)
    if cmd0 == "curl":
        return _extract_curl(tokens, resolve_operand, base, resolve_path=resolve_path)
    if cmd0 == "wget":
        return _extract_wget(tokens, resolve_operand, base)
    if cmd0 == "certutil":
        return _extract_certutil(tokens, resolve_operand)
    if cmd0 == "bitsadmin":
        return _extract_bitsadmin(tokens, resolve_operand)
    return []


__all__ = ["extract_download_or_process_accesses"]
