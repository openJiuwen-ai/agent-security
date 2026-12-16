# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Native L1 path extraction：registry 通道 + shell（分段 / redirect / 解释器）。

Literal resource analysis is bounded and independent of host execution.
Relative paths require an explicit working directory.
"""

from __future__ import annotations

import logging
import os
import re
import shlex
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from ..delguard.del_count import _split_unquoted_commas, split_shell_operands
from ..toolguard.command_canonicalize import (
    canonicalize_shell_command_for_permission,
)
from .command_sets import (
    DELETE_CMDS as _DELETE_CMDS,
    DOWNLOAD_CMDS as _DOWNLOAD_CMDS,
    MOVE_CMDS as _MOVE_CMDS,
    NT_CMD_SWITCH_COMMANDS as _NT_CMD_SWITCH_COMMANDS,
    PATH_AWARE_COMMANDS as _PATH_AWARE_COMMANDS,
    PROCESS_REDIRECT_CMDS as _PROCESS_REDIRECT_CMDS,
    PS_DEST_FLAGS as _PS_DEST_FLAGS,
    PS_DOWNLOAD_READ_FLAGS as _PS_DOWNLOAD_READ_FLAGS,
    PS_DOWNLOAD_WRITE_FLAGS as _PS_DOWNLOAD_WRITE_FLAGS,
    PS_NAMED_PATH_CMDS as _PS_NAMED_PATH_CMDS,
    PS_PATH_FLAGS as _PS_PATH_FLAGS,
    PS_PROCESS_EXEC_FLAGS as _PS_PROCESS_EXEC_FLAGS,
    PS_PROCESS_READ_FLAGS as _PS_PROCESS_READ_FLAGS,
    PS_PROCESS_WRITE_FLAGS as _PS_PROCESS_WRITE_FLAGS,
    PS_SOURCE_FLAGS as _PS_SOURCE_FLAGS,
    READ_CMDS as _READ_CMDS,
    SYNC_CMDS as _SYNC_CMDS,
    TRANSFER_CMDS as _TRANSFER_CMDS,
    WRITE_CMDS as _WRITE_CMDS,
)
from .download_extract import (
    _PS_PROC_VALUE_FLAGS,
    _consume_flag_value,
    _split_ps_flag,
    extract_download_or_process_accesses,
)
from .file_tool_specs import (
    FileToolSpec,
    lookup_file_tool_specs,
)
from .outbound_paths import (
    InvalidFileArgument,
    file_uri_path,
    is_public_file_url,
    normalize_file_path_list,
    resolve_outbound_path,
    resolve_policy_path,
)
from .path_policy import _PATH_TOOLS, _iter_path_strings

logger = logging.getLogger(__name__)

FileAction = Literal["read", "write", "exec"]

_MSYS_DRIVE_RE = re.compile(r"^/([A-Za-z])(?:/|$)")
_SHELL_WORD_RE = re.compile(r'''(?:"[^"]*"|'[^']*'|[^\s<>"']+)+|>>?|<''')
_POSIX_WORD_RE = re.compile(r'''(?:"(?:\\.|[^"\\])*"|'[^']*'|\\.|[^\s<>"'\\])+|>>?|<''')
_CMD_WORD_RE = re.compile(r'''(?:"[^"]*"|\^.|[^\s<>"^])+|>>?|<''')
_MAX_CWD_CANDIDATES = 128
_MAX_EXTRACTION_STEPS = 1024
_MAX_INLINE_DEPTH = 4

_INTERPRETER_BASENAMES = frozenset({
    "python", "python3", "pythonw", "py",
    "node", "nodejs", "bash", "sh", "dash", "zsh", "fish",
    "pwsh", "powershell",
})

_WRITE_PATH_TOOLS = frozenset({
    "write_file", "edit_file", "write_text_file", "write", "search_replace",
})

_NT_CMD_SWITCH_BODY = re.compile(r"^[A-Za-z]{1,2}(?::[^\s/\\]+)?$")
_FD_ALIAS_RE = re.compile(r"^&\d+$")
_UNEXPANDED_VAR_RE = re.compile(r"(?i)\$(\w+|\{[^}]+\}|env:\w+)")
# Environment references an operand may carry: ``$env:X`` / ``${X}`` / ``$X`` for
# POSIX-style dialects, ``%X%`` for cmd.
_SHELL_VAR_RE = re.compile(r"(?i)\$env:(\w+)|\$\{(\w+)\}|\$(\w+)")
_CMD_VAR_RE = re.compile(r"%([^%\r\n]+)%")
_WIN_ABS_RE = re.compile(r"^[A-Za-z]:[\\/]")


def is_windows_abs_text(text: str) -> bool:
    """True for Windows drive-absolute path text such as ``C:\\tmp`` or ``D:/a``."""
    return bool(_WIN_ABS_RE.match(str(text).strip().strip('"').strip("'")))


def resolve_extract_path(path: Path) -> Path:
    """Resolve local paths; keep Windows drive paths intact on POSIX."""
    if os.name != "nt" and is_windows_abs_text(str(path)):
        # PosixPath keeps a trailing ``\\``; normalize so ``C:\\outside\\``
        # matches ``C:\\outside`` the same way WinPath.resolve() would.
        text = str(path).strip().strip('"').strip("'")
        while len(text) > 3 and text.endswith(("\\", "/")):
            text = text[:-1]
        return Path(text)
    return resolve_policy_path(path)


# Compat aliases for in-package callers that still use the private names.
_is_windows_abs_text = is_windows_abs_text
_resolve_extract_path = resolve_extract_path


def _nt_cmd_exe_switch_token(stripped: str, *, cmd0: str = "") -> bool:
    """True for cmd.exe switches such as ``/b``, ``/d``, ``/s/q``.

    Linux still sees Windows ``dir /b`` / ``cd /d`` (via ``cmd //c``). Treat
    those tokens as switches for cmd builtins even when ``os.name != "nt"``.
    POSIX tools like ``ls /b`` or ``cat /tmp`` keep the token as a path.
    """
    if not stripped.startswith("/") or stripped.startswith("//"):
        return False
    if "\\" in stripped:
        return False
    parts = [part for part in stripped.split("/") if part]
    if not parts or not all(_NT_CMD_SWITCH_BODY.match(part) for part in parts):
        return False
    if os.name == "nt":
        return True
    return cmd0 in _NT_CMD_SWITCH_COMMANDS


def _looks_like_path(token: str) -> bool:
    t = token.strip().strip('"').strip("'")
    if _nt_cmd_exe_switch_token(t):
        return False
    if t in (".", ".."):
        return True
    if t.startswith(("\\\\", "./", "../")):
        return True
    if re.match(r"^[A-Za-z]:[\\/]", t):
        return True
    return "\\" in t or "/" in t


def _env_value(name: str) -> str | None:
    value = os.environ.get(name)
    if value is None and name.upper() in {"HOME", "USERPROFILE"}:
        value = str(Path.home())
    return value


def _expand_shell_vars(text: str, shell_type: str) -> str | None:
    """Expand environment references this host can resolve.

    Returns ``None`` when any reference stays opaque, so callers keep the
    existing "cannot analyze this operand" behaviour instead of guessing.
    """
    missing: list[str] = []

    def substitute(name: str, original: str) -> str:
        value = _env_value(name)
        if value is None:
            missing.append(name)
            return original
        return value

    def posix(match: re.Match[str]) -> str:
        name = match.group(1) or match.group(2) or match.group(3)
        return substitute(name, match.group(0))

    def cmd(match: re.Match[str]) -> str:
        return substitute(match.group(1), match.group(0))

    if shell_type == "cmd":
        text = _CMD_VAR_RE.sub(cmd, text)
    else:
        text = _SHELL_VAR_RE.sub(posix, text)
    if missing or _opaque_var(text, shell_type):
        return None
    return text


def _opaque_var(text: str, shell_type: str) -> bool:
    if _UNEXPANDED_VAR_RE.search(text):
        return True
    return shell_type == "cmd" and bool(_CMD_VAR_RE.search(text))


def _redirect_target(token: str, shell_type: str) -> str | None:
    """Resolve env vars in a redirect target; ``None`` leaves it opaque."""
    if not _opaque_var(token, shell_type):
        return token
    return _expand_shell_vars(token.strip().strip('"').strip("'"), shell_type)


def _looks_like_redirect_target(token: str) -> bool:
    t = token.strip().strip('"').strip("'")
    if not t or _FD_ALIAS_RE.match(t):
        return False
    if t.startswith("$") or _UNEXPANDED_VAR_RE.search(t):
        return False
    return True


def _collect_ps_path_tokens(tokens: list[str]) -> list[str]:
    """返回仍带引号的原始词，方便后续按引号外逗号拆 PowerShell 列表。"""
    out: list[str] = []
    first_positional = True
    idx = 1
    while idx < len(tokens):
        raw = tokens[idx].strip()
        bare = raw.strip('"').strip("'")
        flag = bare.lower().split(":")[0]
        if flag in _PS_PATH_FLAGS:
            if idx + 1 < len(tokens):
                out.append(tokens[idx + 1].strip())
                idx += 2
                continue
        if flag in {"-value", "-encoding", "-itemtype", "-erroraction"}:
            idx += 2
            continue
        if bare.startswith("-"):
            idx += 1
            continue
        if first_positional and raw:
            out.append(raw)
            first_positional = False
        idx += 1
    return out


def _collect_ps_named_path_roles(tokens: list[str]) -> dict[str, list[str]]:
    """Map PowerShell path flags to source/dest roles (order-independent)."""
    roles: dict[str, list[str]] = {"source": [], "dest": []}
    positional = []
    idx = 1
    while idx < len(tokens):
        bare = tokens[idx].strip().strip('"').strip("'").lower().split(":")[0]
        if bare in _PS_SOURCE_FLAGS and idx + 1 < len(tokens):
            roles["source"].append(tokens[idx + 1].strip())
            idx += 2
            continue
        if bare in _PS_DEST_FLAGS and idx + 1 < len(tokens):
            roles["dest"].append(tokens[idx + 1].strip())
            idx += 2
            continue
        if bare in {"-filter", "-include", "-exclude", "-credential", "-erroraction"}:
            idx += 2
            continue
        if not bare.startswith("-"):
            positional.append(tokens[idx])
        idx += 1
    has_source = bool(roles["source"]) or len(positional) > 1
    if not roles["dest"] and positional and has_source:
        roles["dest"].append(positional.pop())
    roles["source"].extend(positional)
    return roles


def _is_shell_flag_token(tok: str, *, cmd0: str = "", shell_type: str = "auto") -> bool:
    s = tok.strip().strip('"').strip("'")
    if not s:
        return True
    if s.startswith("-"):
        return True
    if os.name == "nt" and shell_type in {"bash", "sh"} and _MSYS_DRIVE_RE.match(s):
        return False
    return _nt_cmd_exe_switch_token(s, cmd0=cmd0)


def _basename_lower(cmd: str) -> str:
    base = Path(cmd.replace("\\", "/")).name.lower()
    if base.endswith(".exe"):
        base = base[:-4]
    return base


def _shell_segments(text: str, shell_type: str, *, check_scope: bool = False) -> list[tuple[str, str]]:
    """Keep literal redirects and the connector after each quoted shell segment."""
    parts: list[tuple[str, str]] = []
    buf: list[str] = []
    quote = ""
    i = 0
    while i < len(text):
        ch = text[i]
        escape = "\\" if shell_type in {"bash", "sh"} else "`" if shell_type == "powershell" else "^"
        quoted_cmd = shell_type == "cmd" and bool(quote)
        can_escape = ch == escape and quote != "'" and not quoted_cmd
        if can_escape and i + 1 < len(text):
            buf.extend(text[i:i + 2])
            i += 2
            continue
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = ""
            i += 1
            continue
        if ch == '"' or (ch == "'" and shell_type != "cmd"):
            quote = ch
            buf.append(ch)
            i += 1
            continue
        powershell_brace = shell_type == "powershell" and ch in "{}"
        group_scope = ch in "()" or powershell_brace
        if check_scope and group_scope:
            raise ShellPathUnresolvedShellError("Unsupported shell group or expression scope")
        separators = "\r\n|&" if shell_type == "cmd" else ";\r\n|&"
        if ch in separators and not (
            ch == "&" and (text.startswith("&>", i) or (i > 0 and text[i - 1] in "><"))
        ):
            connector = next((op for op in ("&&", "||", "|&") if text.startswith(op, i)), ch)
            i += len(connector)
            part = "".join(buf).strip()
            if part:
                parts.append((part, connector))
            buf = []
            continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        parts.append((tail, ""))
    return parts


def _decode_cmd_word(word: str) -> str:
    """CMD quotes are double quotes; apostrophes belong to the filename."""
    out: list[str] = []
    quoted = False
    index = 0
    while index < len(word):
        char = word[index]
        if char == '"':
            quoted = not quoted
        elif char == "^" and not quoted and index + 1 < len(word):
            index += 1
            out.append(word[index])
        else:
            out.append(char)
        index += 1
    return "".join(out)


def _execution_tokens(tokens: list[str], shell_type: str) -> list[str]:
    """Recognize literal POSIX builtin prefixes without treating queries as calls."""
    if shell_type in {"bash", "sh"}:
        for index, word in enumerate(tokens):
            if not re.match(r"^[A-Za-z_]\w*=", word):
                tokens = tokens[index:]
                break
    if shell_type not in {"bash", "sh"} or not tokens or tokens[0] not in {"command", "builtin"}:
        return tokens
    for _ in range(_MAX_INLINE_DEPTH):
        if not tokens or tokens[0] not in {"command", "builtin"}:
            return tokens
        prefix = tokens[0]
        index = 1
        while index < len(tokens) and tokens[index].startswith("-"):
            option = tokens[index]
            index += 1
            if option == "--":
                break
            if prefix == "command" and option in {"-v", "-V"}:
                return []
            if prefix != "command" or option != "-p":
                raise ShellPathUnresolvedShellError("Unsupported shell builtin prefix options")
        tokens = tokens[index:]
    if not tokens or tokens[0] not in {"command", "builtin"}:
        return tokens
    _raise_analysis_limit("nested shell builtin prefix limit")
    return []  # Unreachable; keeps the token return contract explicit.


def _redirect_glued_to_previous(words: list[re.Match[str]], idx: int) -> bool:
    """True when a redirect operator is written against the preceding word."""
    if not idx:
        return False
    return words[idx - 1].end() == words[idx].start()


def _token_is_fd_alias(token: str) -> bool:
    """True for a glued descriptor such as ``2>`` or ``&>``."""
    return token.isdigit() or token == "&"


def _segment_tokens(
    segment: str, shell_type: str = "auto", *, analysis: NativeAccessAnalysis | None = None,
) -> tuple[list[str], list[tuple[str, FileAction]]]:
    """Separate redirects without mistaking quoted text or fd aliases for files."""
    _shell_segments(segment, shell_type, check_scope=True)
    pattern = _CMD_WORD_RE if shell_type == "cmd" else (
        _POSIX_WORD_RE if shell_type in {"bash", "sh"} else _SHELL_WORD_RE
    )
    words = list(pattern.finditer(segment))
    end = 0
    for match in words:
        if segment[end:match.start()].strip():
            raise ShellPathUnresolvedShellError("Incomplete shell word analysis")
        end = match.end()
    if segment[end:].strip():
        raise ShellPathUnresolvedShellError("Incomplete shell word analysis")
    tokens: list[str] = []
    redirects: list[tuple[str, FileAction]] = []
    idx = 0
    while idx < len(words):
        word = words[idx].group()
        if word in {">", ">>", "<"}:
            glued = bool(tokens) and _redirect_glued_to_previous(words, idx)
            if glued and _token_is_fd_alias(tokens[-1]):
                tokens.pop()
            if idx + 1 < len(words):
                target = _redirect_target(words[idx + 1].group(), shell_type)
                if analysis is not None and target is None and word != "<":
                    analysis.dynamic_path_access = True
                    analysis.unresolved_targets.append((words[idx + 1].group(), "write"))
                if target is not None and _looks_like_redirect_target(target):
                    redirects.append((target, "read" if word == "<" else "write"))
                idx += 1
        else:
            tokens.append(word)
        idx += 1
    return tokens, redirects


def _resolve_shell_operand(
    tok: str, cwd: Path | None, shell_type: str, *, bare: bool = False,
    resolve_path: Callable[[Path], Path] | None = None,
) -> Path | None:
    quoted = tok.startswith(('"', "'"))
    if shell_type in {"bash", "sh"} and not _is_windows_abs_text(tok):
        try:
            tok = shlex.split(tok, posix=True)[0]
        except (ValueError, IndexError):
            return None
    tok = _decode_cmd_word(tok.strip()) if shell_type == "cmd" else tok.strip().strip('"').strip("'")
    if not tok:
        return None
    if _opaque_var(tok, shell_type):
        expanded = _expand_shell_vars(tok, shell_type)
        if expanded is None:
            return None
        tok = expanded
    expands_home = not quoted and shell_type in {"bash", "sh"}
    home_token = tok == "~" or tok.startswith("~/")
    if shell_type == "powershell" and (home_token or tok.startswith("~\\")):
        tok = str(Path.home() / tok[2:])
    if expands_home and home_token:
        tok = str(Path(os.environ.get("HOME") or Path.home()) / tok[2:])
    msys = _MSYS_DRIVE_RE.match(tok) if os.name == "nt" and shell_type in {"bash", "sh"} else None
    if not bare and not msys and not _looks_like_path(tok):
        return None
    if msys:
        tok = f"{msys.group(1).upper()}:/{tok[msys.end():]}"
    path = Path(tok)
    if not path.is_absolute() and not (os.name != "nt" and _is_windows_abs_text(tok)):
        if cwd is None:
            return None
        path = cwd / path
    try:
        return (resolve_path or _resolve_extract_path)(path)
    except (OSError, RuntimeError):
        return None


def _interpreter_options(cmd: str) -> tuple[set[str], set[str], set[str], set[str], str] | None:
    """Return value, preload, inline and flag options for literal script calls."""
    if re.fullmatch(r"python(?:w|\d+(?:\.\d+)*)?", cmd) or cmd == "py":
        return (
            {"-W", "-X", "--check-hash-based-pycs"}, set(), {"-c", "-m"}, {"--version", "--help"},
            r"-[bBdEhiIOPqRsSuvVx?]+|-\d+(?:\.\d+)*|-V:.+",
        )
    if cmd in {"node", "nodejs"}:
        return (
            {"--title", "--stack-trace-limit", "--max-old-space-size", "--conditions", "-C"},
            {"-r", "--require", "--loader", "--experimental-loader", "--import"},
            {"-e", "--eval", "-p", "--print"},
            {"--trace-warnings", "--no-warnings", "--enable-source-maps", "--inspect", "--inspect-brk"}, r"-[iv]+",
        )
    if cmd in {"pwsh", "powershell"}:
        return (
            {"-executionpolicy", "-inputformat", "-outputformat", "-windowstyle"}, set(),
            {"-command", "-c", "-encodedcommand", "-enc"},
            {"-noprofile", "-noninteractive", "-nologo", "-noexit", "-file", "-f"}, r"(?!)",
        )
    if cmd in _INTERPRETER_BASENAMES:
        return (
            {"-o", "-O", "+o", "+O"}, {"--rcfile", "--init-file"}, {"-c"},
            {"--noprofile", "--norc", "--posix", "--login", "--help", "--version"},
            r"[-+][abefhkmnptuvxBCEHPT]+",
        )
    return None


def _interpreter_operands(
    tokens: list[str], *, analysis: NativeAccessAnalysis | None = None,
) -> list[str]:
    """Find main/preload files; unknown option arity keeps all possible operands."""
    if not tokens:
        return []
    cmd = _basename_lower(tokens[0].strip('"').strip("'"))
    options = _interpreter_options(cmd)
    if options is None:
        return []
    values, loads, inline, flags, short = options
    out: list[str] = []
    uncertain = False
    idx = 1
    while idx < len(tokens):
        tok = tokens[idx]
        if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in "\"'":
            tok = tok[1:-1]
        if tok in {"--", "-"}:
            if tok == "--" and idx + 1 < len(tokens):
                out.append(tokens[idx + 1])
            break
        option, equals, value = tok.partition("=")
        if cmd in {"powershell", "pwsh"}:
            option = option.lower()
        inline_shell = (
            cmd in {"bash", "sh", "dash", "zsh", "fish"}
            and re.fullmatch(r"-[a-zA-Z]*c[a-zA-Z]*", tok)
        )
        inline_python = cmd.startswith("py") and re.fullmatch(r"-[bBdEhiIOPqRsSuvVx]*[cm].*", tok)
        if option in inline or inline_shell or inline_python:
            if analysis is not None and option in {"-enc", "-encodedcommand"}:
                analysis.opaque_execution = True
            break  # Code strings / modules are not literal script paths.
        if option in values | loads:
            if not equals:
                idx += 1
                value = tokens[idx] if idx < len(tokens) else ""
            if option in loads and value:
                out.append(value)
        elif cmd in {"python", "python3", "pythonw", "py"} and tok[:2] in {"-W", "-X"}:
            pass  # Attached option value, e.g. -Wignore or -Xutf8.
        elif cmd in {"node", "nodejs"} and tok.startswith("-r") and len(tok) > 2:
            out.append(tok[2:])
        elif option in flags or re.fullmatch(short, tok):
            pass
        elif tok.startswith("-") or ("-o" in values and tok.startswith("+")):
            uncertain = True
        else:
            out.append(tokens[idx])
            if not uncertain:
                break
        idx += 1
    if uncertain and analysis is not None:
        analysis.uncertain_segments.append(" ".join(tokens))
    return out


def _cd_has_dynamic_glob(operand: str, shell_type: str, *, literal_path: bool) -> bool:
    """Do not treat a directory selected by wildcard expansion as a literal."""
    if shell_type == "powershell":
        return not literal_path and any(char in operand for char in "*?[")
    if shell_type == "cmd":
        return any(char in operand for char in "*?")
    quote = ""
    escaped = False
    for char in operand:
        if escaped:
            escaped = False
        elif char == "\\" and quote != "'":
            escaped = True
        elif quote:
            if char == quote:
                quote = ""
        elif char in "\"'":
            quote = char
        elif char in "*?[":
            return True
    return False


@dataclass(frozen=True)
class _CdTarget:
    kind: Literal["unchanged", "home", "literal", "unknown"]
    operand: str = ""
    literal_path: bool = False
    change_drive: bool = False


def _cd_option_value(token: str) -> str:
    if len(token) >= 2 and token[0] == token[-1] and token[0] in "\"'":
        return token[1:-1]
    return token


def _posix_cd_target(tokens: list[str], shell_type: str) -> _CdTarget:
    index = 1
    options = "LPe" if shell_type == "bash" else "LP"
    while index < len(tokens):
        option = _cd_option_value(tokens[index])
        if option == "--":
            index += 1
            break
        if option == "--help" and shell_type == "bash":
            return _CdTarget("unchanged")
        if not option.startswith("-") or option == "-":
            break
        if len(option) < 2 or any(char not in options for char in option[1:]):
            return _CdTarget("unknown")
        index += 1
    operands = tokens[index:]
    if not operands:
        return _CdTarget("home")
    if len(operands) != 1 or _cd_option_value(operands[0]) == "-":
        # OLDPWD belongs to the actual shell session, not this SDK process.
        return _CdTarget("unknown")
    return _CdTarget("literal", operands[0])


def _cmd_cd_target(tokens: list[str]) -> _CdTarget:
    args = tokens[1:]
    if not args or (len(args) == 1 and _decode_cmd_word(args[0]).lower() in {"/?", "/d"}):
        # Bare cd and /? are queries; /d without its target fails without
        # changing cwd. This does not model the command's exit status.
        return _CdTarget("unchanged")
    change_drive = _decode_cmd_word(args[0]).lower() == "/d"
    operand = " ".join(args[1:] if change_drive else args)
    raw = _decode_cmd_word(operand)
    if re.fullmatch(r"[A-Za-z]:", raw):
        return _CdTarget("unknown" if change_drive else "unchanged")
    if re.match(r"^[A-Za-z]:(?![\\/])", raw):
        return _CdTarget("unknown")  # No trusted per-drive current-directory state.
    return _CdTarget("literal", operand, change_drive=change_drive)


def _powershell_cd_target(tokens: list[str]) -> _CdTarget:
    operand = None
    literal_path = False
    index = 1
    while index < len(tokens):
        option = _cd_option_value(tokens[index]).lower()
        if option in {"-passthru", "-verbose", "-debug"}:
            index += 1
            continue
        if option in {"-path", "-literalpath"}:
            index += 1
            if index == len(tokens):
                return _CdTarget("unknown")
            literal_path = option == "-literalpath"
        elif option.startswith("-"):
            return _CdTarget("unknown")
        if operand is not None:
            return _CdTarget("unknown")
        operand = tokens[index]
        index += 1
    if operand is None:
        return _CdTarget("home")
    if _cd_option_value(operand) == "-":
        return _CdTarget("unknown")
    return _CdTarget("literal", operand, literal_path=literal_path)


def _cd_accesses(
    tokens: list[str], cwd: Path | None, *, include_cd_reads: bool, shell_type: str,
    resolve_path: Callable[[Path], Path] | None = None,
) -> tuple[list[tuple[Path, FileAction]], Path | None]:
    if shell_type in {"bash", "sh"}:
        target = _posix_cd_target(tokens, shell_type)
    elif shell_type == "cmd":
        target = _cmd_cd_target(tokens)
    elif shell_type == "powershell":
        target = _powershell_cd_target(tokens)
    else:
        target = _CdTarget("unknown")
    if target.kind == "unchanged":
        return [], None
    directory = None
    if target.kind == "home":
        try:
            directory = (resolve_path or _resolve_extract_path)(Path.home())
        except (OSError, RuntimeError) as exc:
            raise ShellPathUnresolvedCwdError("Shell working directory could not be resolved") from exc
    elif target.kind == "literal" and not _cd_has_dynamic_glob(
        target.operand, shell_type, literal_path=target.literal_path,
    ):
        directory = _resolve_shell_operand(target.operand, cwd, shell_type, bare=True, resolve_path=resolve_path)
    if directory is None:
        raise ShellPathUnresolvedCwdError("Shell working directory requires a literal cd target")
    cmd_on_windows = shell_type == "cmd" and os.name == "nt"
    unknown_active_drive = cwd is None and not target.change_drive
    if cmd_on_windows and unknown_active_drive:
        raise ShellPathUnresolvedCwdError("Shell working directory requires a known active drive")
    accesses: list[tuple[Path, FileAction]] = [(directory, "read")] if include_cd_reads else []
    other_drive = (
        shell_type == "cmd" and os.name == "nt" and cwd is not None
        and directory.drive.lower() != cwd.drive.lower()
    )
    if other_drive and not target.change_drive:
        return accesses, None
    return accesses, directory


def _directory_command(tokens: list[str], shell_type: str) -> bool:
    """Recognize cwd builtins once for every resource-analysis consumer."""
    if not tokens:
        return False
    cmd0 = _basename_lower(_decode_cmd_word(tokens[0]) if shell_type == "cmd" else tokens[0].strip('"').strip("'"))
    if cmd0 in {"pushd", "popd", "push-location", "pop-location"}:
        raise ShellPathUnresolvedCwdError("Shell working directory stack is unknown")
    aliases = {"cd", "set-location", "sl", "chdir"} if shell_type == "powershell" else (
        {"cd", "chdir"} if shell_type == "cmd" else {"cd"}
    )
    return cmd0 in aliases


def _ps_launch_operands(
    tokens: list[str], cwd: Path | None, cmd: str, *, launcher_known: bool = False,
):
    """Validate write targets and supplement download_extract with child script accesses."""
    caller_cwd = cwd
    process = cmd in {"start-process", "saps"}
    writes = _PS_PROCESS_WRITE_FLAGS if process else _PS_DOWNLOAD_WRITE_FLAGS
    options = (
        _PS_PROC_VALUE_FLAGS | _PS_PROCESS_READ_FLAGS | _PS_PROCESS_EXEC_FLAGS
        if process else _PS_DOWNLOAD_READ_FLAGS
    )
    argv = []
    idx = 1
    while idx < len(tokens):
        word = tokens[idx]
        flag, inline = _split_ps_flag(word)
        if flag in writes or flag in options:
            word, idx = _consume_flag_value(tokens, idx, inline)
            if not word:
                raise ShellPathUnresolvedShellError("Missing PowerShell operand")
            if flag in writes:
                if _resolve_shell_operand(word, cwd, "powershell", bare=True) is None:
                    raise ShellPathUnresolvedShellError("Unresolved PowerShell file target")
                continue
            if flag == "-workingdirectory":
                cwd = _resolve_shell_operand(word, cwd, "powershell", bare=True)
                if cwd is None:
                    raise ShellPathUnresolvedShellError("Unresolved process directory")
                continue
            if flag == "-filepath":
                argv.insert(0, word)
                continue
            if flag not in {"-argumentlist", "-args"}:
                continue
        else:
            idx += 1
            if flag or not process:
                continue
        argv.extend(_split_unquoted_commas(word))

    scripts = [(word, cwd) for word in _interpreter_operands(argv)]
    # Start-Process resolves the launcher in the caller, before changing directory.
    needs_launcher_check = bool(argv) and not launcher_known
    if needs_launcher_check and (
        _looks_like_path(argv[0])
        or _cd_option_value(argv[0]).lower().endswith((".bat", ".cmd", ".ps1", ".py", ".js", ".sh"))
    ):
        scripts.append((argv[0], caller_cwd))
    results = []
    for word, base in scripts:
        path = _resolve_shell_operand(word, base, "powershell", bare=True)
        if path is None:
            raise ShellPathUnresolvedShellError("Unresolved PowerShell file target")
        results.append((path, "exec"))
    return results, argv, cwd


def _path_aware_one_segment(
    segment: str, cwd: Path | None, *, include_cd_reads: bool = True, shell_type: str = "auto",
) -> tuple[list[tuple[Path, FileAction]], Path | None]:
    tokens, _ = _segment_tokens(segment, shell_type)
    tokens = _execution_tokens(tokens, shell_type)
    if not tokens:
        return [], None
    cmd0 = _basename_lower(_decode_cmd_word(tokens[0]) if shell_type == "cmd" else tokens[0].strip('"').strip("'"))
    if _directory_command(tokens, shell_type):
        return _cd_accesses(tokens, cwd, include_cd_reads=include_cd_reads, shell_type=shell_type)
    if cmd0 not in _PATH_AWARE_COMMANDS:
        return [], None
    base = _resolve_extract_path(cwd) if cwd is not None else None
    if cmd0 in _DOWNLOAD_CMDS or cmd0 in _PROCESS_REDIRECT_CMDS:
        accesses = extract_download_or_process_accesses(
            cmd0,
            tokens,
            lambda tok, bare: _resolve_shell_operand(tok, base, shell_type, bare=bare),
            base=base,
            resolve_path=resolve_extract_path,
        )
        if cmd0 in {"invoke-webrequest", "iwr", "start-process", "saps"}:
            launcher_known = any(action == "exec" for _, action in accesses)
            accesses.extend(_ps_launch_operands(tokens, cwd, cmd0, launcher_known=launcher_known)[0])
        return list(dict.fromkeys(accesses)), None
    path_tokens: list[tuple[Path, int]] = []

    def _append_path_token(tok: str, idx: int, *, require_path_shape: bool) -> None:
        path = _resolve_shell_operand(tok, base, shell_type, bare=not require_path_shape)
        if path is not None:
            path_tokens.append((path, idx))

    for idx, tok in enumerate(tokens[1:]):
        if cmd0 in {"dir", "ls", "get-childitem", "gci"} and any(
            ch in tok for ch in "*?"
        ) and not any(ch in tok for ch in "/\\"):
            continue  # A bare listing glob reads cwd, not a fictitious literal file.
        bare_read_operand = shell_type in {"cmd", "powershell"} and cmd0 in _READ_CMDS
        # tee / transfer / rename destinations are often bare filenames.
        loose_operand = (
            bare_read_operand
            or cmd0 in {"cd", "tee", "tee-object", "touch", "rm", "unlink", "del", "erase"}
            or (cmd0 == "chmod" and idx > 0)
            or cmd0 in _TRANSFER_CMDS
            or cmd0 in _SYNC_CMDS
        )
        pieces = [tok] if shell_type == "cmd" else split_shell_operands(
            tok, shell_type=shell_type, cmd0=cmd0,
        )
        for piece in pieces:
            if _is_shell_flag_token(piece, cmd0=cmd0, shell_type=shell_type):
                continue
            _append_path_token(piece, idx, require_path_shape=not loose_operand)

    if cmd0 in _PS_NAMED_PATH_CMDS:
        for extra in _collect_ps_path_tokens(tokens):
            for piece in split_shell_operands(extra, shell_type=shell_type, cmd0=cmd0):
                if _is_shell_flag_token(piece, cmd0=cmd0, shell_type=shell_type):
                    continue
                _append_path_token(piece, len(path_tokens), require_path_shape=False)

    # Named-flag re-collection can repeat operands; keep first sighting so
    # transfer "last path is destination" stays stable.
    deduped: list[tuple[Path, int]] = []
    seen_paths: set[Path] = set()
    for item in path_tokens:
        if item[0] in seen_paths:
            continue
        seen_paths.add(item[0])
        deduped.append(item)
    path_tokens = deduped

    results: list[tuple[Path, FileAction]] = []
    new_cwd: Path | None = None

    if cmd0 in _SYNC_CMDS and len(path_tokens) >= 2:
        # robocopy/xcopy: source dest [file masks...]; only the first two matter.
        from .windows_destructive import robocopy_flag_effects

        results.append((path_tokens[0][0], "read"))
        removes_source, _purges_destination = (
            robocopy_flag_effects(tokens) if cmd0 == "robocopy" else (False, False)
        )
        if removes_source:
            # /MOVE and /MOV delete each copied source after transfer.
            results.append((path_tokens[0][0], "write"))
        # /MIR and /PURGE also mutate the destination tree; dest stays write.
        results.append((path_tokens[1][0], "write"))
    elif cmd0 in _TRANSFER_CMDS and cmd0 in _PS_NAMED_PATH_CMDS:
        roles = _collect_ps_named_path_roles(tokens)
        if roles["source"] or roles["dest"]:
            for role, operands in roles.items():
                for tok in operands:
                    for piece in split_shell_operands(tok, shell_type=shell_type, cmd0=cmd0):
                        path = _resolve_shell_operand(piece, base, shell_type, bare=True)
                        if path is None:
                            continue
                        if role == "source":
                            results.append((path, "read"))
                        if role == "dest" or cmd0 in _MOVE_CMDS:
                            results.append((path, "write"))
    elif cmd0 in _TRANSFER_CMDS and len(path_tokens) >= 2:
        for p, _ in path_tokens[:-1]:
            results.append((p, "read"))
            if cmd0 in _MOVE_CMDS:
                # Moving/renaming removes each source; policy checks delete on write.
                results.append((p, "write"))
        results.append((path_tokens[-1][0], "write"))
    elif cmd0 in _DELETE_CMDS or cmd0 in _WRITE_CMDS:
        for p, _ in path_tokens:
            results.append((p, "write"))
    elif cmd0 in _READ_CMDS:
        if not path_tokens and cmd0 in ("dir", "ls", "get-childitem", "gci") and base is not None:
            try:
                results.append((_resolve_extract_path(base), "read"))
            except (OSError, RuntimeError):
                pass
        else:
            for p, _ in path_tokens:
                results.append((p, "read"))
    else:
        for p, _ in path_tokens:
            results.append((p, "write"))
    return results, new_cwd


def _segment_peer_analyzers() -> tuple[Callable[[str, Path | None], list[tuple[Path, str]]], ...]:
    """Non-cmd0 segment analyzers, peer to ``_path_aware_one_segment``.

    Extend this tuple when adding forms that are not ``cmd0 + path operands``
    (for example Windows .NET/COM destruction). Each analyzer receives one
    shell segment and may raise ``ShellPathUnresolvedShellError`` to fail closed.
    """
    from .windows_destructive import analyze_windows_destructive_accesses

    return (analyze_windows_destructive_accesses,)


def _peer_segment_accesses(segment: str, cwd: Path | None) -> list[tuple[Path, FileAction]]:
    """Run peer analyzers on raw segment text (no cmd0 tokenization required)."""
    results: list[tuple[Path, FileAction]] = []
    for analyzer in _segment_peer_analyzers():
        for path, action in analyzer(segment, cwd):
            if action not in {"read", "write", "exec"}:
                action = "write"
            results.append((path, action))
    return results


@dataclass
class NativeAccessAnalysis:
    """Retain partial results and uncertainty without relaxing hard parser errors."""

    accesses: list[tuple[Path, FileAction, str]] = field(default_factory=list)
    uncertain_segments: list[str] = field(default_factory=list)
    dynamic_path_access: bool = False
    opaque_execution: bool = False
    unresolved_targets: list[tuple[str, FileAction]] = field(default_factory=list)
    uncertain_commands: list[tuple[list[str], Path | None, str]] = field(default_factory=list)

    def uncertain_paths(self) -> Iterator[Path]:
        """Only resolved operands can be compared with immutable roots."""
        for path, resolved in self.uncertain_operands():
            if resolved:
                yield path

    def uncertain_operands(self) -> Iterator[tuple[Path, bool]]:
        """Keep lexical hints separate from paths with a known location."""
        budget = _MAX_EXTRACTION_STEPS
        for tokens, cwd, dialect in self.uncertain_commands:
            for token in tokens:
                budget -= 1
                if budget < 0:
                    _raise_analysis_limit("uncertain shell operand limit")
                if token.startswith("-"):
                    # Attached options such as --target=path or -Path:path.
                    option = re.split("[:=]", token, maxsplit=1)
                    if len(option) == 1:
                        continue
                    token = option[1]
                path = _resolve_shell_operand(token, cwd, dialect, bare=True)
                if path is not None:
                    yield path, True
                elif _opaque_var(token, dialect):
                    # Lexical evidence only. Never resolve an unknown variable against cwd.
                    yield Path(token.strip("\"'").replace("\\", "/")), False


def _shell_segment_accesses(
    segment: str, cwd: Path | None, *, include_cd_reads: bool, shell_type: str, shell_extras: bool,
    analysis: NativeAccessAnalysis | None = None,
) -> tuple[list[tuple[Path, FileAction]], Path | None]:
    """cmd0 whitelist and peer analyzers share one segment / entry cwd."""
    # Peer analyzers see raw text so forms with ``()`` / ``::`` still work when
    # tokenization would treat them as unsupported scopes.
    peer = _peer_segment_accesses(segment, cwd)
    try:
        part, new_cwd = _path_aware_one_segment(
            segment, cwd, include_cd_reads=include_cd_reads, shell_type=shell_type,
        )
        tokens, redirects = _segment_tokens(segment, shell_type, analysis=analysis)
        tokens = _execution_tokens(tokens, shell_type)
        prior = len(analysis.uncertain_segments) if analysis is not None else 0
        if analysis is not None and tokens:
            cmd = _basename_lower(_cd_option_value(tokens[0]))
            if cmd in _TRANSFER_CMDS:
                roles = _collect_ps_named_path_roles(tokens)
                targets = roles["dest"] + (roles["source"] if cmd in _MOVE_CMDS else [])
            elif cmd in _WRITE_CMDS | _DELETE_CMDS:
                targets = (
                    _collect_ps_path_tokens(tokens) if cmd in _PS_NAMED_PATH_CMDS else tokens[1:]
                )
            else:
                targets = []
                known_read = cmd in _READ_CMDS or cmd in {"echo", "write-output", "printf"}
                if not known_read and not _interpreter_options(cmd) and not part:
                    analysis.uncertain_segments.append(segment)
            for target in targets:
                if _opaque_var(target, shell_type) and not _expand_shell_vars(target, shell_type):
                    analysis.dynamic_path_access = True
                    analysis.unresolved_targets.append((target, "write"))
        if shell_extras:
            scripts = _interpreter_operands(tokens, analysis=analysis)
            for tok, action in [(tok, "exec") for tok in scripts] + redirects:
                path = _resolve_shell_operand(tok, cwd, shell_type, bare=True)
                if path is not None:
                    part.append((path, action))
                elif analysis is not None and action == "exec":
                    analysis.opaque_execution = True
                    analysis.unresolved_targets.append((tok, "exec"))
        if analysis is not None and len(analysis.uncertain_segments) > prior:
            analysis.uncertain_commands.append((tokens, cwd, shell_type))
    except ShellPathUnresolvedShellError:
        if peer:
            return list(dict.fromkeys(peer)), None
        raise
    return list(dict.fromkeys([*part, *peer])), new_cwd


def _inline_shell_command(segment: str, tokens: list[str], shell_type: str) -> tuple[str | None, str]:
    inline = _literal_shell_inline(tokens, shell_type)
    child_shell = "bash" if tokens and _basename_lower(tokens[0]) == "bash" else "sh"
    if inline is None and tokens:
        launcher = _basename_lower(tokens[0].strip('"').strip("'"))
        if launcher in {"invoke-expression", "iex"}:
            body = tokens[2:] if len(tokens) > 1 and tokens[1].lower() == "-command" else tokens[1:]
            if len(body) != 1 or _opaque_var(body[0], "powershell"):
                raise ShellPathUnresolvedShellError("Unresolved PowerShell expression")
            return _cd_option_value(body[0]), "powershell"
        if launcher in {"cmd", "powershell", "pwsh"}:
            peeled = canonicalize_shell_command_for_permission(segment)
            if peeled != segment:
                inline = peeled
                child_shell = "cmd" if launcher == "cmd" else "powershell"
    return inline, child_shell


def _literal_shell_inline(tokens: list[str], shell_type: str) -> str | None:
    """Read only literal Bash/Sh -c bodies; the child cwd never escapes."""
    if not tokens or _basename_lower(tokens[0].strip('"').strip("'")) not in {"bash", "sh", "dash", "zsh"}:
        return None
    index = 1
    while index < len(tokens):
        token = _cd_option_value(tokens[index])
        if re.fullmatch(r"-[a-zA-Z]*c[a-zA-Z]*", token):
            if index + 1 == len(tokens):
                raise ShellPathUnresolvedShellError("Inline shell command requires a literal body")
            raw = tokens[index + 1]
            # A single-quoted body is literal in the parent shell; variables
            # inside it are handled per operand by the recursive extractor.
            single_quoted = shell_type != "cmd" and re.fullmatch(r"'[^']*'", raw) is not None
            cmd_percent = shell_type == "cmd" and "%" in raw
            parent_expansion = "$" in raw or "`" in raw or cmd_percent
            if not single_quoted and parent_expansion:
                raise ShellPathUnresolvedShellError("Inline shell body contains unresolved parent-shell expansion")
            try:
                return _decode_cmd_word(raw) if shell_type == "cmd" else shlex.split(raw, posix=True)[0]
            except (ValueError, IndexError) as exc:
                raise ShellPathUnresolvedShellError("Inline shell body could not be decoded") from exc
        if token in {"-o", "-O", "+o", "+O", "--rcfile", "--init-file"}:
            index += 2  # Named options take a value before the -c command.
            continue
        if token == "--" or not token.startswith(("-", "+")):
            break
        if not re.fullmatch(r"[-+][a-zA-Z]+", token) and token not in {
            "--noprofile", "--norc", "--posix", "--login", "--help", "--version",
        }:
            raise ShellPathUnresolvedShellError("Unknown shell option arity prevents inline command analysis")
        index += 1
    return None


class ShellPathAnalysisLimitError(ValueError):
    """Literal resource analysis exhausted its bounded work budget."""


class ShellPathUnresolvedCwdError(ValueError):
    """A cd target is unknown, so resource analysis cannot produce a complete view."""


class ShellPathUnresolvedShellError(ValueError):
    """A shell body or scope cannot provide a complete literal resource view."""


def _raise_analysis_limit(reason: str) -> None:
    raise ShellPathAnalysisLimitError(reason)


def _shell_profiles(command: str, shell_type: str) -> tuple[str, ...]:
    """An unknown host shell requires conservative views, never host imports."""
    del command
    shell_type = {"pwsh": "powershell", "ps": "powershell", "dos": "cmd"}.get(shell_type, shell_type)
    if shell_type == "auto":
        return ("cmd", "powershell", "sh") if os.name == "nt" else ("sh",)
    return (shell_type,)


def _walk_shell_segments(
    command: str, workdir: str | Path | None, *, shell_type: str,
    resolve_path: Callable[[Path], Path] | None = None, depth: int = 0, budget: list[int] | None = None,
) -> Iterator[tuple[str, Path | None, str]]:
    """Share literal control flow, cwd candidates and budgets without resolving operands.

    File access resolves cwd aliases for policy matching; deletion counting can
    supply lexical normalization to retain the identity of links being deleted.
    Inline shells inherit entry cwd, but never change their parent's cwd.
    """
    if budget is None:
        budget = [_MAX_EXTRACTION_STEPS]
    for profile in _shell_profiles(command, shell_type):
        segments = _shell_segments(command, profile)
        # A later ; / || can resume after an earlier && chain was skipped.
        # Keep its failure cwd candidates across the whole chain. A pipeline
        # alone cannot resume a skipped && branch; its cwd uncertainty is local.
        may_resume = any(op not in {"", "&&", "|", "|&"} for _, op in segments)
        cwds = {(resolve_path or _resolve_extract_path)(Path(workdir)) if workdir is not None else None}
        previous_op = ""
        for segment, connector in segments:
            next_cwds: set[Path | None] = set()
            for cwd in sorted(cwds, key=str):
                budget[0] -= 1
                if budget[0] < 0:
                    _raise_analysis_limit("shell path analysis work limit")
                # Tokenization may fail on ``()`` / ``::`` forms; still yield the
                # raw segment so peer analyzers (non-cmd0) can run beside cmd0.
                tokens: list[str] = []
                try:
                    tokens, _ = _segment_tokens(segment, profile)
                    tokens = _execution_tokens(tokens, profile)
                except ShellPathUnresolvedShellError:
                    tokens = []
                new_cwd = None
                if tokens and _directory_command(tokens, profile):
                    _, new_cwd = _cd_accesses(
                        tokens, cwd, include_cd_reads=False, shell_type=profile, resolve_path=resolve_path,
                    )
                yield segment, cwd, profile
                if tokens:
                    child_cwd = cwd
                    launcher = _basename_lower(_cd_option_value(tokens[0]))
                    if launcher in {"start-process", "saps"}:
                        _, argv, child_cwd = _ps_launch_operands(tokens, cwd, launcher)
                        # Start-Process joins ArgumentList into a child command line.
                        # Keep recursion in this walker so depth/work budgets still apply.
                        segment_text = " ".join(_cd_option_value(word) for word in argv)
                        inline, child_shell = _inline_shell_command(segment_text, argv, profile)
                    else:
                        inline, child_shell = _inline_shell_command(segment, tokens, profile)
                    if inline is not None:
                        if depth >= _MAX_INLINE_DEPTH:
                            _raise_analysis_limit("inline shell depth limit")
                        yield from _walk_shell_segments(
                            inline,
                            child_cwd,
                            shell_type=child_shell,
                            resolve_path=resolve_path,
                            depth=depth + 1,
                            budget=budget,
                        )
                        new_cwd = None
                if new_cwd is not None:
                    next_cwds.add(new_cwd)
                else:
                    next_cwds.add(cwd)
            # Pipeline cd commands may run in child processes. Retain the
            # pipeline entry cwd through its last stage for later parent work.
            uncertain_cwd = may_resume or connector in {"|", "|&"} or previous_op in {"|", "|&"}
            cwds = cwds | next_cwds if uncertain_cwd else next_cwds
            previous_op = connector
            if len(cwds) > _MAX_CWD_CANDIDATES:
                _raise_analysis_limit("shell path extraction exceeded the cwd candidate limit")


def _extract_segment_accesses(
    command: str, workdir: str | Path | None, *, include_cd_reads: bool, shell_type: str, shell_extras: bool,
    depth: int = 0, budget: list[int] | None = None, analysis: NativeAccessAnalysis | None = None,
) -> list[tuple[Path, FileAction]]:
    results: list[tuple[Path, FileAction]] = []
    for segment, cwd, profile in _walk_shell_segments(
        command, workdir, shell_type=shell_type, depth=depth, budget=budget,
    ):
        part, _ = _shell_segment_accesses(
            segment, cwd, include_cd_reads=include_cd_reads, shell_type=profile, shell_extras=shell_extras,
            analysis=analysis,
        )
        if analysis is not None:
            analysis.accesses.extend((path, action, "shlex") for path, action in part)
        results.extend(part)
    return list(dict.fromkeys(results))


def extract_path_aware_command_accesses(
    command: str,
    workdir: str | Path | None,
    *,
    include_cd_reads: bool = True,
    shell_type: str = "auto",
) -> list[tuple[Path, FileAction]]:
    if not command or not isinstance(command, str):
        return []
    return _extract_segment_accesses(
        command, workdir, include_cd_reads=include_cd_reads, shell_type=shell_type, shell_extras=False,
    )


def extract_shell_path_accesses(
    command: str,
    workdir: str | Path | None,
    *,
    include_cd_reads: bool = True,
    shell_type: str = "auto",
    analysis: NativeAccessAnalysis | None = None,
) -> list[tuple[Path, FileAction]]:
    if not command or not isinstance(command, str):
        return []
    if shell_type == "cmd":
        # Match cmd /s /c: remove the first and last double quotes when the
        # command starts with a quote. This is a permission-view copy only.
        command = command.strip()
        last_quote = command.rfind('"')
        if command.startswith('"') and last_quote > 0:
            command = command[1:last_quote] + command[last_quote + 1:]
    return _extract_segment_accesses(
        command, workdir, include_cd_reads=include_cd_reads, shell_type=shell_type, shell_extras=True,
        analysis=analysis,
    )


def _resolve_path_str(raw: str, workspace: Path | None) -> Path | None:
    raw = raw.strip().strip('"').strip("'")
    if not raw:
        return None
    try:
        p = Path(os.path.expandvars(os.path.expanduser(raw)))
        if not p.is_absolute():
            if workspace is None:
                return None
            p = workspace / p
        return resolve_policy_path(p)
    except (OSError, RuntimeError):
        return None


def _lookup_spec_arg(args: Mapping[str, Any], name: str) -> Any:
    direct = args.get(name)
    if "." not in name:
        return direct
    nested = args
    for key in name.split("."):
        if not isinstance(nested, Mapping) or key not in nested:
            return direct
        nested = nested[key]
    if direct is not None and direct != nested:
        raise InvalidFileArgument("Conflicting registered file paths")
    return nested


def _specs_for_tool(tool_name: str) -> list[FileToolSpec] | None:
    return lookup_file_tool_specs(tool_name)


def shell_type_for_file_access(tool_name: str, tool_args: Mapping[str, Any]) -> str:
    if tool_name in {"powershell", "core.powershell"}:
        return "powershell"
    return str(tool_args.get("shell_type") or "auto").strip().lower()


def _outbound_or_skip(value: str, base: Path | None) -> Path | None:
    if is_public_file_url(value):
        return None
    if base is None and not Path(value).is_absolute():
        return file_uri_path(value)
    return resolve_outbound_path(value, base)


def extract_accesses_native_analysis(
    tool_name, tool_args, workspace, permission_config=None, *, agent_cwd=None,
) -> NativeAccessAnalysis:
    analysis = NativeAccessAnalysis()
    analysis.accesses = extract_accesses_native(
        tool_name, tool_args, workspace, permission_config, agent_cwd=agent_cwd, analysis=analysis,
    )
    return analysis


def extract_accesses_native(
    tool_name: str,
    tool_args: Mapping[str, Any],
    workspace: Path | None,
    permission_config: Mapping[str, Any] | None = None,
    *,
    agent_cwd: Path | None = None,
    analysis: NativeAccessAnalysis | None = None,
) -> list[tuple[Path, FileAction, str]]:
    """Native 抽取：``(path, action, source)``；source 为 ``tool_arg`` / ``shlex``。

    ``workspace is None`` keeps absolute paths and drops relative ones. It does
    not fall back to the process working directory. Glob search roots and
    outbound file tools use ``agent_cwd`` (the old process cwd) when the
    caller passes it, and the workspace otherwise.
    """
    out: list[tuple[Path, FileAction, str]] = []
    outbound_base = agent_cwd if agent_cwd is not None else workspace

    if tool_name == "send_file_to_user":
        resolved = []
        for raw in normalize_file_path_list(tool_args.get("abs_file_path_list")):
            path = _outbound_or_skip(raw, outbound_base)
            if path is not None:
                resolved.append((path, "read", "tool_arg"))
        return resolved
    if tool_name in {"save_media_to_gallery", "save_file_to_file_manager"}:
        raw = tool_args.get("url")
        if isinstance(raw, str) and raw.strip() and not is_public_file_url(raw):
            path = _outbound_or_skip(raw, outbound_base)
            return [(path, "read", "tool_arg")] if path is not None else []
        return []

    from .tool_categories import (
        is_shell_tool,
        shell_tools_from_config,
    )

    if is_shell_tool(tool_name, shell_tools_from_config(permission_config)):
        raw_wd = tool_args.get("workdir")
        workdir_resolved: Path | None
        absolute_wd = (
            isinstance(raw_wd, str)
            and bool(raw_wd.strip())
            and Path(raw_wd).is_absolute()
        )
        if absolute_wd and isinstance(raw_wd, str):
            try:
                workdir_resolved = resolve_policy_path(Path(raw_wd))
            except (OSError, RuntimeError):
                workdir_resolved = workspace
        elif workspace is None:
            workdir_resolved = None
        else:
            try:
                workdir_resolved = (
                    resolve_policy_path(workspace / str(raw_wd)) if raw_wd else workspace
                )
            except (OSError, RuntimeError):
                workdir_resolved = workspace
        cmd = str(tool_args.get("command", "") or tool_args.get("cmd", ""))
        for p, act in extract_shell_path_accesses(
            cmd, workdir_resolved, shell_type=shell_type_for_file_access(tool_name, tool_args),
            analysis=analysis,
        ):
            out.append((p, act, "shlex"))
        return out

    specs = _specs_for_tool(tool_name)
    if specs:
        for spec in specs:
            raw = _lookup_spec_arg(tool_args, spec.arg_name)
            if isinstance(raw, str):
                if is_public_file_url(raw):
                    continue
                local = file_uri_path(raw)
                if local is not None:
                    out.append((local, spec.action, "tool_arg"))
                    continue
            if tool_name == "glob" and spec.arg_name == "path":
                # GlobTool resolves omitted and relative paths against the agent
                # cwd, not the workspace. Callers pass that cwd as runtime.cwd.
                search_root = agent_cwd if agent_cwd is not None else workspace
                if search_root is None:
                    continue
                raw = raw or "."
                if isinstance(raw, str):
                    try:
                        root = resolve_policy_path(search_root.expanduser())
                        target = resolve_policy_path(root / Path(raw).expanduser())
                        out.append((target, spec.action, "tool_arg"))
                    except (OSError, RuntimeError):
                        pass
                continue
            if not isinstance(raw, str) or not raw.strip():
                continue
            rp = _resolve_path_str(raw, workspace)
            if rp is None:
                continue
            out.append((rp, spec.action, "tool_arg"))
        return out

    if tool_name in _PATH_TOOLS:
        action: FileAction = "write" if tool_name in _WRITE_PATH_TOOLS else "read"
        for s in _iter_path_strings(tool_name, tool_args):
            rp = _resolve_path_str(s, workspace)
            if rp is None:
                continue
            out.append((rp, action, "tool_arg"))
    return out
