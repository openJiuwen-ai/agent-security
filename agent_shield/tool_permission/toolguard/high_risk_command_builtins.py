# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Builtin account and privilege checks for high-risk shell commands."""

from __future__ import annotations

_ACCOUNT_COMMANDS = frozenset(
    {
        "useradd",
        "adduser",
        "usermod",
        "userdel",
        "groupadd",
        "groupmod",
        "groupdel",
        "chpasswd",
        "newusers",
        "visudo",
        "gpasswd",
        "chage",
        "passwd",
        "new-localuser",
        "set-localuser",
        "add-localgroupmember",
    }
)
_PREFIX_COMMANDS = frozenset(
    {
        "sudo",
        "doas",
        "nohup",
        "env",
        "exec",
        "command",
        "time",
        "busybox",
        "nice",
        "timeout",
        "chroot",
    }
)
_PREFIX_VALUE_FLAGS = {
    "sudo": frozenset({"-u", "-g", "-C", "-D", "-h", "-p", "-r", "-T", "-t", "-U", "-R"}),
    "doas": frozenset({"-u", "-C"}),
    "nice": frozenset({"-n"}),
}
_SHELL_LAUNCHERS = frozenset({"bash", "sh", "zsh", "dash", "ksh", "ash", "su", "python", "python3"})
_PS_LAUNCHERS = frozenset({"powershell", "pwsh"})
_EDITORS = frozenset({"vi", "vim", "nano", "emacs", "sudoedit"})
_DEST_LAST = frozenset({"tee", "cp", "install", "rsync", "patch"})
_MOVE_COMMANDS = frozenset({"mv"})
_PATH_TARGETS = frozenset({"chmod", "chown", "truncate", "shred"})
_ACCOUNT_FILES = frozenset({"/etc/sudoers", "/etc/shadow", "/etc/passwd", "/etc/gshadow"})
_SEGMENT_BREAKS = frozenset(";&|()\n{}[]`")


def builtin_high_risk_hit(command: str) -> bool:
    """Return True when the command executes an account or privilege operation."""
    return _hits(command, depth=0)


def _hits(command: str, depth: int) -> bool:
    if depth > 4 or not command or not command.strip():
        return False
    if _redirect_hits(command):
        return True
    for inner in _substitution_inners(command):
        if _hits(inner, depth + 1):
            return True
    for segment in _split_segments(command):
        if _segment_hits(segment, depth):
            return True
    return False


def _segment_hits(segment: str, depth: int) -> bool:
    tokens = _tokenize(segment)
    if not tokens:
        return False
    index = _skip_prefixes(tokens)
    if index >= len(tokens):
        return False
    name = _command_name(tokens[index])
    args = tokens[index + 1:]
    if name in _ACCOUNT_COMMANDS:
        return True
    if name == "net" and args and args[0].lower() in {"user", "localgroup"}:
        return True
    if name in _SHELL_LAUNCHERS or name in _PS_LAUNCHERS:
        inner = _launcher_inner(name, args)
        if inner is not None and _hits(inner, depth + 1):
            return True
    if name in _EDITORS and any(_is_account_file(arg) for arg in args if not arg.startswith("-")):
        return True
    if name == "sed" and _sed_inplace(args) and any(_is_account_file(arg) for arg in args):
        return True
    if name == "dd" and any(_dd_output_hits(arg) for arg in args):
        return True
    operands = _operands(args)
    if name in _MOVE_COMMANDS and any(_is_account_file(arg) for arg in operands):
        return True
    if name in _DEST_LAST and operands and _is_account_file(operands[-1]):
        return True
    return name in _PATH_TARGETS and any(_is_account_file(arg) for arg in operands)


def _skip_prefixes(tokens: list[str]) -> int:
    index = 0
    while index < len(tokens):
        name = _command_name(tokens[index])
        if name not in _PREFIX_COMMANDS:
            break
        index += 1
        value_flags = _PREFIX_VALUE_FLAGS.get(name, frozenset())
        while index < len(tokens):
            token = tokens[index]
            if name == "env" and "=" in token and not token.startswith("-"):
                index += 1
                continue
            if name in {"timeout", "chroot"} and not token.startswith("-"):
                index += 1
                break
            if token in value_flags:
                index += 2
                continue
            if token.startswith("-"):
                index += 1
                continue
            break
    return index


def _launcher_inner(name: str, args: list[str]) -> str | None:
    if name in _PS_LAUNCHERS:
        for index, arg in enumerate(args):
            if arg.lower() in {"-c", "-command"} and index + 1 < len(args):
                return args[index + 1]
        return None
    for index, arg in enumerate(args):
        if (
            arg.startswith("-")
            and not arg.startswith("--")
            and "c" in arg[1:].lower()
            and index + 1 < len(args)
        ):
            return args[index + 1]
    return None


def _command_name(token: str) -> str:
    text = token.strip().strip("\"'")
    text = text.replace("\\", "/")
    base = text.rsplit("/", 1)[-1]
    if base.lower().endswith(".exe"):
        base = base[:-4]
    return base.lower()


def _is_account_file(token: str) -> bool:
    path = _normalize_unix_path(token)
    return path in _ACCOUNT_FILES


def _normalize_unix_path(token: str) -> str:
    text = token.strip().strip("\"'")
    if not text.startswith("/"):
        return text
    parts: list[str] = []
    for part in text.split("/"):
        if part in {"", "."}:
            continue
        if part == "..":
            if parts:
                parts.pop()
            continue
        parts.append(part)
    return "/" + "/".join(parts)


def _dd_output_hits(token: str) -> bool:
    if not token.lower().startswith("of="):
        return False
    return _is_account_file(token[3:])


def _sed_inplace(args: list[str]) -> bool:
    return any(arg.startswith("-") and "i" in arg for arg in args)


def _operands(args: list[str]) -> list[str]:
    operands: list[str] = []
    skip_next = False
    for arg in args:
        if skip_next:
            skip_next = False
            continue
        if arg in {">", ">>", ">|", "<", "<<", "<<<", "<<-"}:
            skip_next = True
            continue
        if arg[:1] in {">", "<"} or arg.startswith("2>") or ">&" in arg:
            continue
        if arg.startswith("-"):
            continue
        operands.append(arg)
    return operands


def _redirect_hits(command: str) -> bool:
    index = 0
    length = len(command)
    while index < length:
        char = command[index]
        if char in {"'", '"'}:
            index = _skip_quote(command, index)
            continue
        if char == ">" and (index == 0 or command[index - 1] != ">"):
            cursor = index + 1
            if cursor < length and command[cursor] in {">", "|"}:
                cursor += 1
            while cursor < length and command[cursor].isspace():
                cursor += 1
            target, _ = _read_token(command, cursor)
            if _is_account_file(target):
                return True
        index += 1
    return False


def _split_segments(command: str) -> list[str]:
    segments: list[str] = []
    current: list[str] = []
    index = 0
    length = len(command)
    while index < length:
        char = command[index]
        if char in {"'", '"'}:
            end = _skip_quote(command, index)
            current.append(command[index:end])
            index = end
            continue
        if char in _SEGMENT_BREAKS:
            piece = "".join(current).strip()
            if piece:
                segments.append(piece)
            current = []
            index += 1
            continue
        current.append(char)
        index += 1
    piece = "".join(current).strip()
    if piece:
        segments.append(piece)
    return segments


def _tokenize(segment: str) -> list[str]:
    tokens: list[str] = []
    index = 0
    length = len(segment)
    while index < length:
        while index < length and segment[index].isspace():
            index += 1
        if index >= length:
            break
        token, end = _read_token(segment, index)
        if end <= index:
            end = index + 1
        if token:
            tokens.append(token)
        index = end
    return tokens


def _read_token(command: str, index: int) -> tuple[str, int]:
    length = len(command)
    if index >= length:
        return "", index
    if command[index] in {"'", '"'}:
        end = _skip_quote(command, index)
        quote = command[index]
        closed = end > index + 1 and command[end - 1] == quote
        inner = command[index + 1:end - 1] if closed else command[index + 1:end]
        return inner, end
    start = index
    while index < length and not command[index].isspace() and command[index] not in _SEGMENT_BREAKS:
        index += 1
    return command[start:index], index


def _skip_quote(command: str, index: int) -> int:
    quote = command[index]
    index += 1
    length = len(command)
    while index < length:
        if command[index] == "\\" and quote == '"' and index + 1 < length:
            index += 2
            continue
        if command[index] == quote:
            return index + 1
        index += 1
    return length


def _substitution_inners(command: str) -> list[str]:
    inners: list[str] = []
    index = 0
    length = len(command)
    while index < length:
        char = command[index]
        if char == "'":
            index = _skip_quote(command, index)
            continue
        if char == '"':
            end = _skip_quote(command, index)
            closed = end > index + 1 and command[end - 1] == '"'
            inner = command[index + 1:end - 1] if closed else command[index + 1:end]
            inners.extend(_substitution_inners(inner))
            index = end
            continue
        if char == "`":
            end = command.find("`", index + 1)
            if end < 0:
                break
            inners.append(command[index + 1:end])
            index = end + 1
            continue
        if char == "$" and index + 1 < length and command[index + 1] == "(":
            inner, index = _paren_inner(command, index + 2)
            inners.append(inner)
            continue
        index += 1
    return inners


def _paren_inner(command: str, index: int) -> tuple[str, int]:
    start = index
    depth = 1
    length = len(command)
    while index < length and depth:
        char = command[index]
        if char in {"'", '"'}:
            index = _skip_quote(command, index)
            continue
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return command[start:index], index + 1
        index += 1
    return command[start:], length
