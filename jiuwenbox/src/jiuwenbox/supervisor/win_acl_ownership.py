# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Freeze ACL policy for instances sharing one Windows sandbox account."""

from __future__ import annotations

import os
from dataclasses import dataclass

from jiuwenbox.supervisor.win_acl import (
    _acl_rule_covers,
    _effective_acl_rights,
    _is_acl_forbidden_path,
)


class WindowsAclOwnershipConflict(RuntimeError):
    pass


class WindowsAclCleanupError(RuntimeError):
    pass


def _key(path: str) -> str:
    return os.path.normcase(os.path.realpath(os.path.expandvars(path)))


def _under(path: str, roots: tuple[str, ...]) -> bool:
    return any(_acl_rule_covers(root, path) for root in roots)


@dataclass(frozen=True)
class AclOwner:
    sandbox_id: str
    sid: str | None
    roots: tuple[str, ...]
    bounded: tuple[str, ...]
    rules: tuple[tuple[str, tuple[str, ...]], ...]

    @classmethod
    def capture(cls, sandbox_id, sid, workspace, allow_write, allow_read, deny_write, deny_read, bounded, preinstalled):
        def freeze(paths):
            return tuple(dict.fromkeys(_key(path) for path in paths))

        write = freeze(allow_write or [workspace])
        read = freeze(allow_read)
        denied_write, denied_read = freeze(deny_write), freeze(deny_read)
        trees = freeze(bounded) + write
        managed_read = [path for path in read if path.rstrip("\\/").lower() not in preinstalled]
        roots = tuple(dict.fromkeys((*trees, *managed_read, *denied_write, *denied_read)))
        managed = tuple(path for path in roots if not _is_acl_forbidden_path(path))
        rules = (("allow_write", write), ("allow_read", read), ("deny_write", denied_write), ("deny_read", denied_read))
        return cls(sandbox_id, sid, managed, trees, rules)

    def permissions(self, path: str) -> tuple:
        rules = dict(self.rules)
        if _under(path, self.bounded):
            allow = {axis: list(rules[f"allow_{axis}"]) for axis in ("read", "write")}
            deny = {axis: list(rules[f"deny_{axis}"]) for axis in ("read", "write")}
            allowed, denied = _effective_acl_rights(path, allow, deny)
            return "bounded", allowed & ~denied, denied
        # Legacy named grants use separate inheritable ACEs for each axis.
        return "named", *(_under(path, roots) for _, roots in self.rules)

    def validate(self, owners) -> None:
        for owner in owners:
            boundaries = set(self.roots + self.bounded + owner.roots + owner.bounded)
            for _, paths in self.rules + owner.rules:
                boundaries.update(paths)
            for path in boundaries:
                if not _under(path, self.roots) or not _under(path, owner.roots):
                    continue
                if self.sid != owner.sid or self.permissions(path) != owner.permissions(path):
                    raise WindowsAclOwnershipConflict(
                        f"Windows ACL conflict between {self.sandbox_id!r} and {owner.sandbox_id!r}: {path}"
                    )
