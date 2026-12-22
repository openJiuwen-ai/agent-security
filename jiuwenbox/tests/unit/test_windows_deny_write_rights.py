# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Regression tests for Windows deny_write ACL access masks."""

from __future__ import annotations

from jiuwenbox.supervisor import win_constants


def test_deny_write_rights_block_delete_and_child_delete() -> None:
    blocked = win_constants.FILE_DELETE_ACCESS | win_constants.FILE_DELETE_CHILD
    remaining_allow = win_constants.ALLOW_WRITE_RIGHTS & ~win_constants.DENY_WRITE_RIGHTS

    assert win_constants.DENY_WRITE_RIGHTS & win_constants.FILE_DELETE_ACCESS
    assert win_constants.DENY_WRITE_RIGHTS & win_constants.FILE_DELETE_CHILD
    assert not remaining_allow & blocked
    assert not win_constants.DENY_WRITE_RIGHTS & win_constants.FILE_READ_DATA
    assert not win_constants.DENY_WRITE_RIGHTS & win_constants.READ_CONTROL
