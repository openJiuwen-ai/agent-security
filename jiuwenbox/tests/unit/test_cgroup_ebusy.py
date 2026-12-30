# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Unit tests for cgroup v2 subtree_control EBUSY tolerance (#173)."""

from __future__ import annotations

import errno
from pathlib import Path

import pytest

from jiuwenbox.models.policy import CgroupPolicy
from jiuwenbox.supervisor import cgroup


def test_setup_v2_tolerates_ebusy_on_jiuwenbox_subtree_control(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cgroup, "detect_backend", lambda: cgroup.CgroupBackend.V2)
    monkeypatch.setattr(cgroup, "_CGROUP_ROOT", tmp_path)
    jiuwenbox_subtree = tmp_path / "jiuwenbox" / "cgroup.subtree_control"
    calls: list[Path] = []

    def fake_write(path: Path, content: str) -> None:
        del content
        calls.append(path)
        if path == jiuwenbox_subtree:
            raise OSError(errno.EBUSY, "Device or resource busy")

    monkeypatch.setattr(cgroup, "_write_file", fake_write)

    handle = cgroup.setup("sb-ebusy", CgroupPolicy(pids_max=64))

    expected_dir = tmp_path / "jiuwenbox" / "sb-ebusy"
    assert handle.backend is cgroup.CgroupBackend.V2
    assert handle.paths == [expected_dir]
    assert expected_dir.is_dir()
    assert calls[:2] == [tmp_path / "cgroup.subtree_control", jiuwenbox_subtree]
    assert expected_dir / "pids.max" in calls


@pytest.mark.parametrize(
    "exc",
    [
        OSError(errno.EACCES, "Permission denied"),
        OSError(errno.ENOENT, "No such file or directory"),
        OSError("missing errno"),
    ],
)
def test_setup_v2_raises_on_non_ebusy_subtree_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, exc: OSError
) -> None:
    monkeypatch.setattr(cgroup, "detect_backend", lambda: cgroup.CgroupBackend.V2)
    monkeypatch.setattr(cgroup, "_CGROUP_ROOT", tmp_path)
    jiuwenbox_subtree = tmp_path / "jiuwenbox" / "cgroup.subtree_control"

    def fake_write(path: Path, content: str) -> None:
        del content
        if path == jiuwenbox_subtree:
            raise exc

    monkeypatch.setattr(cgroup, "_write_file", fake_write)

    with pytest.raises(cgroup.CgroupSetupError, match="failed to enable controllers"):
        cgroup.setup("sb-fail", CgroupPolicy(pids_max=64))
