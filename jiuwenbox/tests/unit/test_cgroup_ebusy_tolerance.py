# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""cgroup v2 根控制器使能的 EBUSY 容忍分支单元测试。

EBUSY 有两种读法:控制器已全部使能的良性场景(重复使能的角落情况),
以及域控制器在有内部进程的 cgroup 上使能失败的危险场景——后者发生时
控制器并未使能,静默继续会让后续限额写入以误导性的错误失败。因此
EBUSY 必须读回 subtree_control 确认控制器齐全才可容忍,否则照常抛
CgroupSetupError;非 EBUSY 错误一律照抛。系统测试(test_cgroup_limits.py)
需要真实 cgroup v2 主机,本文件用 monkeypatch 锁定这个分支判定本身。

用例通过公开入口 setup() 驱动(不直接访问受保护的内部函数):
detect_backend 打桩为 V2,_write_file 只在 jiuwenbox 子树的
subtree_control 上注入目标错误。
"""
import errno

import pytest
from jiuwenbox.models.policy import CgroupPolicy
from jiuwenbox.supervisor import cgroup

_SUBTREE_CONTROL_NAME = "cgroup.subtree_control"


def _fake_cgroup_root(tmp_path, monkeypatch, subtree_error, enabled_line="memory cpu pids"):
    """搭一个最小可用的假 cgroup v2 层级,并注入子树写错误。

    root 上的第一次 subtree_control 写入保持成功;jiuwenbox 子树的
    subtree_control 写入抛 subtree_error,让 setup() 走到目标分支。
    jiuwenbox 子树的 cgroup.subtree_control 文件内容为 enabled_line,
    模拟 EBUSY 后的读回结果。
    """
    root = tmp_path / "cgroup"
    (root / "jiuwenbox").mkdir(parents=True)
    monkeypatch.setattr(cgroup, "_CGROUP_ROOT", root)
    if enabled_line is not None:
        (root / "jiuwenbox" / _SUBTREE_CONTROL_NAME).write_text(
            enabled_line, encoding="utf-8"
        )

    def write_file(path, content):
        if subtree_error is not None and path.parent == root / "jiuwenbox":
            raise subtree_error

    monkeypatch.setattr(cgroup, "_write_file", write_file)
    monkeypatch.setattr(cgroup, "detect_backend", lambda: cgroup.CgroupBackend.V2)
    return root / "jiuwenbox"


def test_repeated_enable_ebusy_is_tolerated(tmp_path, monkeypatch):
    """控制器已使能(EBUSY + 读回齐全)时不得中断沙箱创建流程。"""
    fake_root = _fake_cgroup_root(
        tmp_path, monkeypatch, OSError(errno.EBUSY, "Device or resource busy")
    )
    # EBUSY 且读回确认控制器齐全:setup 走通并返回句柄,不抛异常
    handle = cgroup.setup("sb-ebusy", CgroupPolicy(memory_max=1))
    assert handle.paths == [fake_root / "sb-ebusy"]


def test_ebusy_with_missing_controllers_still_raises(tmp_path, monkeypatch):
    """EBUSY 但读回缺控制器(域控制器使能失败)时必须照常抛错。

    内核对重复使全会跳过、不会返回 EBUSY;EBUSY 更常见的含义是
    no-internal-process 约束拒绝了域控制器使能——此时控制器未使能,
    静默继续会让后续 memory.max 写入以误导性错误失败。
    """
    _fake_cgroup_root(
        tmp_path, monkeypatch,
        OSError(errno.EBUSY, "Device or resource busy"),
        enabled_line="memory pids",  # 缺 cpu
    )
    with pytest.raises(cgroup.CgroupSetupError, match="readback"):
        cgroup.setup("sb-stuck", CgroupPolicy(memory_max=1))


def test_ebusy_with_unreadable_subtree_control_still_raises(tmp_path, monkeypatch):
    """EBUSY 且读回失败(文件缺失/不可读)时按未使能处理,照常抛错。"""
    _fake_cgroup_root(
        tmp_path, monkeypatch,
        OSError(errno.EBUSY, "Device or resource busy"),
        enabled_line=None,  # 不创建 subtree_control 文件,读回报 OSError
    )
    with pytest.raises(cgroup.CgroupSetupError, match="readback"):
        cgroup.setup("sb-noread", CgroupPolicy(memory_max=1))


@pytest.mark.parametrize("bad_errno", [errno.EACCES, errno.EINVAL, errno.ENOENT, errno.EROFS])
def test_other_errors_still_raise(tmp_path, monkeypatch, bad_errno):
    """非 EBUSY 错误仍然抛 CgroupSetupError。"""
    _fake_cgroup_root(tmp_path, monkeypatch, OSError(bad_errno, "real failure"))
    with pytest.raises(cgroup.CgroupSetupError):
        cgroup.setup("sb-fail", CgroupPolicy(memory_max=1))
