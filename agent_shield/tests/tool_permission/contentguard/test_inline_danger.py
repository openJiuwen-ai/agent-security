# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""contentguard/inline_danger 组件测试（issue #90）。

三形态 × Python/Node/Shell 各至少 1 条命中用例；良性内联不命中；
无配置时组件弃权（既有用户升级后判定结果不变）；Windows cmd 入口
收到 python -c "import os" 同样能判（方言不改变文本语义）。
"""

from __future__ import annotations

import asyncio

import pytest

from agent_shield.tool_permission import PermissionLevel
from agent_shield.tool_permission.contentguard.inline_danger import (
    InlineDangerComponent,
    scan_inline_danger,
)
from agent_shield.tool_permission.engine import PermissionEngine

# tools 全放行 + 关 allowlist + 关包内置规则：隔离出组件本体的判定
# （对齐 test_injection_cross_dialect.py 的隔离手法）。
_TOOL_ALLOW = {
    "tools": {"bash": "allow", "mcp_exec_command": "allow", "powershell": "allow"},
    "shell_allowlist": None,
    "package_builtin_rules": False,
}

_GUARD_ON = {
    **_TOOL_ALLOW,
    "content_guard": {"enabled": True},
}


def _check(command: str, *, tool: str = "bash", config: dict | None = None, **extra: str) -> object:
    engine = PermissionEngine(config or _GUARD_ON)
    return asyncio.run(engine.check_permission(tool, {"command": command, **extra}))


# ---------- 纯函数层：三形态提取 ----------

@pytest.mark.parametrize(
    ("command", "dangerous"),
    [
        # 形态一：带引号（Python/Node/Shell）。
        ('python -c "import os; os.system(\'id\')"', True),
        ('python3 -c "import subprocess; subprocess.run([\'id\'])"', True),
        ("python -c 'shutil.rmtree(\"/tmp/x\")'", True),
        ('node -e "require(\'child_process\').exec(\'id\')"', True),
        ('bash -c "eval $(echo id)"', True),
        # 版本化解释器与次要选项（评审补充的漏检路径）。
        ('python3.12 -c "import os; os.system(\'id\')"', True),
        ('python -u -c "import os; os.system(\'id\')"', True),
        ('node --eval "require(\'child_process\').exec(\'id\')"', True),
        ('/usr/bin/bash -c "eval $(echo id)"', True),
        # 形态二：无引号。
        ("python -c __import__('os').system('id')", True),
        ("python -c print('hi')", False),
        # 形态三：heredoc（命令名限定解释器；数据写入类命令不误判）。
        # 按解释器语言选择规则表：bash heredoc 中的 Python 原语不再命中（linghb 评审）。
        ("bash <<'EOF'\nimport os\nos.system('id')\nEOF", False),
        ("bash <<'EOF'\nchmod 777 /tmp/x\nEOF", True),
        ("python <<'PYEOF'\nexec('1')\nPYEOF", True),
        ("python3 - <<'EOF'\nimport os\nos.system('id')\nEOF", True),
        ("python3 -u - <<'EOF'\nexec('1')\nEOF", True),
        ("sh <<'EOF'\nrm -rf /\nEOF", True),
        ("/usr/bin/bash <<EOF\nimport os; os.system('id')\nEOF", False),
        ("zsh <<-EOF\neval $(echo id)\nEOF", True),
        # 普通数据命令接收含危险文本的 heredoc 不误判（maxmadmax 评审）。
        ("cat > README.md <<'EOF'\nimport os\nos.system('id')\nEOF", False),
        ("cat <<'EOF'\nexec('1')\nEOF", False),
        ("cp <<EOF\ndel /f x\nEOF", False),
        ("grep -rn TODO . <<'EOF'\nimport os\nEOF", False),
        ("tar -xzf a.tgz <<EOF\nimport os\nEOF", False),
        # 良性内联不命中。
        ('python -c "print(\'hi\')"', False),
        ("python -c 'print(1+1)'", False),
        ("ls -la", False),
        ("echo hello", False),
        ("git status --short", False),
        ("node -e \"console.log('hi')\"", False),
        # 良性代码体含绝对路径 / 空格后斜杠不误报（评审补充）。
        ('bash -c "cat /etc/hosts"', False),
        ('sh -c "ls -l /"', False),
        ('node -e "require(\'path\').join(\'/etc\', \'hosts\')"', False),
        # 文件名尾缀不是解释器（词边界）。
        ('python -c "print(\'deploy.py -c done\')"', False),
        # 按解释器语言选择规则表（linghb 评审）：Python 代码体的普通变量
        # 不被 Node 的 child_process 规则误判；真实 Node 调用仍命中。
        ('python -c "child_process = 1; print(child_process)"', False),
        ('node -e "child_process"', True),
        # 解释器在真正执行位置才判定（maxmadmax 评审）：echo/grep 的参数
        # 不是解释器，不误拦文本操作。
        ("echo 'python -c \"import os\"'", False),
        ("grep python <<'EOF'\nimport os\nEOF", False),
        # exec 包装器之后的解释器仍被识别。
        ('sudo python -c "import os"', True),
        ('env python -c "import os"', True),
        # 代码体内的转义引号不提前闭合（mulderlover 评审）。
        ('python -c "print(\\"hi\\"); __import__(\'os\').system(\'id\')"', True),
        ("python -c 'print(\\'hi\\'); __import__(\"os\").system(\"id\")'", True),
        ('python -c "print(\\"hi\\")"', False),
    ],
)
def test_scan_inline_danger(command: str, dangerous: bool) -> None:
    hit = scan_inline_danger(command)
    assert (hit is not None) is dangerous, command


def test_overlong_command_hits() -> None:
    assert scan_inline_danger("python -c \"" + "a" * (10 * 1024 + 1) + "\"") is not None


def test_quoted_body_no_catastrophic_backtracking() -> None:
    """引号提取分支互斥：未闭合引号 + 连续转义的最坏输入线性失败（maxmadmax 评审）。"""

    import time

    worst_cases = [
        # 未闭合双引号 + 连续反斜杠（分支重叠回溯的最坏形态）。
        'python -c "' + "\\\\" * 300,
        # 未闭合引号 + 连续转义序列交替。
        "python -c '" + ("\\x" * 1500),
        # 大量未闭合引号段。
        ('node -e "' + "\\\\" * 100 + "; ") * 30,
    ]
    for command in worst_cases:
        t0 = time.perf_counter()
        assert scan_inline_danger(command) is None, command[:40]
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.5, f"worst case took {elapsed * 1000:.0f}ms: {command[:40]}"


def test_multiline_quoted_body() -> None:
    """带引号形态支持多行代码体（DOTALL）。"""

    command = 'python -c "import os\nos.system(\'id\')"'
    assert scan_inline_danger(command) is not None


# ---------- 组件层：engine 接入 ----------

def test_component_enabled_hits_inline_danger() -> None:
    result = _check('python -c "import os; os.system(\'id\')"')
    assert result.permission is PermissionLevel.ASK
    assert result.matched_rule == "content_guard:inline_danger"


def test_component_reads_cmd_alias() -> None:
    """``cmd`` 键兜底（与引擎/兄弟组件同约定）。"""

    engine = PermissionEngine(_GUARD_ON)
    result = asyncio.run(
        engine.check_permission("bash", {"cmd": 'python -c "import os; os.system(\'id\')"'})
    )
    assert result.permission is PermissionLevel.ASK
    assert result.matched_rule == "content_guard:inline_danger"


def test_component_disabled_by_default() -> None:
    """无配置时组件弃权：既有用户升级后判定结果不变。"""

    result = _check('python -c "import os; os.system(\'id\')"', config=_TOOL_ALLOW)
    assert result.permission is PermissionLevel.ALLOW
    assert result.matched_rule != "content_guard:inline_danger"


def test_component_deny_mode() -> None:
    config = {**_TOOL_ALLOW, "content_guard": {"enabled": True, "mode": "deny"}}
    result = _check('python -c "import os"', config=config)
    assert result.permission is PermissionLevel.DENY
    assert result.matched_rule == "content_guard:inline_danger"


def test_component_invalid_config_rejected() -> None:
    with pytest.raises(TypeError):
        PermissionEngine({**_TOOL_ALLOW, "content_guard": {"enabled": "yes"}})
    with pytest.raises(ValueError):
        PermissionEngine({**_TOOL_ALLOW, "content_guard": {"enabled": True, "mode": "block"}})
    # fail-closed：非映射段与未知键均拒绝（与 host_guard/net_guard 一致）。
    with pytest.raises(ValueError, match="content_guard must be a mapping"):
        PermissionEngine({**_TOOL_ALLOW, "content_guard": "on"})
    with pytest.raises(ValueError, match="content_guard only accepts"):
        PermissionEngine({**_TOOL_ALLOW, "content_guard": {"enabled": True, "modes": "deny"}})


def test_content_guard_null_rejected_and_keeps_policy() -> None:
    """显式 content_guard: null 触发配置错误并保留旧策略（maxmadmax 评审）。"""

    config = {**_TOOL_ALLOW, "content_guard": {"enabled": True, "mode": "deny"}}
    engine = PermissionEngine(config)
    command = 'python -c "import os"'
    assert asyncio.run(engine.check_permission("bash", {"command": command})).permission is PermissionLevel.DENY
    # 键存在但值为 null：非映射，必须抛错而非静默关闭已启用的检测。
    with pytest.raises(ValueError, match="content_guard must be a mapping"):
        engine.update_config({**_TOOL_ALLOW, "content_guard": None})
    # 更新失败后旧策略仍生效。
    assert asyncio.run(engine.check_permission("bash", {"command": command})).permission is PermissionLevel.DENY


def test_component_benign_inline_allows() -> None:
    result = _check('python -c "print(\'hi\')"')
    assert result.permission is PermissionLevel.ALLOW


def test_cmd_dialect_judges_same_text() -> None:
    """Windows cmd 入口收到 python -c "import os" 同样能判（方言不改变文本语义）。"""

    result = _check(
        'python -c "import os; os.system(\'id\')"',
        tool="mcp_exec_command",
        shell_type="cmd",
    )
    # 组件层已判定；最终合并结果不应因方言放行危险内联。
    assert result.permission is PermissionLevel.ASK


def test_component_active_reflects_switch() -> None:
    component = InlineDangerComponent()
    assert component.active() is False
    component.configure({})
    assert component.active() is False
    component.configure({"content_guard": {"enabled": True}})
    assert component.active() is True
