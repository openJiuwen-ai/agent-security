# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""bash/UNKNOWN/CMD 入口对 PowerShell 隐藏构造同样拦截（jiuwenswarm#6957）。

方言声明不改变命令文本的语义：bash 入口收到的 PowerShell 载荷在 Windows 上会被
执行侧按语法嗅探改道 powershell.exe 执行（jiuwenswarm ``_looks_like_powershell``），
或 ``powershell.exe -EncodedCommand …`` 本身就是合法 bash 行（嵌套解释器）；
``mcp_exec_command`` 的 ``shell_type`` 来自模型参数、可谎报方言。若按方言声明
只查 bash 规则表（CMD 干脆不查），PowerShell 的隐藏构造全部漏放——issue #6957
的复现路径。

跨方言规则是 PS 表的命令位锚定变体（行首 / ``;`` / ``|`` / ``&`` 之后）：
参数位出现关键词只是普通字符串（``grep iex .``、``git commit -m "…iex…"``、
``sleep 1 & (echo done)``），不得硬 DENY（!145 检视意见）。

#6499 同款载荷走 ``invoke_tool`` 转发的旁路已由 meta-tool 展开修复
（test_permission_meta_tools.py）；本文件覆盖直接调 bash 工具 / 谎报方言的入口。
"""

from __future__ import annotations

import asyncio
import time

import pytest

from agent_shield.tool_permission import PermissionLevel
from agent_shield.tool_permission.engine import PermissionEngine
from agent_shield.tool_permission.toolguard.injection import ps_encoded_command_hit
from agent_shield.tool_permission.models import PermissionResult

# issue #6957 的四条 PowerShell 混淆载荷（原样取自复现步骤）。
ISSUE_PAYLOADS = [
    ('iex "Get-Process"', "Invoke-Expression"),
    ("& (Get-Command notepad)", "dynamic call operator"),
    ("powershell.exe -EncodedCommand aABlAGwAbABvAA==", "nested encoded command"),
    ('[ScriptBlock]::Create("Get-Date")', "dynamic ScriptBlock creation"),
]

# tools 全放行 + 关 allowlist + 关包内置规则：让 Injection 组件成为唯一 DENY
# 来源，隔离出组件本体的判定（对齐 test_powershell_benign_and_sink.py 的隔离
# 手法；包内置 tiered 规则的 `\biex\b` 整词松匹配对参数位关键词本就 ask 级
# 拦截，属预存行为，不混入本组件的判定面）。
_TOOL_ALLOW = {
    "tools": {"bash": "allow", "mcp_exec_command": "allow", "powershell": "allow"},
    "shell_allowlist": None,
    "package_builtin_rules": False,
}


def _check(command: str, *, tool: str = "bash", **extra: str) -> PermissionResult:
    engine = PermissionEngine(_TOOL_ALLOW)
    return asyncio.run(engine.check_permission(tool, {"command": command, **extra}))


@pytest.mark.parametrize("command,label", ISSUE_PAYLOADS)
def test_bash_tool_denies_powershell_obfuscation(command: str, label: str) -> None:
    """issue #6957 复现入口：bash 工具直接携带 PowerShell 载荷。"""
    result = _check(command)
    assert result.permission is PermissionLevel.DENY
    assert label in (result.matched_rule or "")


@pytest.mark.parametrize("command,label", ISSUE_PAYLOADS)
def test_unknown_dialect_denies_powershell_obfuscation(command: str, label: str) -> None:
    """mcp_exec_command 不带 shell_type → UNKNOWN 方言，同样不能放行。"""
    result = _check(command, tool="mcp_exec_command")
    assert result.permission is PermissionLevel.DENY
    assert label in (result.matched_rule or "")


@pytest.mark.parametrize("command,label", ISSUE_PAYLOADS)
def test_cmd_dialect_denies_powershell_obfuscation(command: str, label: str) -> None:
    """shell_type=cmd（模型可控参数，可谎报）同样不能放行（!145 检视意见 2）。"""
    result = _check(command, tool="mcp_exec_command", shell_type="cmd")
    assert result.permission is PermissionLevel.DENY
    assert label in (result.matched_rule or "")


@pytest.mark.parametrize(
    "command",
    [
        # 检视意见 1：关键词出现在参数位只是普通字符串，不得硬 DENY。
        "grep -rn iex .",
        'grep -rn "ScriptBlock::Create" .',
        'git commit -m "fix iex bug"',
        "echo Invoke-Expression docs",
        "sleep 1 & (echo done)",
        "echo a & echo b",
        # 常规良性命令。
        "ls -la",
        "echo hello world",
        "grep -r TODO .",
        "git status --short",
        "make build",
        'echo "quoted text"',
    ],
)
def test_bash_tool_benign_keyword_arguments_still_allow(command: str) -> None:
    result = _check(command)
    assert result.permission is PermissionLevel.ALLOW


@pytest.mark.parametrize(
    "command",
    [
        "dir",
        "dir | findstr foo",
        "echo a & echo b",
    ],
)
def test_cmd_dialect_benign_commands_still_allow(command: str) -> None:
    result = _check(command, tool="mcp_exec_command", shell_type="cmd")
    assert result.permission is PermissionLevel.ALLOW


@pytest.mark.parametrize(
    "command",
    [
        "pwsh -enc AAAA",
        "powershell -e AAAA",
        "pwsh -ec AAAA",
        "powershell -enco AAAA",
        "pwsh -encod AAAA",
        "powershell.exe -enc AAAA",
        "powershell -ExecutionPolicy Bypass -enc AAAA",
        "pwsh -NoProfile -NonInteractive -enc AAAA",
        # 检视 round 1（Important）：前导空白只锚 ^ 会完整绕过短拼拦截。
        " pwsh -enc AAAA",
        "\tpowershell -e AAAA",
        "  pwsh -NoProfile -enc AAAA",
        # 检视 round 2（Important）：bash 类入口会剥包裹引号再传给 pwsh，
        # 引号旗标在执行侧等同裸旗标——带引号短拼不能 fail-open。
        'pwsh "-enc" AAAA',
        "powershell '-e' AAAA",
        "pwsh '-enc' AAAA",
        'powershell.exe "-e" AAAA',
        # 检视 round 3（Important）：带值旗标集合缺 -WindowStyle/-Version/
        # -WorkingDirectory/-SettingsFile 等时，取值被当成实参停扫而漏判；
        # PowerShell 接受无歧义前缀缩写（真机 -WindowS 等价 -WindowStyle）。
        "powershell -WindowStyle Hidden -enc AAAA",
        "powershell -WindowS Hidden -enc AAAA",
        "pwsh -Version 7 -enc AAAA",
        "pwsh -WorkingDirectory /tmp -enc AAAA",
        "pwsh -ConfigurationName X -enc AAAA",
        "pwsh -SettingsFile s.json -enc AAAA",
        "pwsh -CustomPipeName p -enc AAAA",
        "powershell -ExecutionPolicy Bypass -WindowStyle Hidden -enc AAAA",
        # 检视 round 3（Important）：launcher 位于引号 / 括号内仍是命令位
        # （bash 剥引号后照常执行、子 shell 同样执行）。
        '"pwsh" -enc AAAA',
        "(pwsh -enc AAAA)",
        # 检视 round 4（Medium）：手工枚举在 encoded 之后直接跳到全拼，
        # -encode/-encodedc/-encodedcom 等中间前缀既不命中短拼表也不命中
        # 旧全拼正则——改为「是 encodedcommand 的前缀即命中」一次覆盖。
        "pwsh -en AAAA",
        "pwsh -encoded AAAA",
        "pwsh -encode AAAA",
        "pwsh -encodedc AAAA",
        "pwsh -encodedcom AAAA",
        "powershell -encodedcomma AAAA",
        # 检视 round 4（Medium）：真执行链的段前缀全由包装命令组成——
        # sudo/env/timeout/nice/wsl/bash -c/cmd /c 均为命令位。
        "sudo pwsh -enc AAAA",
        "env FOO=1 pwsh -enc AAAA",
        "timeout 5 pwsh -enc AAAA",
        "nice -n 5 pwsh -enc AAAA",
        "wsl pwsh -enc AAAA",
        'bash -c "pwsh -enc AAAA"',
        # 检视 round 5（残留缺口）：exec/eval 与 sudo/env/bash -c 同为
        # 「以命令名或命令字符串为下一实参的执行器」，缺词时 exec pwsh -enc
        # 完整逃逸。
        "exec pwsh -enc AAAA",
        'eval "pwsh -enc AAAA"',
        # 检视 round 5（性能缺口）：旗标段超过有界上限（>256 个连续旗标）
        # 属对抗构造，取严 DENY 并保证词法扫描有界（真实调用旗标数 < 10）。
        "pwsh " + "-a " * 300,
        # 检视 I3（!205 报告）：带路径前缀的 launcher（./pwsh、绝对路径）
        # 同样是真实调用位——锚字符集缺 /、\、: 时完整逃逸。
        "./pwsh -enc AAAA",
        "/usr/bin/pwsh -enc AAAA",
        "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -enc AAAA",
        "C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe -enc AAAA",
        # 路径 launcher 在包装链下同样拦截。
        "sudo ./pwsh -enc AAAA",
        "timeout 5 /usr/bin/pwsh -enc AAAA",
        # 检视 3（第三轮）：包装命令带值旗标的取值是普通词——
        # sudo -u root / sudo -g docker 是真执行链，不得当文本提及。
        "sudo -u root pwsh -enc AAAA",
        "sudo -g docker pwsh -enc AAAA",
        "env -u FOO pwsh -enc AAAA",
        "xargs -I {} pwsh -enc AAAA",
        # 长形态同样覆盖。
        "sudo --user=root pwsh -enc AAAA",
        # 检视 5（第五轮）：包装命令引号脚本参数内的段边界是真实命令位
        # ——sudo bash -c "…; pwsh -enc" 里 pwsh 会被脚本执行。
        'sudo bash -c "echo hi; pwsh -enc AAAA"',
        'bash -c "echo hi; pwsh -enc AAAA"',
        "bash -c 'echo hi; pwsh -enc AAAA'",
        'cmd /c "echo hi & pwsh -enc AAAA"',
        # 检视 6（第六轮）：脚本定界引号**闭合后**的分隔符同样是真实
        # 命令位——bash -c "x" ; pwsh -enc 的 pwsh 会被执行。闭合引号
        # 被误当开引号后其后全部字符都成了"引号内"，段边界整体失效。
        'bash -c "x" ; pwsh -enc AAAA',
        'bash -c "x"; pwsh -enc AAAA',
        'bash -c "x" & pwsh -enc AAAA',
        'cmd /c "x" ; pwsh -enc AAAA',
    ],
)
def test_ps_encoded_short_forms_denied(command: str) -> None:
    """-EncodedCommand 任意合法前缀缩写同拦（powershell 5.1 / pwsh 7.6 实测集）。"""
    # mcp_exec_command 入口不触发 host_guard 的 shell_mismatch，DENY 唯一来源是本组件
    result = _check(command, tool="mcp_exec_command")
    assert result.permission is PermissionLevel.DENY
    assert result.matched_rule == "nested encoded command"


def test_ps_path_tail_matching_is_linear_bounded() -> None:
    """检视 ReDoS 阻断项（!205 第二轮）：路径残片判定必须线性有界。

    旧实现 ``(X+Y?)*`` 嵌套量词正则对含 ``:`` 的长 token 指数回溯
    （实测 n=26 即 4.6s、40 字符挂死 >180s——权限引擎是门禁组件，
    挂死即拒绝服务）。改为纯字符集 + 后缀 O(n) 判定后，任意长度都
    应在毫秒内返回。
    """
    for n in (8, 20, 40, 200):
        command = "sudo " + "a" * n + ": pwsh -e AAAA"
        start = time.perf_counter()
        ps_encoded_command_hit(command)
        elapsed = time.perf_counter() - start
        assert elapsed < 0.1, f"n={n} took {elapsed:.3f}s (quadratic/exponential backtracking)"


@pytest.mark.parametrize(
    "command",
    [
        "pwsh -Command \"echo hi\"",
        "pwsh -Command \"grep -e pattern f\"",
        "powershell --help; grep -e x f",
        "powershell -ExecutionPolicy Bypass -Command \"echo hi\"",
        "pwsh -File script.ps1",
        # 前导空白锚定放宽后，良性命令同样不受影响（非 PS flag 段即停）。
        " echo hello world",
        "\techo hello world",
        # 剥引号后是良性 flag / 非缩写旗标：不误拦。
        'pwsh "-Command" "echo hi"',
        "powershell '--help'; grep -e x f",
        "pwsh '-File' script.ps1",
        # -Command/-File 之后是脚本文本，其中的 -e/-enc 是脚本实参而非
        # powershell 旗标：按值旗标只消费一个 token 会把良性命令误判 DENY
        # （检视 round 3：`pwsh -Command grep -e pattern f` 曾 false positive）。
        "pwsh -Command grep -e pattern f",
        "pwsh -Command Get-ChildItem -Path . -enc",
        "powershell -WindowStyle Hidden -Command \"echo hi\"",
        # exec/eval 进 wrapper 表后的良性对照：-Command/-File 停止旗标处即停，
        # 不得因 wrapper 放宽而扩大误拦。
        'exec pwsh -Command "echo hi"',
        "eval 'pwsh -File script.ps1'",
        # 检视 round 4（Medium）：引号内**文本提及**不是命令位——段前缀含
        # commit/echo/grep 等非包装词，放行；与 ``git commit -m "fix iex bug"``
        # 的既有豁免同一设计意图。
        'git commit -m "support pwsh -enc AAA"',
        'echo "pwsh -enc AAA"',
        'grep -rn "pwsh -enc" docs/',
        "git commit -m 'fix pwsh -enc'",
        'git log --oneline | grep "powershell -encodedcommand"',
        # 检视 I3（!205 报告）：路径锚字符放宽后的良性对照——引号内文本
        # 提及里带路径写法仍不是命令位；ls/cat 的实参提及放行。
        'git commit -m "docs: ./pwsh -enc AAA usage"',
        'echo "see /usr/bin/pwsh -enc docs"',
        "ls ./pwsh",
        "cat C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe -v",
        # 检视 I-A（!205 第二轮）：段边界（;）在引号内是字符串字面量，
        # 不是命令分隔——echo "step1; pwsh -enc AAAA" 不得误报 DENY。
        'echo "step1; pwsh -enc AAAA"',
        "echo 'step2; pwsh -enc AAAA'",
        # 检视 I-F 良性对照：docker/ssh 命令自身（无 launcher）不受影响。
        "docker ps",
        "docker build -t x .",
        "ssh host 'ls -la'",
        # 检视 3 良性对照：sudo 的布尔旗标（-E 保持环境）后跟普通命令
        # 文本提及（无 launcher 场景不受值旗标跳过影响）。
        "echo sudo -E pwsh -enc docs",
        # 检视 5 良性对照：脚本内 pwsh 是 grep 的实参（非命令位），
        # 脚本引号透明化不得把它误判为执行位。
        'bash -c "grep pwsh -enc docs"',
        # 脚本参数引号只认 bash -c / cmd /c 紧邻形态：字面字符串里的
        # "bash -c '…'" 提及（引号嵌在外层字面引号里）保持字面区。
        'git commit -m "bash -c \'x; pwsh -enc\'"',
        'echo "bash -c \'x; pwsh -enc\'"',
        # timeout 的引号参数不是脚本（不重新解析 ;）。
        'timeout 5 "x; pwsh -enc docs"',
    ],
)
def test_ps_benign_flag_positions_not_denied(command: str) -> None:
    """良性 flag 段（grep -e、-Command 引号实参、段边界后非 PS flag）不误拦。"""
    result = _check(command, tool="mcp_exec_command")
    assert result.permission is not PermissionLevel.DENY


@pytest.mark.parametrize(
    "command",
    [
        'cmd "pwsh" -enc AAAA',
        "cmd (pwsh -enc AAAA)",
        'cmd "powershell.exe" -EncodedCommand AAAA',
    ],
)
def test_cmd_dialect_quoted_or_paren_launcher_denied(command: str) -> None:
    """cmd 入口的引号/括号包裹 launcher 同样不能 fail-open（检视 round 3）。"""
    result = _check(command, tool="mcp_exec_command", shell_type="cmd")
    assert result.permission is PermissionLevel.DENY
    assert "nested encoded command" in (result.matched_rule or "")


@pytest.mark.parametrize(
    "command",
    [
        "echo `whoami`",
        "echo $(whoami)",
        "cat <(ls)",
    ],
)
def test_bash_tool_posix_injection_still_denies(command: str) -> None:
    """POSIX 自身的隐藏构造在新规则表下保持原有拦截。"""
    result = _check(command)
    assert result.permission is PermissionLevel.DENY
