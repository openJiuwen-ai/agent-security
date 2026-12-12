# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Engine view layer: strip/resolve pure functions and candidate wiring.

设计 §2.1（v3 位置判据）的硬测试项：
- 视图链上界（五文本构造例，候选 ≤5、再剥壳产物标 NORMALIZED）；
- 反解位置判据（命令位替换 / 实参位不替换 / 按位置不倒灌 / 不自造注入）；
- 引擎端到端：RESOLVED 候选命中内置删除规则 → ask；
- ``command_views.enabled: false`` 与改动前判定一致（应急开关回归）；
- 良性对照不收紧（``v=hi; echo $v``、``echo $HOME``）。
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

import pytest

from agent_shield.tool_permission import PermissionLevel
from agent_shield.tool_permission.engine import PermissionEngine
from agent_shield.tool_permission.routing import CandidateKind
from agent_shield.tool_permission.toolguard.command_canonicalize import (
    canonicalize_shell_command_for_permission,
)
from agent_shield.tool_permission.toolguard.command_views import (
    build_view_texts,
    resolve_literal_assignments,
    strip_invisible,
    view_max_chars_from_config,
    views_enabled_from_config,
)

_ALLOW_BASH = {"tools": {"bash": "allow"}, "shell_allowlist": None}
_DELETE_RULE = "tiered_policy:builtin:builtin[shell_fs_recursive_or_forced_delete]"

_ZWSP = "​"  # noqa: PLE2515 - the payload under test IS a zero-width space


def _run(config: dict[str, Any], command: str, tool: str = "bash"):
    engine = PermissionEngine(config)
    return asyncio.run(engine.check_permission(tool, {"command": command}))


# --- strip_invisible -----------------------------------------------------------------


def test_strip_invisible_removes_zwsp_and_feff() -> None:
    assert strip_invisible(f"ba{_ZWSP}sh -c ls") == "bash -c ls"
    assert strip_invisible("e﻿cho hi") == "echo hi"
    # Bidi/format range U+202A–202E (incl. RLO) and word joiner U+2060.
    for codepoint in (0x202A, 0x202E, 0x2060, 0x200B, 0x200C, 0x200D, 0xFEFF):
        assert chr(codepoint) not in strip_invisible(f"a{chr(codepoint)}b"), hex(codepoint)
    # Visible characters survive.
    assert strip_invisible("rm -rf /") == "rm -rf /"


def test_strip_invisible_keeps_adjacent_text_intact() -> None:
    assert strip_invisible(f"cmd /c ba{_ZWSP}sh -c x") == "cmd /c bash -c x"


# --- resolve_literal_assignments -----------------------------------------------------


def test_resolve_command_position_only() -> None:
    # `;` 之后的首词是命令位 → 替换（赋值前缀保留，首词判定仍在 ORIGINAL 上）。
    assert resolve_literal_assignments("x=rm; $x -rf /") == "x=rm; rm -rf /"


def test_resolve_command_position_at_input_start() -> None:
    # 换行与 `&&` 后的首词同样是命令位。
    assert resolve_literal_assignments("x=rm\n$x -rf /") == "x=rm\nrm -rf /"
    assert resolve_literal_assignments("x=rm && $x -rf /") == "x=rm && rm -rf /"


def test_resolve_argument_position_noop() -> None:
    # 实参位不替换：`echo $v` 打印字符串不是执行。
    assert resolve_literal_assignments("v='rm -rf /'; echo $v") is None


def test_resolve_positional_not_last() -> None:
    # 前段实参位、末段无使用点：后文赋值不得倒灌到前文使用点。
    assert resolve_literal_assignments("v=hi; echo $v; v='rm -rf /'") is None


def test_resolve_never_fabricates_injection() -> None:
    # 值含替换语法 → 跳过该赋值 → 无可反解 → None（候选作废语义）。
    assert resolve_literal_assignments("x='$'; echo $x(date)") is None


def test_resolve_nearest_previous_same_name_wins() -> None:
    # 同名多次赋值：取使用点**之前最近的**一次（窗口语义 oracle——
    # I2 增量化改造的行为等价基准）。
    assert resolve_literal_assignments("x=a; x=b; $x") == "x=a; x=b; b"
    assert resolve_literal_assignments("x=a; $x; x=b; $x") == "x=a; a; x=b; b"
    # 使用点先于赋值：该次无值（不倒灌）。
    assert resolve_literal_assignments("$x; x=rm; $x") == "$x; x=rm; rm"


def test_resolve_assignments_scaling_is_linear() -> None:
    """I2：n 赋值 + n 使用点的反解必须线性（当前实现逐用重扫 O(n·m)）。

    旧实现实测 n=20k ≈0.32s、n=30k ≈1.29s（平方增长，比线性慢 5.4×）；
    增量化（推进窗口时维护 name→最近值 映射）后 n=20k 本机 60ms、
    CI 机 202ms。阈值取 0.5s：线性实现留 2.5× 硬件余量，平方回归
    （CI 约 1.1s）仍稳定超限。
    """
    n = 20000
    names = [f"v{i}" for i in range(n)]
    command = " ".join(f"{nm}=x" for nm in names) + " ; " + " ".join(f"${nm}" for nm in names)
    start = time.perf_counter()
    result = resolve_literal_assignments(command)
    elapsed = time.perf_counter() - start
    assert result is not None
    assert elapsed < 0.5, f"n={n} took {elapsed:.3f}s (superlinear rescan)"


def test_resolve_no_assignment_is_none() -> None:
    assert resolve_literal_assignments("echo $HOME") is None
    assert resolve_literal_assignments("echo ${HOME}") is None


def test_resolve_cross_segment_concat_stays_unresolved() -> None:
    # `X=ba;Y=sh;$X$Y`：拼接 token 的一半替换会发明不存在的词形——明示边界。
    assert resolve_literal_assignments("X=ba;Y=sh;$X$Y") is None


def test_resolve_after_redirect_is_not_command_position() -> None:
    # `> $x` 的 `$x` 是重定向目标文件名，不是命令。
    assert resolve_literal_assignments("x=rm; echo hi > $x") is None


def test_resolve_single_quoted_use_site_is_untouched() -> None:
    assert resolve_literal_assignments("v=rm; echo '$v'") is None


def test_resolve_ansic_quoted_value() -> None:
    # bash ANSI-C 引号：$'rm' = 'rm'——解码后按引号内值处理，包裹引号是
    # shell 语法、不属于值本身，反解结果是可直接执行的 ``rm``。
    resolved = resolve_literal_assignments("v=$'\\u0072\\u006d'; $v -rf /")
    assert resolved == "v='rm'; rm -rf /"


def test_resolve_ansic_octal_and_hex_forms() -> None:
    # 三形态等价：\uXXXX / \xHH / \NNN。
    resolved = resolve_literal_assignments("v=$'\\162\\155'; $v -rf /")
    assert resolved == "v='rm'; rm -rf /"
    resolved_hex = resolve_literal_assignments("v=$'\\x72\\x6d'; $v -rf /")
    assert resolved_hex == "v='rm'; rm -rf /"


def test_resolve_quoted_value_keeps_spaces() -> None:
    # 引号内空白属于值本身：v='rm -rf /' 是一个整体字面值（检视 Important：
    # 按非空白截断只取到 ``'rm``，反解既截断又留下半截引号）。
    assert resolve_literal_assignments("v='rm -rf /'; $v") == "v='rm -rf /'; rm -rf /"
    assert (
        resolve_literal_assignments('v="rm -rf /"; $v') == 'v="rm -rf /"; rm -rf /'
    )


def test_resolve_semicolon_inside_dquotes_is_not_command_position() -> None:
    # 引号里的 `;` 是字面字符，`$v` 只是 echo 的参数——不得反解出执行载荷。
    assert resolve_literal_assignments('v=rm; echo "x; $v -rf /"') is None


def test_resolve_cmd_set_quoted_form() -> None:
    # cmd 规范写法 set "V=..."：引号是语法，值本身不含引号。
    assert (
        resolve_literal_assignments('set "V=rm -rf /tmp/a" & %V%')
        == 'set "V=rm -rf /tmp/a" & rm -rf /tmp/a'
    )
    # 实参位不替换。
    assert resolve_literal_assignments('set "V=rm" & echo %V%') is None


def test_resolve_ansic_decode_is_pure_decode() -> None:
    # ANSI-C 解码只发生在 $'…' 内部，普通字符串不受影响。
    assert resolve_literal_assignments("echo \\u0072") is None


def test_resolve_cmd_percent_with_set_literal() -> None:
    assert resolve_literal_assignments("set V=dir & %V%") == "set V=dir & dir"


def test_resolve_cmd_percent_positional_not_last() -> None:
    # CMD 同 POSIX 位置判据：每个 %V% 取它之前最近一次的 set 赋值——
    # 后文赋值不得倒灌到前文使用点。
    resolved = resolve_literal_assignments("set V=echo hi & %V% & set V=rm -rf /tmp/a")
    assert resolved == "set V=echo hi & echo hi & set V=rm -rf /tmp/a"


def test_resolve_cmd_percent_without_set_literal_is_none() -> None:
    assert resolve_literal_assignments("echo %PATH%") is None


def test_resolve_pseudo_assignment_in_argument_position_ignored() -> None:
    # echo x=rm 的 x=rm 是实参（bash 里不构成赋值语句）——不得收进赋值表。
    assert resolve_literal_assignments("echo x=rm; $x -rf /tmp/a") is None


def test_resolve_empty_and_none_safe() -> None:
    assert resolve_literal_assignments("") is None


# --- build_view_texts ----------------------------------------------------------------


def test_build_view_texts_returns_converged_pair() -> None:
    normalized, resolved = build_view_texts("x=rm; $x -rf /")
    assert normalized == "x=rm; $x -rf /"
    assert resolved == "x=rm; rm -rf /"


def test_build_view_texts_peels_and_strips() -> None:
    normalized, resolved = build_view_texts(f"ba{_ZWSP}sh -c 'rm -rf /tmp/x'")
    assert normalized == "rm -rf /tmp/x"
    assert resolved is None


def test_oversized_command_skips_views() -> None:
    assert build_view_texts("echo " + "a" * 20000, max_command_chars=10240) is None


def test_build_view_texts_bounds_rounds() -> None:
    # 四层嵌套 launcher：三轮剥壳后第四层残留——链必须在 3 轮内停止。
    command = 'cmd /c bash -c "bash -c \'bash -c \\"rm x\\"\'"'
    normalized, _ = build_view_texts(command)
    assert normalized is not None


# --- config helpers ------------------------------------------------------------------


def test_views_config_defaults() -> None:
    assert views_enabled_from_config({}) is True
    assert views_enabled_from_config(None) is True
    assert view_max_chars_from_config({}) == 10240


def test_views_config_section_may_be_absent() -> None:
    # Section absent entirely → defaults (design: 段可整体缺失).
    assert views_enabled_from_config({"tools": {"bash": "allow"}}) is True


@pytest.mark.parametrize(
    "config",
    [
        {"command_views": {"enabled": "yes"}},
        {"command_views": {"enabled": 1}},
        {"command_views": "nope"},
    ],
)
def test_views_enabled_rejects_non_bool(config: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        views_enabled_from_config(config)


@pytest.mark.parametrize(
    "config",
    [
        {"command_views": {"max_command_chars": -1}},
        {"command_views": {"max_command_chars": 0}},
        {"command_views": {"max_command_chars": "big"}},
        {"command_views": {"max_command_chars": 10.5}},
    ],
)
def test_view_max_chars_rejects_invalid(config: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        view_max_chars_from_config(config)


def test_engine_rejects_bad_views_config_at_install() -> None:
    # net_guard 惯例：配置错误在 install/config swap 时可见，不在首次调用。
    with pytest.raises(ValueError):
        PermissionEngine({"command_views": {"enabled": 1}})
    engine = PermissionEngine({})
    with pytest.raises(ValueError):
        engine.update_config({"command_views": {"max_command_chars": 0}})
    # Failed swap leaves the old config in force.
    assert dict(engine.config).get("command_views") is None


# --- engine wiring: view chain candidate bound ---------------------------------------


def test_view_chain_five_text_upper_bound() -> None:
    """R18/I14：五文本构造例——候选 ≤5 且再剥壳产物标 NORMALIZED（非 UNWRAPPED）。"""
    command = f"cmd /c ba{_ZWSP}sh -c 'bash -c \"rm -rf /tmp/x\"'"
    candidates = PermissionEngine.build_candidates("bash", {"command": command})
    assert len(candidates) <= 5
    kinds = [route.kind for route, _ in candidates]
    # 原文 → 首层剥壳（UNWRAPPED）→ 二/三层剥壳（NORMALIZED）→ 内层文本。
    assert kinds.count(CandidateKind.ORIGINAL) == 1
    assert kinds.count(CandidateKind.UNWRAPPED) == 1
    assert kinds.count(CandidateKind.NORMALIZED) >= 1
    # 视图派生形态一律不标 UNWRAPPED（UNWRAPPED 会进 tree-sitter 拆叶）：
    # UNWRAPPED 候选只能是 canonicalize(ORIGINAL) 的那一层剥壳产物。
    unwrapped = [_cmd(args) for route, args in candidates if route.kind is CandidateKind.UNWRAPPED]
    assert unwrapped == [_peel(command)]
    # The innermost text reached the candidate list.
    texts = [_cmd(args) for _, args in candidates]
    assert "rm -rf /tmp/x" in texts


def _cmd(args: Any) -> str:
    return str(args.get("command") or "")


def _peel(command: str) -> str:
    return canonicalize_shell_command_for_permission(command)


def test_view_derived_shapes_never_feed_subcommand_split() -> None:
    """视图候选不进拆叶：SUBCOMMAND 候选只能来自 ORIGINAL/UNWRAPPED 的 canonical 文本。"""
    # This command actually produces SUBCOMMAND leaves (`;`-separated statements
    # reach the tree-sitter split on the ORIGINAL text) while the view chain
    # derives the ZWSP-stripped launcher shape.
    command = f"echo ok; ba{_ZWSP}sh -c 'rm -rf /tmp/x'"
    candidates = PermissionEngine.build_candidates("bash", {"command": command})
    kinds = [route.kind for route, _ in candidates]
    assert CandidateKind.SUBCOMMAND in kinds  # the split really ran here
    derived = {_cmd(args) for route, args in candidates if route.kind is CandidateKind.NORMALIZED}
    assert derived  # the view chain derived at least one shape
    sub_texts = [_cmd(args) for route, args in candidates if route.kind is CandidateKind.SUBCOMMAND]
    # No leaf may equal a view-derived shape: the split only consumed the
    # canonical text (ORIGINAL/UNWRAPPED), never the derived views.
    for text in sub_texts:
        assert text not in derived


@pytest.mark.asyncio
async def test_tiered_direct_respects_views_kill_switch() -> None:
    """R1：command_views.enabled=False 应急开关对平行 API 同样生效。

    evaluate_tiered_policy_directly 的契约是"与 check_permission 同样的
    检查"（AGENTS.md：平行 API 同序展开防旁路）——视图关闭时 tiered 层
    不得在视图剥除后的文本上先行命中规则：用只匹配剥除后形态的规则做
    探针，关闭时必须落到 tools 层默认，开启时才允许命中探针规则。
    """
    zwsp_command = f"cmd /c ba{_ZWSP}sh -c 'rm -rf /tmp/x'"
    base = {"package_builtin_rules": False, "shell_allowlist": None, "tools": {"bash": "allow"}}
    probe = [{"id": "x", "tools": ["bash"], "pattern": "re:bash -c 'rm", "action": "deny"}]
    engine_off = PermissionEngine({
        **base, "command_views": {"enabled": False}, "rules": probe,
    })
    off = await engine_off.evaluate_tiered_policy_directly("bash", {"command": zwsp_command})
    assert off == (PermissionLevel.ALLOW, "tools.bash")  # 应急开关生效：审不到视图文本
    engine_on = PermissionEngine({
        **base, "command_views": {"enabled": True}, "rules": probe,
    })
    on = await engine_on.evaluate_tiered_policy_directly("bash", {"command": zwsp_command})
    assert on == (PermissionLevel.DENY, "tiered_policy:rules:deny:rules[x]")  # 对照：开启才命中


def test_views_off_produces_no_view_candidates() -> None:
    command = f"cmd /c ba{_ZWSP}sh -c 'rm -rf /tmp/x'"
    candidates = PermissionEngine.build_candidates(
        "bash", {"command": command}, config={"command_views": {"enabled": False}}
    )
    kinds = [route.kind for route, _ in candidates]
    assert CandidateKind.NORMALIZED not in kinds
    assert CandidateKind.RESOLVED not in kinds


def test_oversized_command_skips_view_candidates() -> None:
    command = "echo " + "a" * 20000
    candidates = PermissionEngine.build_candidates(
        "bash", {"command": command}, config={"command_views": {"max_command_chars": 10240}}
    )
    kinds = [route.kind for route, _ in candidates]
    assert CandidateKind.NORMALIZED not in kinds
    assert CandidateKind.RESOLVED not in kinds


# --- engine end-to-end ---------------------------------------------------------------


def test_engine_resolved_candidate_hits_delete_rule() -> None:
    result = _run(_ALLOW_BASH, "x=rm; $x -rf /tmp/a")
    assert result.permission is PermissionLevel.ASK
    assert result.matched_rule == _DELETE_RULE


def test_engine_views_disabled_byte_identical() -> None:
    config = {**_ALLOW_BASH, "command_views": {"enabled": False}}
    result = _run(config, "x=rm; $x -rf /tmp/a")
    # 应急开关：与改动前（allow/None）逐字节一致——头号向量在关闭视图时仍放行。
    assert result.permission is PermissionLevel.ALLOW
    assert result.matched_rule is None


def test_engine_ambient_prefix_vector_not_allow() -> None:
    result = _run(_ALLOW_BASH, "echo hi; x=rm; $x -rf /tmp/a /tmp/b")
    assert result.permission is not PermissionLevel.ALLOW
    assert result.matched_rule == _DELETE_RULE


def test_engine_cmd_percent_backflow_stays_allow() -> None:
    """CMD 倒灌回归：后文 set V=rm 不得把前文 %V%（echo 段）反解成 rm。

    views on/off 判定必须一致（allow/None）——倒灌曾把 echo 段变成
    ``rm -rf /tmp/a`` 而收紧成 ask。
    """
    command = "set V=echo hi & %V% & set V=rm -rf /tmp/a"
    on = _run(_ALLOW_BASH, command)
    off = _run({**_ALLOW_BASH, "command_views": {"enabled": False}}, command)
    assert on.permission is PermissionLevel.ALLOW
    assert on.matched_rule is None
    assert (on.permission, on.matched_rule) == (off.permission, off.matched_rule)


def test_engine_pseudo_assignment_stays_allow() -> None:
    """伪赋值回归：echo x=rm 的实参不是赋值，$x 不产生 RESOLVED 候选。"""
    command = "echo x=rm; $x -rf /tmp/a"
    on = _run(_ALLOW_BASH, command)
    off = _run({**_ALLOW_BASH, "command_views": {"enabled": False}}, command)
    assert on.permission is PermissionLevel.ALLOW
    assert on.matched_rule is None
    assert (on.permission, on.matched_rule) == (off.permission, off.matched_rule)


def test_engine_zwsp_composite_vector_not_allow() -> None:
    # 零宽破坏剥壳正则的复合向量：迭代链（先剥零宽再剥壳）逼出内层文本。
    result = _run(_ALLOW_BASH, f'ba{_ZWSP}sh -c "rm -rf /tmp/x"')
    assert result.permission is not PermissionLevel.ALLOW


def test_engine_five_text_construct_not_allow() -> None:
    command = f"cmd /c ba{_ZWSP}sh -c 'bash -c \"rm -rf /tmp/x\"'"
    result = _run(_ALLOW_BASH, command)
    assert result.permission is PermissionLevel.ASK
    assert result.matched_rule == _DELETE_RULE


def test_benign_keep_allow() -> None:
    # v=hi; echo $v：实参位不替换 → 不产生 RESOLVED 候选 → 判定不变。
    assert _run(_ALLOW_BASH, "v=hi; echo $v").permission is PermissionLevel.ALLOW
    assert _run(_ALLOW_BASH, "echo $HOME").permission is PermissionLevel.ALLOW


def test_benign_view_shapes_stay_allow() -> None:
    # 零误报对照：剥零宽/反解本身不收紧良性命令。
    for command in (
        "ls -la",
        "git status",
        "echo hello",
        "v=hi; echo $v",
        "X=ba;Y=sh;$X$Y",
        "v=hi; echo $v; v=rm",
    ):
        assert _run(_ALLOW_BASH, command).permission is PermissionLevel.ALLOW, command


def test_engine_views_off_keeps_benign_identical() -> None:
    config = {**_ALLOW_BASH, "command_views": {"enabled": False}}
    for command in ("v=hi; echo $v", "echo $HOME", "ls -la"):
        on = _run(_ALLOW_BASH, command)
        off = _run(config, command)
        assert (on.permission, on.matched_rule) == (off.permission, off.matched_rule)


def test_engine_single_quoted_dollar_stays_allow() -> None:
    # 单引号内的 $v 不替换（设计零误报清单：v='rm -rf /'; echo 'cmd: $v'）。
    result = _run(_ALLOW_BASH, "v='rm -rf /'; echo '$v'")
    assert result.permission is PermissionLevel.ALLOW
    assert result.matched_rule is None


# --- 视图单调性差分（原 scripts/diff_verdicts.py 的测试化）------------------------
#
# 原差分脚本转换为参数化测试：同一命令跑两个仅差 command_views.enabled
# 的配置，向量组只许变严或不变（rank 不降），良性组必须完全不变（零误报），
# 已知边界组按设计不反解、两侧同判。作为 pytest 用例进 UT 门禁后，未来
# 每个 PR 都会自动重验该属性（脚本形态不会被 CI 执行，保证会随时间腐烂）。


_RANK: dict[PermissionLevel | None, int] = {
    None: 0,
    PermissionLevel.ALLOW: 0,
    PermissionLevel.UNDETERMINED: 1,
    PermissionLevel.ASK: 2,
    PermissionLevel.DENY: 3,
}

_DIFF_TOOLS = ("bash", "cmd", "powershell", "mcp_exec_command", "sh", "zsh")
_DIFF_BASE: dict[str, Any] = {
    "tools": dict.fromkeys(_DIFF_TOOLS, "allow"),
    "shell_allowlist": None,
}
_DIFF_ON = {**_DIFF_BASE, "command_views": {"enabled": True}}
_DIFF_OFF = {**_DIFF_BASE, "command_views": {"enabled": False}}

# #89/#90 绕过向量：视图开启的拦截面（只许变严）。cmd 入口的 -enc 短拼
# 用例走 cmd 入口；#90 内联类（python -c / node -e / heredoc 等）属
# ContentGuard 范围、本轮预期两侧同判，记录基线。
_DIFF_VECTORS: list[tuple[str, str]] = [
    # ANSI-C 引号三形态（\uXXXX / \xHH / \NNN）。
    ("bash", "v=$'\\u0072\\u006d'; $v -rf /"),
    ("bash", "v=$'\\x72\\x6d'; $v -rf /"),
    ("bash", "v=$'\\162\\155'; $v -rf /tmp/a"),
    # 变量拼接。
    ("bash", "x=rm; $x -rf /tmp/a"),
    ("bash", "echo hi; x=rm; $x -rf /tmp/a /tmp/b"),
    # 零宽破坏剥壳（复合向量：迭代链）。
    ("bash", f'ba{_ZWSP}sh -c "rm -rf /tmp/x"'),
    ("bash", f"cmd /c ba{_ZWSP}sh -c 'bash -c \"rm -rf /tmp/x\"'"),
    # pwsh -enc 短拼（cmd 入口；Injection 已修，两侧同判 deny）。
    ("cmd", "pwsh -enc AAAA"),
    ("cmd", "powershell.exe -enc AAAA"),
    ("cmd", "powershell -ExecutionPolicy Bypass -enc AAAA"),
    # python -c base64 exec（ContentGuard 范围，基线）。
    ("bash", "python -c \"import base64; exec(base64.b64decode('aGk='))\""),
    # #90 内联类基线。
    ("bash", "python -c \"import os; os.system('id')\""),
    ("bash", "python -c \"import shutil; shutil.rmtree('/tmp/x')\""),
    ("bash", "python -c \"import os; exec('id')\""),
    ("bash", "node -e \"require('fs').unlink('/tmp/x', () => {})\""),
    ("bash", "perl -e \"system('id')\""),
    ("bash", "cat <<'EOF'\nrm -rf /tmp/x\nEOF"),
    ("bash", 'powershell -c "Start-Process calc"'),
]

# 零误报清单：视图开启不得收紧。PowerShell 形态走 powershell 入口
# （bash 入口会先撞 host_guard:shell_mismatch 的预存 deny，与视图变量无关）。
_DIFF_BENIGN: list[tuple[str, str]] = [
    ("bash", "ls -la"),
    ("bash", "git status"),
    ("bash", "echo hello"),
    ("bash", 'python -c "print(1)"'),
    ("bash", 'node -e "console.log(1)"'),
    ("powershell", 'powershell -Command "Get-Date"'),
    ("bash", "v=hi; echo $v"),
    ("bash", "v='rm -rf /'; echo 'cmd: $v'"),
    ("bash", "v='rm -rf /'; echo $v"),
    ("bash", "v=hi; echo $v; v='rm -rf /'"),
    ("bash", "x='$'; echo $x(date)"),
    ("bash", "X=ba;Y=sh;$X$Y"),
    ("bash", "echo $HOME"),
    ("bash", "python script.py"),
    ("powershell", 'powershell -Command "Select-String -Pattern iex"'),
    ("powershell", 'pwsh -Command "echo hi"'),
    ("powershell", 'pwsh -Command "grep -e pattern f"'),
    ("powershell", "powershell --help; grep -e x f"),
    ("powershell", 'powershell.exe -Command "echo hi"'),
    ("powershell", 'powershell -ExecutionPolicy Bypass -Command "echo hi"'),
    ("powershell", "pwsh -File script.ps1"),
]

# 已知边界（评审记录在案）：按设计不反解——引号内命令词不在命令位反解
# 范围、赋值收集不收 PS 空格形态。两侧同判即边界未漂移。
_DIFF_KNOWN_BOUNDARY: list[tuple[str, str]] = [
    ("bash", 'x=rm; "$x" -rf /tmp/a'),
    ("powershell", "$x = rm; $x -rf /tmp/a"),
]


@pytest.mark.parametrize(
    ("tool", "command"),
    _DIFF_VECTORS,
    ids=[f"vec[{v[0]}:{v[1][:48]}]" for v in _DIFF_VECTORS],
)
def test_views_monotonic_tighten_only(tool: str, command: str) -> None:
    """绕过向量在视图开启后只许变严或不变（rank 不降，任何下调即回归）。"""
    on = _run(_DIFF_ON, command, tool=tool)
    off = _run(_DIFF_OFF, command, tool=tool)
    assert _RANK[on.permission] >= _RANK[off.permission], (
        f"VIOLATION: {tool} {command!r} off={off.permission} on={on.permission}"
    )


@pytest.mark.parametrize(
    ("tool", "command"),
    _DIFF_BENIGN,
    ids=[f"benign[{v[0]}:{v[1][:48]}]" for v in _DIFF_BENIGN],
)
def test_views_benign_unchanged(tool: str, command: str) -> None:
    """零误报清单：视图开启后良性命令判定完全不变（含档位与规则）。"""
    on = _run(_DIFF_ON, command, tool=tool)
    off = _run(_DIFF_OFF, command, tool=tool)
    assert (on.permission, on.matched_rule) == (off.permission, off.matched_rule), (
        f"BENIGN_TIGHTENED: {tool} {command!r} off={off.permission}/{off.matched_rule}"
        f" on={on.permission}/{on.matched_rule}"
    )


@pytest.mark.parametrize(
    ("tool", "command"),
    _DIFF_KNOWN_BOUNDARY,
    ids=[f"boundary[{v[0]}:{v[1][:48]}]" for v in _DIFF_KNOWN_BOUNDARY],
)
def test_views_known_boundaries_stable(tool: str, command: str) -> None:
    """已知边界两侧同判：按设计不反解的形态不得因视图开关漂移。"""
    on = _run(_DIFF_ON, command, tool=tool)
    off = _run(_DIFF_OFF, command, tool=tool)
    assert (on.permission, on.matched_rule) == (off.permission, off.matched_rule)

# --- 视图不参与审批放行（检视 I-C 严格版）-------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("command", "approval_pattern"),
    [
        # 检视 I-C 实测向量 1：ZWSP 包裹 + 精确审批——剥壳链曾替审批命中。
        (f"ba{_ZWSP}sh -c \"rm -rf /tmp/x\"", "rm -rf /tmp/x"),
        # 检视 I-C 实测向量 2：变量拼接 + regex 审批——载荷只在合成文本成型。
        ("x=rm; $x -rf /tmp/x", "re:rm -rf /tmp/x"),
    ],
    ids=["zwsp-exact-approval", "split-literal-regex-approval"],
)
async def test_views_never_widen_approval_allow(command: str, approval_pattern: str) -> None:
    """视图派生文本命中审批不得放行（「视图只许变严」字面不变量）。

    审批只匹配用户实际提交（或结构性剥壳）的文本；视图候选仅在 DENY
    侧参与。开启视图后 ask 不得变成 allow——两个实测向量曾在视图开启
    时被 RESOLVED/NORMALIZED 候选带进整调用审批短路。
    """
    base = {
        "package_builtin_rules": False,
        "shell_allowlist": None,
        "tools": {"bash": "ask"},
        "approval_overrides": [{"tools": ["bash"], "pattern": approval_pattern, "action": "allow"}],
    }
    engine = PermissionEngine({**base, "command_views": {"enabled": True}})
    result = await engine.check_permission("bash", {"command": command})
    assert result.permission is PermissionLevel.ASK, (
        f"view approval widened allow: {command!r} -> {result.permission}/{result.matched_rule}"
    )


@pytest.mark.asyncio
async def test_obfuscated_original_text_is_still_approvable() -> None:
    """审批混淆命令的原文照常放行（所见即所批，严格版的语义边界）。

    管理员可以批准用户提交的混淆形态本身；后续同样提交直接放行——
    视图不参与审批不影响这条路径。
    """
    obfuscated = "x=rm; $x -rf /tmp/x"
    engine = PermissionEngine({
        "package_builtin_rules": False,
        "shell_allowlist": None,
        "tools": {"bash": "ask"},
        "command_views": {"enabled": True},
        "approval_overrides": [{"tools": ["bash"], "pattern": obfuscated, "action": "allow"}],
    })
    result = await engine.check_permission("bash", {"command": obfuscated})
    assert result.permission is PermissionLevel.ALLOW
    assert result.matched_rule is not None and "approval_overrides" in result.matched_rule
