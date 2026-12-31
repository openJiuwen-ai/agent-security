# Agent Shield

agent-shield（分发名 `agent-shield`，导入名 `agent_shield`）是进程内的安全判定 SDK。它不负责资源隔离，也不调用大模型，而是回答三个问题：

- 这次工具调用能不能放行？
- 这次系统调用要不要拦？
- 这段进入模型或工具结果的内容有没有风险？

前两个问题给出确定性的 allow / ask / deny，第三个问题给出概率性风险信号。动作判定还可能返回 `undetermined`：它表示这一部分没有命中任何规则，不能直接当成 allow，需要宿主用 `unmatched` 配置决定改写成 allow、ask 还是 deny。

---

## 1. 它解决什么问题

Agent 的工具调用通常长这样：工具名是 `shell`，参数里有 `command`；或者工具名是 `write_file`，参数里有路径和内容。不同框架、不同工具的参数格式各不相同，如果每个工具自己判断安全，规则会散落各处，结果也难以解释。

agent-shield 把这些调用统一成事件，再做一次集中裁决：

```text
工具调用 / 系统调用
        │
        ▼
  规范化为事件与 effect
        │
        ▼
  四层规则匹配（内置 / 三方 / 用户 / grant）
        │
        ▼
  十级优先级聚合
        │
        ▼
  allow / ask / deny
        │
        └── ask → 宿主打开审批窗口
```

比如 `git push --force` 会命中强制推送规则，返回 `ask`；`rm -rf ~` 会命中工作区外强制删除规则，同样返回 `ask`。真正返回 `deny` 的是写入受保护文件、裸盘写入等 critical 行为。裁决结果里会带上胜出规则和用户可见说明，宿主可以直接展示或审计。

## 2. 三种接入方式

| 接入方式 | 入口 | 适合什么场景 | 产出 |
| --- | --- | --- | --- |
| 工具调用判定 | `agent_shield.tool_permission.get_permission_manager()` | 已有工具调用链，只想在执行前拿一个决定 | `PermissionResult`，含 `permission`、`matched_rule`、`reason` |
| 行为策略引擎 | `agent_shield.policy_engine.evaluate()`、`Decide`、`agent-pdp serve` | 需要四层规则、任务绑定、审批结算或独立回环服务 | `agent-decision/v1` 决定信封 |
| Windows 原生防护 | `agent_shield.intercepts.native_call.wrap()` 或 `agent_shield.intercepts.native_call.dll_guard.RuntimeGuardManager` | 需要拦截文件、进程、网络等系统调用 | 放行或拒绝本次 API 调用 |

三种方式可以单独使用，也可以组合。比如用 `tool_permission` 做工具调用判定，再用 DLL 防护挡住工具启动后的子进程访问。

## 3. 能力分层

| 目录 | 作用 |
| --- | --- |
| `policy_engine/` | 行为策略决策点（PDP）：四层规则、十级优先级、`Decide` 结算、回环 HTTP 服务与 `agent-pdp` CLI |
| `intercepts/tool_call/` | 把一次工具调用编成 `agent-event/v1` 事件，交给 PDP |
| `intercepts/native_call/` | 把一条原生系统调用记录编成事件；包含进程守卫与 DLL 防护的接入 |
| `intercepts/tool_output/` | 把工具结果文本交给内容检测 |
| `tool_permission/` | 既有动作决策组件：命令、路径、网络、宿主与删除防护，以及运行时授权 |
| `detection/` | 内容检测引擎，输出提示词注入等概率性软信号 |
| `foundation/agent-security-dll/native/windows/` | `process_guard.exe` 与 x64 / x86 Hook DLL 的 C/C++ 实现 |
| `foundation/agent-security-dll/native/windows/guard/` | `agent_security_guard.dll` 的用户态防护实现 |

`policy_engine/` 与 `tool_permission/` 同包名空间、分开演进：前者管「一次事件该不该放行」，后者管「工具调用和本机访问的具体规则」。

## 4. 一次判定经过哪些步骤

以工具调用为例：

1. **规范化**。适配器从工具名和参数里取出命令、路径、网络端点和操作类型，拆成一个或多个 effect。命令只做解析，不执行。
2. **规则匹配**。内置规则、三方规则、用户规则和 grant 同时参与匹配。内置规则是安全底线，不可删除；三方规则经规则集接口注册；用户规则和 grant 由宿主传入。
3. **优先级聚合**。每一部分取优先级最高的命中，再按 deny > ask > undetermined > allow 聚合。deny 永远不会被 allow 翻转，内置 ask 和三方 ask 也不会被宽匹配的用户 allow 压过。没有命中任何规则的部分是 `undetermined`，由宿主的 `unmatched` 配置改写；默认 `none` 表示保持未决定。
4. **生成结果**。结果是 `ask` 时，引擎会为可沉淀的部分生成建议 grant；宿主可以打开审批窗口，决定放行这一次或拒绝。
5. **留下记录**。注册表、审计文件或调用方日志会记录胜出规则、动作和事件 id，方便追溯。

**转发类 meta-tool 展开**。若工具调用本身携带另一个工具调用（如 jiuwenswarm 的
`invoke_tool(tool_name, arguments)`），外层参数对组件是不透明信封——外层工具名
通常不在 `tools` 配置里、走 `defaults` 放行，内层命令携带完整载荷穿透。宿主经
`agent_shield.tool_permission.register_meta_tool(name, extractor)` 注册转发契约
（extractor 从外层参数取内层 `(tool_name, tool_args)`，形状不符返回 None），
`check_permission` 即对注册过的转发器：先按外层原样判定，再对内层递归判定
（深度封顶 2），两层合并取最严、同级平手保留内层 matched_rule。直接调用的
审批记忆（`approval_overrides`）对内层同样生效，转发与直接两条路径判定一致。
`evaluate_global_policy_directly` 与 `check_permission` 同一判定序（仅差
`enabled` 短路），对注册转发器同样展开——其返回值可直接用于宿主决策，若仅评
外层会重新漏开一条外层 `defaults` 放行的同型旁路。
未注册任何转发器的进程行为不变。配套用例见
`agent_shield/tests/tool_permission/test_permission_meta_tools.py`。

**注入检测的跨方言规则表**。Injection 组件按路由方言选规则表：PowerShell 方言
查 PS 表（iex / `-EncodedCommand` / `&` 调用符 / `ScriptBlock::Create`），POSIX
方言查 bash 表（反引号 / `$()` / `<()`）。但方言声明不改变命令文本的语义——
bash 入口收到的 PowerShell 载荷，在 Windows 上会被执行侧按语法嗅探改道
powershell.exe 执行，`powershell.exe -EncodedCommand …` 本身也是合法 bash 行
（jiuwenswarm#6957 的复现路径）；通用入口（`mcp_exec_command`）的 `shell_type`
来自模型参数、可谎报方言。因此 POSIX/UNKNOWN 方言在 bash 表之上加一层
**命令位锚定**的 PS 规则（行首 / `;` / `|` / `&` 之后），CMD 方言也套这层：
非 PowerShell 方言的命令里，PS 构造出现在命令位才是"将要执行的东西"，出现
在参数位只是普通字符串（`grep iex .`、`git commit -m "…iex…"`），不整词硬拦；
这与 UNKNOWN 方言也套 POSIX 规则的既有 fail-closed 取向一致。PowerShell 方言
自身保持整词松匹配——PS 代码的命令出现在管道、脚本块等多种位置，命令位锚定
过严。已知边界：嵌套解释器引号内的载荷（`powershell -Command "iex …"`）不经
这层，由结构组件的解释器 sink 与内置规则（ask 级）兜底。配套用例见
`agent_shield/tests/tool_permission/toolguard/test_injection_cross_dialect.py`。

## 5. Windows 原生防护

Windows 上提供两套方案，接入方式不同：

| 方案 | 入口 | 形态 | 适用场景 |
| --- | --- | --- | --- |
| 进程守卫 | `agent_shield.intercepts.native_call.wrap()` | 独立 `process_guard.exe` + Hook DLL，JSON `native-record/v1` 管道 | 既有 `Decide` / `wrap` 接入，需要 x86 WOW64 子进程与回收站删除 |
| DLL 防护 | `agent_shield.intercepts.native_call.dll_guard.RuntimeGuardManager` | 宿主进程内管理会话，导入表注入 `agent_security_guard.dll`，二进制帧 IPC | 异步工具链，需要在运行中发起审批、复用授权、管理前后台进程树 |

DLL 防护的典型生命周期：

1. 每个会话创建一个 `RuntimeGuardManager`，必须提供 `session_id`、`engine` 与 `dll`（通常 `dll=locate_guard_dll()`）；策略可能产生 ask 时还要提供 `emit`。
2. 每次工具调用进入 `async with manager.tool_execution(...)`，在上下文内用 `create_process()` 启动进程。
3. 首次启动时创建 Job Object、命名管道并注入 DLL；文件、进程、网络与 DNS 访问在执行前询问宿主策略。
4. 命中 ask 时通过 `emit` 交付审批事件，宿主调用 `manager.approvals.resolve(...)` 交回决定；批准可只在本次执行生效，也可持久化。
5. 前台进程结束后，仍在 Job 内的子进程转为后台任务，由 manager 继续跟踪。

DLL 防护运行在 Windows x64 宿主上，支持 x64 和 WOW64 根进程及子进程。两套防护的二进制都来自 `agent-security-dll` 包，调用 `agent_security_dll.binary_directory()` 可定位二进制目录：DLL 防护使用其中的 `agent_security_guard.dll`，进程守卫使用 `process_guard.exe` 与 `x64/agent_security_guard.dll` / `x86/agent_security_guard.dll`。聚合包 `openjiuwen-security` 已把该二进制包（`agent_security_dll` 模块及其 `bin/` 二进制）随 wheel 内置，装聚合包即得，无需单独安装。

## 6. 最小使用示例

```python
import asyncio

from agent_shield.tool_permission import get_permission_manager


async def main():
    manager = get_permission_manager()
    result = await manager.check_permission(
        tool_name="shell",
        tool_args={"command": "git push --force"},
    )
    print(result.permission)   # allow / ask / deny / undetermined
    print(result.matched_rule)
    print(result.reason)


asyncio.run(main())
```

`high_risk_command` 默认关闭。开启后会检查内置的账号与提权操作：执行 `useradd`、`passwd`、`net user` 等命令，以及写入 `/etc/passwd`、`/etc/shadow`、`/etc/sudoers`、`/etc/gshadow`。命中后返回询问。宿主仍可通过 `high_risk_command.patterns` 追加规则。查看或备份这些文件不会命中。

默认配置会加载内置的命令、路径、网络和删除防护，但不包含宿主自己的用户规则和 grant。不调用 `update_config` 时，审批沉淀和用户自定义规则不会生效；如果某个部分没有命中内置规则，结果可能是 `undetermined`，需要宿主自己决定怎么处理。生产接入时，宿主应先用 `manager.update_config(config, key="session-1")` 注册自己的策略，再在调用时传入同一个 `key`；需要与进程级单例隔离的测试实例用 `new_permission_manager()`。`PermissionEngine` 位于 `agent_shield.tool_permission.engine`，属于内部实现，不要直接构造。

在真实工具循环里，通常这样接入：

```python
from agent_shield.tool_permission import PermissionLevel

async def run_tool_call(name, args, manager, ask_user, execute_tool):
    result = await manager.check_permission(name, args, key="session-1")

    if result.permission == PermissionLevel.DENY:
        return "blocked"
    if result.permission == PermissionLevel.ASK and not await ask_user(result):
        return "denied"
    if result.permission == PermissionLevel.UNDETERMINED:
        return "needs-host-decision"

    return await execute_tool(name, args)
```

## 7. 安装与测试

```bash
cd agent_shield
pip install -e ".[dev]"
pytest
```

tree-sitter 及其 bash / pwsh / batch 语法包是必需依赖，命令结构分析不再退回字符级扫描。需要使用 DLL 防护时再安装：

```bash
pip install -e ".[dll-guard]"
pip install agent-security-dll
# 源码检出也可从本地安装：
# pip install agent-security-dll==0.2.0 --find-links ../foundation/agent-security-dll/build/wheels
```

以上按 `agent-shield` 成员单独安装的场景。用聚合包 `openjiuwen-security` 时二进制已内置，装完 `[dll-guard]` extra 即可。

## 8. 继续阅读

| 想了解 | 文档 |
| --- | --- |
| 规则模型、优先级、协议与测试 | [agent_shield-design.md](../../../agent_shield/docs/agent_shield-design.md) |
| DLL 防护的构建与验证 | `foundation/agent-security-dll/README.md` |
| 组件职责与配置项 | 同目录 [Agent Shield 组件与配置参考](Agent%20Shield组件与配置参考.html) |
