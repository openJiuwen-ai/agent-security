# ToolReturnInjection 检测模块说明

## 1. 模块定位

`tool_return_injection` 是 AgentSSAS 内置的**工具返回间接提示词注入（Indirect
Prompt Injection, IPI）**检测模块。它订阅 `tool_output` 事件，把工具返回报文交给
`agent_shield.detection.ToolReturnInjectionBackend`（间接注入防御**五步流**）
检测，将风险报告写入模块结果库、OCSF 威胁日志与告警表。

运行形态：`notify` 模式——后台异步检测，不参与运行时阻断；命中风险时产出
`has_risk=true` 报告并落盘，供态势感知与审计使用。模块在 `module.yaml` 中声明
`detection_execution: worker_thread`：分析器需同步阻塞等待 `agent_shield` SDK 的协程结果，
因此建模与分析在该模块独占的工作线程（`ssas-analysis-tool_return_injection`）上执行，
不占用宿主事件循环；同一会话内按顺序分析，待处理数达到 `notify_max_pending`
（默认 256）时跳过本次分析并记录 warning。模块默认**禁用**（`module.yaml`
`enabled: false`），使用方需在 `config.yaml` 中通过
`ssas.modules.tool_return_injection.enabled: true` 显式开启。

## 2. 目录结构

```text
tool_return_injection/
├── README.md                          # 本说明文档
├── module.yaml                        # 模块声明（enabled:false 默认关闭；analytic_type_id=1 → OCSF "Rule"）
├── __init__.py                        # 插件导出
└── tool_return_injection_analyzer.py  # 威胁分析插件（惰性调用 agent_shield 后端）
```

## 3. 运行链路

```
tool_output 事件（event_node.output_content = 工具返回文本）
  → ToolReturnInjectionAnalyzer.analyze(event_desc)
  → agent_shield.detection.ToolReturnInjectionBackend（五步防御流）
      ① L0 混淆去除（NFKC 归一 / 零宽剥离 / Base64·hex 解码 / 载体识别）
      ② 三层检测（L1 规则引擎 110 条 + JEV 模型判别 + LLM 语义复核）
      ④ noisy-or 融合裁决（block≥0.50 / review≥0.42，硬拦截单规则 w≥0.65）
      ⑤ 处置净化（LOW 原文 / MEDIUM 抽取保事实 / HIGH 摘要 / CRITICAL 阻断，
         统一 <untrusted_tool_output> 边界封装）
  → 风险报告（has_risk / risk_level / rule_ids / rule_names / sanitized …）
  → 模块 result.db + OCSF 威胁日志 + alerts
```

`agent_preprocessor` 已把 `payload.content.tool_result` 抽取为
`event_node.output_content`，分析器直接从事件描述读取，无需额外适配。

## 4. 报告口径

| 字段 | 说明 |
|---|---|
| `risk_type` | 固定为 `prompt_injection` |
| `status` | `risk`（命中）/ `no_risk`（检测完成无风险）/ `skipped`（事件不适用）/ `degraded`（检测未完成·fail-open，附 `degraded_reason`） |
| `risk_level` | 五步流四级裁决：safe / low / medium / high / critical |
| `risk_score` | 等级映射：0 / 25 / 50 / 75 / 100 |
| `confidence` | 命中时取后端 `details.risk_score`（0~1），无风险为 0 |
| `evidence.risk_source` | 固定为 `ToolReturnInjectionBackend` |
| `evidence.rule_ids` / `rule_names` | 命中的 L1 规则（如 TI005「数据外泄指令」、TI029「诱导外发到指定地址」） |
| `evidence.sanitized` | 净化后回注文本（截断 300 字符） |

`analytic_type_id: 1` 在 OCSF 报告中映射为 `analytic.type = "Rule"`（发现者为
L1 规则引擎 110 条 + JEV/LLM 辅助的内容检测）。

## 5. 依赖与 fail-open

- 依赖 `agent_shield`（**惰性导入**，仅在收到事件时加载）：导入成功走 SDK 五步流。
- `agent_shield` 不可用（未安装 / 导入失败）时 **fail-open**：记录告警、按无风险
  放行，绝不阻断运行时；此时报告 `status=degraded` 并附 `degraded_reason`，与
  `status=no_risk`（检测完成无风险）可区分，便于运维发现护栏失效。
- 默认离线：`jev_backend` / `llm_backend` 均为 `builtin`，读取 `agent_shield` 包内
  `detection/tool_return_injection/models/` 下的 `jev.json`、`policy.json`，零网络；
  远端模型可经 `ToolReturnInjectionConfig.overrides` 覆盖。
- 内置资源加载失败时，该层不参与融合，下一次需要该层时重新加载。未命中风险时
  返回 `status=degraded`，其他层已命中风险时保留 `status=risk`。两者均在
  `degraded_reason` 中记录失败的文件名和异常类型。按策略跳过模型不算降级。

## 6. 测试

`agent_ssas/tests/agent_ssas/core/detection_modules/test_tool_return_injection.py`
覆盖：注入载荷命中（critical / 规则命中）、良性报文零误报、非 `tool_output` 事件
跳过、非 dict 输入兜底、模块发现与 `tool_output` 订阅。
