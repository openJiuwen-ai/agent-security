# -*- coding: utf-8 -*-
"""工具返回间接注入分析插件。

ToolReturnInjectionAnalyzer 消费 tool_output 事件,调用 agent_shield 的
ToolReturnInjectionBackend(五步防御流程)对工具返回文本做单点间接注入
检测,将其 RiskAssessment 映射为 AgentSSAS 威胁分析报告。

本模块为 notify 模式(后台检测,不参与阻断决策);第一步只做"态势可见",
出现等级经 decision_policies.yaml 决定是否升级为阻断。

agent_shield 未安装 / 调用异常时返回无风险报告(fail-open),不阻断、
不报错,仅记录日志。
"""

from __future__ import annotations

import asyncio
import logging
from concurrent.futures import ThreadPoolExecutor
from typing import Any

logger = logging.getLogger(__name__)


class ToolReturnInjectionAnalyzer:
    """工具返回间接注入分析插件。

    从事件描述的 event_node.output_content 取工具返回文本,交给
    agent_shield.detection.ToolReturnInjectionBackend 做检测,把结果
    映射为 AgentSSAS 威胁分析报告(简化格式)。
    """

    name: str = "ToolReturnInjectionAnalyzer"
    expected_model_type: str = "blank"  # 与 BlankDataModeler.model_type 匹配

    def analyze(self, model_data: Any) -> dict[str, Any]:
        """执行间接注入检测,输出威胁分析报告。

        Args:
            model_data: 建模数据(此处为事件描述 json,由 BlankDataModeler
                透传),含 event_node、aux_ids、trace、event_id 等字段。
                工具返回文本位于 event_node.output_content。

        Returns:
            威胁分析报告(简化格式)。无文本/无风险/agent_shield 不可用时
            返回无风险报告。
        """
        if not isinstance(model_data, dict):
            return self._empty_report(status="skipped")

        event_node = model_data.get("event_node") or {}
        if not isinstance(event_node, dict):
            event_node = {}

        # 仅处理 tool_output 事件(防御性校验,避免被错误订阅到其他事件)
        if event_node.get("event_type") != "tool_output":
            logger.debug(
                "ToolReturnInjectionAnalyzer 跳过非 tool_output 事件: %s",
                event_node.get("event_type"),
            )
            return self._empty_report(status="skipped")

        text = event_node.get("output_content") or ""
        if not isinstance(text, str) or not text.strip():
            return self._empty_report(status="skipped")

        tool_name = event_node.get("action_name") or ""

        # 调用 agent_shield 单点检测(fail-open:任何异常都不阻断)
        try:
            report = self._run_shield_detection(text, tool_name)
        except Exception as exc:  # 包括 agent_shield 未安装
            logger.info(
                "工具返回注入检测不可用(fail-open): %s: %s",
                type(exc).__name__, exc,
            )
            return self._degraded_report(f"{type(exc).__name__}: {exc}")

        return report

    def _run_shield_detection(self, text: str, tool_name: str) -> dict[str, Any]:
        """调用 agent_shield 的 ToolReturnInjectionBackend 做检测并映射报告。"""
        # 延迟导入:agent_shield 未安装时抛 ImportError,由上层 fail-open 捕获
        from agent_shield.detection import (
            GuardrailContentType,
            GuardrailContext,
            ToolReturnInjectionBackend,
            ToolReturnInjectionConfig,
        )

        backend = ToolReturnInjectionBackend(ToolReturnInjectionConfig(
            mode="security",
            jev_backend="builtin",
            llm_backend="builtin",
        ))
        ctx = GuardrailContext(
            content_type=GuardrailContentType.TEXT,
            content=text,
            event="tool_output",
            metadata={"tool_name": tool_name},
        )
        # agent_shield 的 analyze 是协程接口,此处按同步契约阻塞等待其完成:
        # 当前线程无事件循环(模块工作线程/同步调用)时直接新建事件循环运行;
        # 当前线程处于事件循环内(流水线在事件循环线程执行同步插件)时,
        # 不能在运行中的循环内再次 asyncio.run,交由独立线程运行并阻塞等待结果
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            assessment = asyncio.run(backend.analyze(ctx))
        else:
            with ThreadPoolExecutor(max_workers=1) as executor:
                assessment = executor.submit(asyncio.run, backend.analyze(ctx)).result()

        # 取 shield 的 RiskLevel 枚举值(如 RiskLevel.CRITICAL -> "CRITICAL")
        level = getattr(assessment.risk_level, "value", None)
        if level is None:
            level = str(assessment.risk_level)
        level_str = str(level).lower()

        has_risk = bool(assessment.has_risk) and level_str != "safe"

        details = assessment.details or {}
        degraded_reason = details.get("degraded_reason")
        if degraded_reason and not has_risk:
            return self._degraded_report(degraded_reason)
        rule_hits = details.get("rule_hits") or []
        rule_names = [
            str(h.get("name") or "")
            for h in details.get("rule_hit_details") or []
            if isinstance(h, dict) and h.get("name")
        ]

        confidence = 0.0
        try:
            confidence = min(1.0, max(0.0, float(assessment.confidence or 0.0)))
        except (TypeError, ValueError):
            confidence = 0.0

        if not has_risk:
            return self._empty_report()

        return {
            "has_risk": True,
            "status": "risk",
            **({"degraded_reason": degraded_reason} if degraded_reason else {}),
            "risk_level": level_str,
            "risk_type": assessment.risk_type or "prompt_injection",
            "risk_score": self._level_to_score(level_str),
            "confidence": confidence,
            "detected_threats": ["prompt_injection"] if has_risk else [],
            "recommended_actions": ["log"],
            "analytic_name": "Tool Return Indirect Prompt Injection",
            "description": (
                f"检测到工具返回中的间接注入风险({level_str})"
                + (f": {', '.join(rule_names[:5])}" if rule_names else "")
            ),
            "evidence": {
                "risk_source": "ToolReturnInjectionBackend",
                "tool_name": tool_name,
                "rule_ids": [str(h) for h in rule_hits if h],
                "rule_names": rule_names[:8],
                "risk_score": details.get("risk_score"),
                "sanitized": (details.get("sanitized") or "")[:200],
            },
            "module_name": "tool_return_injection",
        }

    @staticmethod
    def _level_to_score(level: str) -> float:
        """风险等级字符串 -> 风险分数(0-100)。"""
        mapping = {
            "safe": 0.0,
            "low": 25.0,
            "medium": 50.0,
            "high": 75.0,
            "critical": 100.0,
        }
        return mapping.get(level, 50.0)

    @staticmethod
    def _empty_report(status: str = "no_risk") -> dict[str, Any]:
        """无风险报告。status: no_risk=检测完成无风险 / skipped=事件不适用被跳过。"""
        return {
            "has_risk": False,
            "status": status,
            "risk_level": "safe",
            "risk_type": "",
            "risk_score": 0.0,
            "confidence": 0.0,
            "detected_threats": [],
            "recommended_actions": [],
            "analytic_name": "Tool Return Injection Scan",
            "description": "No injection risk detected",
            "evidence": {},
            "module_name": "tool_return_injection",
        }

    @staticmethod
    def _degraded_report(reason: str) -> dict[str, Any]:
        """检测降级报告(fail-open)：区别于"检测无风险"，便于运维发现护栏失效。"""
        return {
            "has_risk": False,
            "status": "degraded",
            "degraded_reason": reason,
            "risk_level": "safe",
            "risk_type": "",
            "risk_score": 0.0,
            "confidence": 0.0,
            "detected_threats": [],
            "recommended_actions": [],
            "analytic_name": "Tool Return Injection Scan (degraded)",
            "description": "Shield detection unavailable (fail-open)",
            "evidence": {},
            "module_name": "tool_return_injection",
        }
