# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""流水线模块单元测试。

验证 _aggregate_reports 聚合策略、空报告列表返回无风险、
多报告聚合取最高风险等级、run 方法端到端(用 mock module_manager)、
检测分析下放工作线程(detection_execution=worker_thread / auth 始终下放)、
max_pending 上限(notify / auth 各自计数共用上限)与 auth 超时控制。
"""

from __future__ import annotations

import asyncio
import dataclasses
import logging
import threading
import time
from collections.abc import Callable
from unittest.mock import AsyncMock, MagicMock

import pytest

from agent_ssas.core.framework.analysis_pipeline.pipeline import ThreatAnalysisPipeline
from agent_ssas.core.framework.config.settings import AgentSSASConfig
from agent_ssas.core.framework.core_types.assessment import RiskAssessment, RiskLevel
from agent_ssas.core.framework.core_types.event import EventNode, Trace, UnifiedEvent


def _make_unified_event(
    event_type: str = "tool_input", session_id: str = "s1", event_id: str = "e1"
) -> UnifiedEvent:
    """构造测试用 UnifiedEvent,可指定事件类型、会话 ID 与事件 ID。"""
    node = EventNode(
        node_id="n1",
        node_type="tool_call",
        parent_node_id="",
        next_node_id="",
        session_id=session_id,
        interaction_seq=0,
        agent_id="a1",
        event_type=event_type,
        event_class="lifecycle",
        timestamp=1715000000.0,
    )
    trace = Trace(trace_id="t1")
    return UnifiedEvent(event_node=node, trace=trace, event_id=event_id)


def _make_safe_report() -> dict:
    """构造无风险报告(worker_thread 用例中 analyze 插件的返回值)。"""
    return {"has_risk": False, "risk_level": "safe", "risk_type": "none", "module_name": "m"}


async def _record_loop_gaps(stop: asyncio.Event, gaps: list[float]) -> None:
    """循环 sleep 10ms 并记录间隔,用于检测事件循环是否被阻塞。"""
    last = time.perf_counter()
    while not stop.is_set():
        await asyncio.sleep(0.01)
        now = time.perf_counter()
        gaps.append(now - last)
        last = now


async def _wait_threading_event(event: threading.Event, timeout: float = 5.0) -> None:
    """非阻塞轮询等待 threading.Event 置位(即工作线程已进入分析)。"""
    deadline = time.perf_counter() + timeout
    while not event.is_set():
        if time.perf_counter() > deadline:
            pytest.fail("等待工作线程开始分析超时")
        await asyncio.sleep(0.01)


class TestAggregateReports:
    """_aggregate_reports 聚合策略。"""

    @staticmethod
    def _make_pipeline(ssas_config: AgentSSASConfig) -> ThreatAnalysisPipeline:
        """构造 ThreatAnalysisPipeline,module_manager 用 mock。"""
        mock_mm = MagicMock()
        return ThreatAnalysisPipeline(ssas_config, mock_mm)

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level0
    def test_empty_reports_returns_safe(ssas_config: AgentSSASConfig) -> None:
        """验证空报告列表返回无风险 RiskAssessment。"""
        pipeline = TestAggregateReports._make_pipeline(ssas_config)
        result = pipeline._aggregate_reports([])  # pylint: disable=protected-access
        assert result.has_risk is False
        assert result.risk_level == RiskLevel.SAFE

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level0
    def test_aggregate_takes_highest_risk_level(
        ssas_config: AgentSSASConfig,
    ) -> None:
        """验证多报告聚合取最高风险等级。"""
        pipeline = TestAggregateReports._make_pipeline(ssas_config)
        reports = [
            {
                "has_risk": False,
                "risk_level": "safe",
                "risk_type": "",
                "risk_score": 0.0,
                "confidence": 1.0,
                "detected_threats": [],
                "evidence": {},
                "module_name": "module_a",
            },
            {
                "has_risk": True,
                "risk_level": "high",
                "risk_type": "tool_misuse",
                "risk_score": 75.0,
                "confidence": 0.9,
                "detected_threats": ["tool_misuse"],
                "evidence": {"reason": "denied"},
                "module_name": "module_b",
            },
        ]
        result = pipeline._aggregate_reports(reports)  # pylint: disable=protected-access
        assert result.has_risk is True
        assert result.risk_level == RiskLevel.HIGH
        assert result.risk_type == "tool_misuse"
        assert result.risk_score == 75.0
        assert result.confidence == 0.9
        assert "tool_misuse" in result.detected_threats

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    def test_aggregate_merges_detected_threats(
        ssas_config: AgentSSASConfig,
    ) -> None:
        """验证 detected_threats 去重保序合并。"""
        pipeline = TestAggregateReports._make_pipeline(ssas_config)
        reports = [
            {
                "has_risk": True,
                "risk_level": "medium",
                "risk_type": "type_a",
                "detected_threats": ["threat_a", "threat_b"],
                "evidence": {},
                "module_name": "m1",
            },
            {
                "has_risk": True,
                "risk_level": "high",
                "risk_type": "type_b",
                "detected_threats": ["threat_b", "threat_c"],
                "evidence": {},
                "module_name": "m2",
            },
        ]
        result = pipeline._aggregate_reports(reports)  # pylint: disable=protected-access
        assert result.detected_threats == ["threat_a", "threat_b", "threat_c"]

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    def test_aggregate_merges_recommended_actions(
        ssas_config: AgentSSASConfig,
    ) -> None:
        """验证 recommended_actions 去重合并,空时默认 ["log"]。"""
        pipeline = TestAggregateReports._make_pipeline(ssas_config)
        # 空列表 -> 默认 ["log"]
        result = pipeline._aggregate_reports(  # pylint: disable=protected-access
            [
                {
                    "has_risk": False,
                    "risk_level": "safe",
                    "detected_threats": [],
                    "evidence": {},
                    "module_name": "m1",
                }
            ]
        )
        assert result.recommended_actions == ["log"]

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    def test_aggregate_unknown_risk_level_falls_back_safe(
        ssas_config: AgentSSASConfig,
    ) -> None:
        """验证未知风险等级字符串回退为 SAFE。"""
        pipeline = TestAggregateReports._make_pipeline(ssas_config)
        reports = [
            {
                "has_risk": False,
                "risk_level": "unknown_level",
                "detected_threats": [],
                "evidence": {},
                "module_name": "m1",
            }
        ]
        result = pipeline._aggregate_reports(reports)  # pylint: disable=protected-access
        assert result.risk_level == RiskLevel.SAFE


class TestPipelineRun:
    """run 方法端到端(mock module_manager)。"""

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level0
    async def test_run_no_subscribers_returns_safe(
        ssas_config: AgentSSASConfig,
    ) -> None:
        """验证无订阅模块时直接返回无风险结果。"""
        mock_mm = MagicMock()
        mock_mm.get_subscribers_with_mode = MagicMock(return_value=[])
        pipeline = ThreatAnalysisPipeline(ssas_config, mock_mm)
        unified = _make_unified_event()
        result = await pipeline.run(unified)
        assert result.has_risk is False
        assert result.risk_level == RiskLevel.SAFE

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level0
    async def test_run_with_auth_subscriber_returns_report(
        ssas_config: AgentSSASConfig,
    ) -> None:
        """验证 auth 模式订阅者时同步等待结果并返回聚合结果。"""
        mock_mm = MagicMock()
        mock_mm.get_subscribers_with_mode = MagicMock(
            return_value=[("test_module", "auth")]
        )
        # mock DetectionModule:modeler 和 analyzer
        mock_module = MagicMock()
        mock_module.modeler.build_model = MagicMock(
            return_value={"event_type": "tool_input"}
        )
        mock_module.analyzer.analyze = MagicMock(
            return_value={
                "has_risk": False,
                "risk_level": "safe",
                "risk_type": "",
                "risk_score": 0.0,
                "confidence": 1.0,
                "detected_threats": [],
                "evidence": {},
                "module_name": "test_module",
            }
        )
        mock_mm.get_module = MagicMock(return_value=mock_module)
        mock_mm.get_storage = MagicMock(return_value=None)
        pipeline = ThreatAnalysisPipeline(ssas_config, mock_mm)
        unified = _make_unified_event()
        result = await pipeline.run(unified)
        assert isinstance(result, RiskAssessment)
        assert result.has_risk is False

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level0
    async def test_run_all_notify_returns_safe(
        ssas_config: AgentSSASConfig,
    ) -> None:
        """验证全 notify 模式订阅者时返回无风险结果(检测后台异步进行)。"""
        mock_mm = MagicMock()
        mock_mm.get_subscribers_with_mode = MagicMock(
            return_value=[("test_module", "notify")]
        )
        mock_module = MagicMock()
        mock_module.modeler.build_model = MagicMock(
            return_value={"event_type": "tool_input"}
        )
        mock_module.analyzer.analyze = MagicMock(
            return_value={
                "has_risk": False,
                "risk_level": "safe",
                "module_name": "test_module",
            }
        )
        mock_mm.get_module = MagicMock(return_value=mock_module)
        mock_mm.get_storage = MagicMock(return_value=None)
        pipeline = ThreatAnalysisPipeline(ssas_config, mock_mm)
        unified = _make_unified_event()
        result = await pipeline.run(unified)
        # 全 notify 返回无风险
        assert result.has_risk is False
        assert result.risk_level == RiskLevel.SAFE

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    async def test_run_modeler_failure_skips_module(
        ssas_config: AgentSSASConfig,
    ) -> None:
        """验证建模失败时跳过该模块,不影响聚合。"""
        mock_mm = MagicMock()
        mock_mm.get_subscribers_with_mode = MagicMock(
            return_value=[("bad_module", "auth")]
        )
        mock_module = MagicMock()
        mock_module.modeler.build_model = MagicMock(
            side_effect=RuntimeError("modeler failed")
        )
        mock_mm.get_module = MagicMock(return_value=mock_module)
        mock_mm.get_storage = MagicMock(return_value=None)
        pipeline = ThreatAnalysisPipeline(ssas_config, mock_mm)
        unified = _make_unified_event()
        result = await pipeline.run(unified)
        # 建模失败 -> 无报告 -> 无风险
        assert result.has_risk is False
        assert result.risk_level == RiskLevel.SAFE

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    async def test_run_analyzer_failure_skips_module(
        ssas_config: AgentSSASConfig,
    ) -> None:
        """验证分析失败时跳过该模块。"""
        mock_mm = MagicMock()
        mock_mm.get_subscribers_with_mode = MagicMock(
            return_value=[("bad_module", "auth")]
        )
        mock_module = MagicMock()
        mock_module.modeler.build_model = MagicMock(return_value={})
        mock_module.analyzer.analyze = MagicMock(
            side_effect=RuntimeError("analyzer failed")
        )
        mock_mm.get_module = MagicMock(return_value=mock_module)
        mock_mm.get_storage = MagicMock(return_value=None)
        pipeline = ThreatAnalysisPipeline(ssas_config, mock_mm)
        unified = _make_unified_event()
        result = await pipeline.run(unified)
        assert result.has_risk is False

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level0
    @pytest.mark.parametrize(
        ("has_risk", "expected_emit_count"),
        [(False, 0), (True, 1)],
    )
    async def test_report_only_risks_controls_storage_and_presentation(
        ssas_config: AgentSSASConfig,
        has_risk: bool,
        expected_emit_count: int,
    ) -> None:
        """验证仅风险上报模块不持久化、不呈现无风险报告。"""
        mock_mm = MagicMock()
        mock_module = MagicMock()
        mock_module.config = {
            "analytic_type_id": 2,
            "report_only_risks": True,
        }
        mock_module.modeler.build_model = MagicMock(
            return_value={"event_type": "tool_input"}
        )
        mock_module.analyzer.analyze = MagicMock(
            return_value={
                "has_risk": has_risk,
                "risk_level": "high" if has_risk else "safe",
                "risk_score": 80.0 if has_risk else 0.0,
                "module_name": "agent_moss",
            }
        )
        mock_storage = MagicMock()
        mock_storage.result_store.record_event = AsyncMock()
        mock_mm.get_module = MagicMock(return_value=mock_module)
        mock_mm.get_storage = MagicMock(return_value=mock_storage)

        pipeline = ThreatAnalysisPipeline(ssas_config, mock_mm)
        pipeline._presentation.render = AsyncMock()  # pylint: disable=protected-access
        report = await pipeline._run_module_pipeline(  # pylint: disable=protected-access
            "agent_moss", _make_unified_event().to_event_desc()
        )

        assert report is not None
        assert report["has_risk"] is has_risk
        assert mock_storage.result_store.record_event.await_count == expected_emit_count
        assert pipeline._presentation.render.await_count == expected_emit_count  # pylint: disable=protected-access


class TestModuleWorkerOffload:
    """检测分析下放工作线程:detection_execution=worker_thread 与 auth 始终下放。"""

    @staticmethod
    def _make_mock_mm(analyze: Callable[[dict], dict]) -> tuple[MagicMock, MagicMock]:
        """构造 notify 订阅、worker_thread 模式的 mock module_manager 及其模块。

        build_model 回显 event_id 到 model_data,便于 analyze 按事件记录执行顺序。
        """
        module = MagicMock()
        module.name = "m"
        module.config = {"detection_execution": "worker_thread"}
        module.modeler.build_model = MagicMock(side_effect=lambda desc: {"event_id": desc["event_id"]})
        module.analyzer.analyze = analyze
        mock_mm = MagicMock()
        mock_mm.get_subscribers_with_mode = MagicMock(return_value=[("m", "notify")])
        mock_mm.get_module = MagicMock(return_value=module)
        mock_mm.get_storage = MagicMock(return_value=None)
        return mock_mm, module

    @staticmethod
    def _make_blocking_analyze(
        order: list[str], started: threading.Event, gate: threading.Event
    ) -> Callable[[dict], dict]:
        """构造阻塞在 gate 上的 analyze:进入时记录事件 id 并置位 started,放行后返回安全报告。"""

        def _analyze(model_data: dict) -> dict:
            order.append(model_data["event_id"])
            started.set()
            gate.wait(timeout=5.0)
            return _make_safe_report()

        return _analyze

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    async def test_worker_thread_keeps_event_loop_responsive(
        ssas_config: AgentSSASConfig,
    ) -> None:
        """验证 worker_thread 模式下 notify 分析不阻塞事件循环,且在工作线程执行。"""
        threads: list[str] = []

        def _busy_analyze(_model_data: dict) -> dict:
            threads.append(threading.current_thread().name)
            end = time.perf_counter() + 0.5
            while time.perf_counter() < end:
                pass
            return _make_safe_report()

        mock_mm, _module = TestModuleWorkerOffload._make_mock_mm(_busy_analyze)
        pipeline = ThreatAnalysisPipeline(ssas_config, mock_mm)
        gaps: list[float] = []
        stop = asyncio.Event()
        ticker = asyncio.create_task(_record_loop_gaps(stop, gaps))
        try:
            await pipeline.run(_make_unified_event())
            await pipeline.wait_background_tasks()
        finally:
            stop.set()
            await ticker
            await pipeline.close()

        assert gaps, "ticker 未采集到任何事件循环间隔"
        assert max(gaps) < 0.2, f"事件循环最大间隔 {max(gaps):.3f}s"
        assert len(threads) == 1
        assert threads[0].startswith("ssas-analysis-")
        assert threads[0] != "MainThread"

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    async def test_same_session_order_preserved(ssas_config: AgentSSASConfig) -> None:
        """验证同一会话内先提交的 notify 分析先于后提交的 auth 分析执行,auth 不超时。"""
        order: list[str] = []
        started = threading.Event()
        gate = threading.Event()
        mock_mm, _module = TestModuleWorkerOffload._make_mock_mm(
            TestModuleWorkerOffload._make_blocking_analyze(order, started, gate)
        )
        # 第一次上报为 notify 订阅,第二次为 auth 订阅
        mock_mm.get_subscribers_with_mode = MagicMock(
            side_effect=[[("m", "notify")], [("m", "auth")]]
        )
        pipeline = ThreatAnalysisPipeline(ssas_config, mock_mm)
        try:
            await pipeline.run(_make_unified_event(session_id="s1", event_id="e-notify"))
            await _wait_threading_event(started)  # notify 分析已在工作线程执行
            auth_task = asyncio.create_task(
                pipeline.run(_make_unified_event(session_id="s1", event_id="e-auth"))
            )
            await asyncio.sleep(0.05)  # auth 任务已提交到工作线程队列
            gate.set()
            assessment = await auth_task
            await pipeline.wait_background_tasks()
        finally:
            gate.set()
            await pipeline.close()

        assert order == ["e-notify", "e-auth"]
        # auth 等到的是正常分析结果而非超时默认报告
        assert assessment.risk_type == "none"

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    async def test_cross_session_auth_preferred_over_other_session_notify(
        ssas_config: AgentSSASConfig,
    ) -> None:
        """验证跨会话时 auth 分析优先于其他会话排队的 notify 分析,且 auth 不超时。"""
        order: list[str] = []
        started = threading.Event()
        gate = threading.Event()
        mock_mm, _module = TestModuleWorkerOffload._make_mock_mm(
            TestModuleWorkerOffload._make_blocking_analyze(order, started, gate)
        )
        # 会话 t 两次 notify 上报在前,会话 s 的 auth 上报在后
        mock_mm.get_subscribers_with_mode = MagicMock(
            side_effect=[[("m", "notify")], [("m", "notify")], [("m", "auth")]]
        )
        pipeline = ThreatAnalysisPipeline(ssas_config, mock_mm)
        try:
            await pipeline.run(_make_unified_event(session_id="t", event_id="t1"))
            await _wait_threading_event(started)  # t1 的 notify 分析正在执行
            await pipeline.run(_make_unified_event(session_id="t", event_id="t2"))
            auth_task = asyncio.create_task(
                pipeline.run(_make_unified_event(session_id="s", event_id="s"))
            )
            await asyncio.sleep(0.05)  # t2 与 s 的 auth 均已提交到工作线程队列
            gate.set()
            assessment = await auth_task
            await pipeline.wait_background_tasks()
        finally:
            gate.set()
            await pipeline.close()

        assert order == ["t1", "s", "t2"]
        # auth 等到的是正常分析结果而非超时默认报告
        assert assessment.risk_type == "none"
        assert assessment.has_risk is False

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    async def test_max_pending_skips_notify(
        ssas_config: AgentSSASConfig,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """验证 notify 待处理数达到 max_pending 时跳过分析并记录 warning。"""
        order: list[str] = []
        started = threading.Event()
        gate = threading.Event()
        mock_mm, _module = TestModuleWorkerOffload._make_mock_mm(
            TestModuleWorkerOffload._make_blocking_analyze(order, started, gate)
        )
        config = dataclasses.replace(ssas_config, max_pending=1)
        pipeline = ThreatAnalysisPipeline(config, mock_mm)
        caplog.set_level(
            logging.WARNING, logger="agent_ssas.core.framework.analysis_pipeline.pipeline"
        )
        try:
            for event_id in ("e1", "e2", "e3"):
                await pipeline.run(_make_unified_event(event_id=event_id))
            await _wait_threading_event(started)
            await asyncio.sleep(0.05)  # 让后两个后台任务执行限流判断
            assert "notify 待处理任务已达上限" in caplog.text
            assert order == ["e1"]
            gate.set()
            await pipeline.wait_background_tasks()
            assert pipeline._pending["m"]["notify"] == 0  # pylint: disable=protected-access
        finally:
            gate.set()
            await pipeline.close()

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    async def test_max_pending_skips_auth_returns_default_report(
        ssas_config: AgentSSASConfig,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """验证 auth 待处理数达到 max_pending 时不入队,立即按 auth_timeout_policy 返回默认报告。"""
        order: list[str] = []
        started = threading.Event()
        gate = threading.Event()
        mock_mm, module = TestModuleWorkerOffload._make_mock_mm(
            TestModuleWorkerOffload._make_blocking_analyze(order, started, gate)
        )
        mock_mm.get_subscribers_with_mode = MagicMock(return_value=[("m", "auth")])
        module.config = {"detection_execution": "worker_thread", "auth_timeout_policy": "reject"}
        config = dataclasses.replace(ssas_config, max_pending=1, auth_timeout=5.0)
        pipeline = ThreatAnalysisPipeline(config, mock_mm)
        caplog.set_level(
            logging.WARNING, logger="agent_ssas.core.framework.analysis_pipeline.pipeline"
        )
        try:
            first = asyncio.create_task(pipeline.run(_make_unified_event(event_id="e1")))
            await _wait_threading_event(started)  # e1 的 auth 分析正在执行,占用唯一名额
            second = await pipeline.run(_make_unified_event(event_id="e2"))
            gate.set()
            first_assessment = await first
        finally:
            gate.set()
            await pipeline.close()

        # e2 未入队:分析器只收到 e1,默认报告按模块的 reject 策略生成
        assert order == ["e1"]
        assert second.has_risk is True
        assert second.risk_level == RiskLevel.HIGH
        assert second.risk_type == "auth_timeout_reject"
        assert "auth 待处理任务已达上限" in caplog.text
        # e1 正常完成,未走默认报告
        assert first_assessment.risk_type == "none"
        assert pipeline._pending["m"]["auth"] == 0  # pylint: disable=protected-access

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    async def test_notify_at_max_pending_does_not_block_auth(
        ssas_config: AgentSSASConfig,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """验证 notify 占满 max_pending 不影响同模块 auth 入队分析(两者各自计数)。"""
        order: list[str] = []
        started = threading.Event()
        gate = threading.Event()
        mock_mm, _module = TestModuleWorkerOffload._make_mock_mm(
            TestModuleWorkerOffload._make_blocking_analyze(order, started, gate)
        )
        # 依次上报:notify e1(占满 notify 名额)、notify e2(被跳过)、auth e3(仍可入队)
        mock_mm.get_subscribers_with_mode = MagicMock(
            side_effect=[[("m", "notify")], [("m", "notify")], [("m", "auth")]]
        )
        config = dataclasses.replace(ssas_config, max_pending=1, auth_timeout=5.0)
        pipeline = ThreatAnalysisPipeline(config, mock_mm)
        caplog.set_level(
            logging.WARNING, logger="agent_ssas.core.framework.analysis_pipeline.pipeline"
        )
        try:
            await pipeline.run(_make_unified_event(session_id="t", event_id="e1"))
            await _wait_threading_event(started)  # e1 的 notify 分析正在执行
            await pipeline.run(_make_unified_event(session_id="t", event_id="e2"))
            await asyncio.sleep(0.05)  # 让 e2 的后台任务执行限流判断
            assert "notify 待处理任务已达上限" in caplog.text
            auth_task = asyncio.create_task(
                pipeline.run(_make_unified_event(session_id="s", event_id="e3"))
            )
            await asyncio.sleep(0.05)  # e3 的 auth 分析已提交到工作线程队列
            gate.set()
            assessment = await auth_task
            await pipeline.wait_background_tasks()
        finally:
            gate.set()
            await pipeline.close()

        # e2 被跳过;e3 不受 notify 占满上限的影响,等 e1 完成后正常分析
        assert order == ["e1", "e3"]
        assert assessment.risk_type == "none"
        assert "auth 待处理任务已达上限" not in caplog.text
        pending = pipeline._pending["m"]  # pylint: disable=protected-access
        assert pending == {"notify": 0, "auth": 0}

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    async def test_auth_pending_released_after_timeout(
        ssas_config: AgentSSASConfig,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """验证 auth 超时取消后待处理名额在 finally 中释放,后续 auth 事件不被上限误拒。"""
        order: list[str] = []
        started = threading.Event()
        gate = threading.Event()
        mock_mm, _module = TestModuleWorkerOffload._make_mock_mm(
            TestModuleWorkerOffload._make_blocking_analyze(order, started, gate)
        )
        mock_mm.get_subscribers_with_mode = MagicMock(
            side_effect=[[("m", "auth")], [("m", "auth")]]
        )
        config = dataclasses.replace(ssas_config, max_pending=1, auth_timeout=0.5)
        pipeline = ThreatAnalysisPipeline(config, mock_mm)
        caplog.set_level(
            logging.WARNING, logger="agent_ssas.core.framework.analysis_pipeline.pipeline"
        )
        try:
            timed_out = await pipeline.run(_make_unified_event(event_id="e1"))
            # 超时取消后名额已释放(e1 的分析仍在工作线程上阻塞)
            assert timed_out.risk_type == "auth_timeout_allow"
            assert pipeline._pending["m"]["auth"] == 0  # pylint: disable=protected-access
            gate.set()
            second = await pipeline.run(_make_unified_event(event_id="e2"))
        finally:
            gate.set()
            await pipeline.close()

        assert "auth 待处理任务已达上限" not in caplog.text
        assert order == ["e1", "e2"]
        assert second.risk_type == "none"

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    async def test_event_loop_module_unchanged(ssas_config: AgentSSASConfig) -> None:
        """验证未声明 worker_thread 的模块仍在事件循环线程分析,且不创建工作线程。"""
        threads: list[str] = []

        def _analyze(_model_data: dict) -> dict:
            threads.append(threading.current_thread().name)
            return _make_safe_report()

        mock_mm, module = TestModuleWorkerOffload._make_mock_mm(_analyze)
        module.config = {}
        pipeline = ThreatAnalysisPipeline(ssas_config, mock_mm)
        try:
            await pipeline.run(_make_unified_event())
            await pipeline.wait_background_tasks()
            assert threads == ["MainThread"]
            assert pipeline._workers == {}  # pylint: disable=protected-access
        finally:
            await pipeline.close()

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    async def test_mixed_subscriptions_share_one_worker_thread(
        ssas_config: AgentSSASConfig,
    ) -> None:
        """验证同时含 notify 与 auth 订阅的模块,两条路径的建模与分析都在同一工作线程执行。"""
        calls: list[tuple[str, str]] = []

        def _build_model(desc: dict) -> dict:
            calls.append((f"{desc['event_id']}-build", threading.current_thread().name))
            return {"event_id": desc["event_id"]}

        def _analyze(model_data: dict) -> dict:
            calls.append((model_data["event_id"], threading.current_thread().name))
            return _make_safe_report()

        mock_mm, module = TestModuleWorkerOffload._make_mock_mm(_analyze)
        module.modeler.build_model = MagicMock(side_effect=_build_model)
        mock_mm.get_subscribers_with_mode = MagicMock(
            side_effect=[[("m", "notify")], [("m", "auth")]]
        )
        pipeline = ThreatAnalysisPipeline(ssas_config, mock_mm)
        try:
            await pipeline.run(_make_unified_event(event_id="e-notify"))
            await pipeline.run(_make_unified_event(event_id="e-auth"))
            await pipeline.wait_background_tasks()
        finally:
            await pipeline.close()

        assert sorted(name for name, _ in calls) == [
            "e-auth", "e-auth-build", "e-notify", "e-notify-build",
        ]
        # 建模与分析全部在该模块唯一的工作线程上执行,事件循环线程从未调用插件
        assert {thread for _, thread in calls} == {"ssas-analysis-m"}

    @staticmethod
    def _make_two_module_mm(
        analyze_a: Callable[[dict], dict], analyze_b: Callable[[dict], dict]
    ) -> MagicMock:
        """构造含模块 a、b(均为 worker_thread 模式)的 mock module_manager,订阅序列由调用方设置。"""
        modules = {}
        for name, analyze in (("a", analyze_a), ("b", analyze_b)):
            module = MagicMock()
            module.name = name
            module.config = {"detection_execution": "worker_thread"}
            module.modeler.build_model = MagicMock(
                side_effect=lambda desc: {"event_id": desc["event_id"]}
            )
            module.analyzer.analyze = analyze
            modules[name] = module
        mock_mm = MagicMock()
        mock_mm.get_module = MagicMock(side_effect=modules.get)
        mock_mm.get_storage = MagicMock(return_value=None)
        return mock_mm

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    async def test_submission_order_follows_event_arrival_across_modules(
        ssas_config: AgentSSASConfig,
    ) -> None:
        """验证同会话事件的订阅集合不同时,各模块仍按事件到达顺序接收分析任务。

        e1 订阅 [a, b],e2 只订阅 [b];a 阻塞期间 e2 的任务不得先于 e1 进入 b。
        """
        order_a: list[str] = []
        order_b: list[str] = []
        started = threading.Event()
        gate = threading.Event()

        def _analyze_b(model_data: dict) -> dict:
            order_b.append(model_data["event_id"])
            return _make_safe_report()

        mock_mm = TestModuleWorkerOffload._make_two_module_mm(
            TestModuleWorkerOffload._make_blocking_analyze(order_a, started, gate),
            _analyze_b,
        )
        mock_mm.get_subscribers_with_mode = MagicMock(
            side_effect=[[("a", "notify"), ("b", "notify")], [("b", "notify")]]
        )
        pipeline = ThreatAnalysisPipeline(ssas_config, mock_mm)
        try:
            await pipeline.run(_make_unified_event(session_id="s1", event_id="e1"))
            await _wait_threading_event(started)  # e1 的 a 分析正在执行
            await pipeline.run(_make_unified_event(session_id="s1", event_id="e2"))
            await asyncio.sleep(0.05)  # e2 的后台任务已运行
            gate.set()
            await pipeline.wait_background_tasks()
        finally:
            gate.set()
            await pipeline.close()

        assert order_b == ["e1", "e2"]

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    async def test_slow_module_does_not_delay_other_modules(
        ssas_config: AgentSSASConfig,
    ) -> None:
        """验证慢模块分析未完成时,同一事件的其他订阅模块已立即执行(模块间隔离)。"""
        order_a: list[str] = []
        order_b: list[str] = []
        started = threading.Event()
        gate = threading.Event()

        def _analyze_b(model_data: dict) -> dict:
            order_b.append(model_data["event_id"])
            return _make_safe_report()

        mock_mm = TestModuleWorkerOffload._make_two_module_mm(
            TestModuleWorkerOffload._make_blocking_analyze(order_a, started, gate),
            _analyze_b,
        )
        mock_mm.get_subscribers_with_mode = MagicMock(
            return_value=[("a", "notify"), ("b", "notify")]
        )
        pipeline = ThreatAnalysisPipeline(ssas_config, mock_mm)
        try:
            await pipeline.run(_make_unified_event(event_id="e1"))
            await _wait_threading_event(started)
            await asyncio.sleep(0.05)  # 给 b 的分析任务执行时间
            assert order_a == ["e1"]  # a 仍在执行(gate 未放行)
            assert order_b == ["e1"]  # b 未等待 a,已完成分析
            gate.set()
            await pipeline.wait_background_tasks()
        finally:
            gate.set()
            await pipeline.close()

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    async def test_auth_modules_wait_in_parallel(ssas_config: AgentSSASConfig) -> None:
        """验证多个 auth 模块并行等待:总耗时不随模块数逐个累加。"""

        def _slow_analyze(_model_data: dict) -> dict:
            time.sleep(0.4)
            return _make_safe_report()

        mock_mm = TestModuleWorkerOffload._make_two_module_mm(_slow_analyze, _slow_analyze)
        mock_mm.get_subscribers_with_mode = MagicMock(
            return_value=[("a", "auth"), ("b", "auth")]
        )
        config = dataclasses.replace(ssas_config, auth_timeout=1.0)
        pipeline = ThreatAnalysisPipeline(config, mock_mm)
        try:
            start = time.perf_counter()
            assessment = await pipeline.run(_make_unified_event())
            elapsed = time.perf_counter() - start
        finally:
            await pipeline.close()

        # 两个模块均正常完成(未走超时默认报告)
        assert "auth_timeout" not in assessment.risk_type
        # 逐个等待至少 0.8s;并行等待约为单个分析的时长
        assert elapsed < 0.75, f"auth 模块被逐个等待: {elapsed:.3f}s"

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    async def test_replaced_config_with_invalid_pending_still_accepts_first_task(
        ssas_config: AgentSSASConfig,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """验证 dataclasses.replace 传入无效 max_pending 时归一化为 1,首个任务不被跳过。"""
        threads: list[str] = []

        def _analyze(_model_data: dict) -> dict:
            threads.append(threading.current_thread().name)
            return _make_safe_report()

        mock_mm, _module = TestModuleWorkerOffload._make_mock_mm(_analyze)
        config = dataclasses.replace(ssas_config, max_pending=0)
        assert config.max_pending == 1
        pipeline = ThreatAnalysisPipeline(config, mock_mm)
        caplog.set_level(
            logging.WARNING, logger="agent_ssas.core.framework.analysis_pipeline.pipeline"
        )
        try:
            await pipeline.run(_make_unified_event())
            await pipeline.wait_background_tasks()
        finally:
            await pipeline.close()

        assert len(threads) == 1 and threads[0].startswith("ssas-analysis-")
        assert "已达上限" not in caplog.text

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    async def test_auth_timeout_enforced_on_worker_thread(
        ssas_config: AgentSSASConfig,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """验证 auth 分析在工作线程执行时 auth_timeout 仍生效,且事件循环不被阻塞。"""
        threads: list[str] = []

        def _slow_analyze(_model_data: dict) -> dict:
            threads.append(threading.current_thread().name)
            time.sleep(1.0)  # 远超 auth_timeout
            return _make_safe_report()

        mock_mm, module = TestModuleWorkerOffload._make_mock_mm(_slow_analyze)
        module.config = {}  # 未声明 worker_thread,auth 仍应下放工作线程
        mock_mm.get_subscribers_with_mode = MagicMock(return_value=[("m", "auth")])
        # 模块结果存储:超时后被丢弃的分析结果不得写入
        mock_storage = MagicMock()
        mock_storage.result_store.record_event = AsyncMock()
        mock_mm.get_storage = MagicMock(return_value=mock_storage)
        config = dataclasses.replace(ssas_config, auth_timeout=0.2)
        pipeline = ThreatAnalysisPipeline(config, mock_mm)
        caplog.set_level(logging.WARNING)
        gaps: list[float] = []
        stop = asyncio.Event()
        ticker = asyncio.create_task(_record_loop_gaps(stop, gaps))
        try:
            start = time.perf_counter()
            assessment = await pipeline.run(_make_unified_event())
            elapsed = time.perf_counter() - start
        finally:
            stop.set()
            await ticker

        assert elapsed < 0.8, f"auth 超时返回耗时 {elapsed:.3f}s"
        assert assessment.risk_type == "auth_timeout_allow"
        assert gaps, "ticker 未采集到任何事件循环间隔"
        assert max(gaps) < 0.2, f"事件循环最大间隔 {max(gaps):.3f}s"
        assert len(threads) == 1
        assert threads[0].startswith("ssas-analysis-")
        assert threads[0] != "MainThread"

        try:
            # 等待工作线程跑完被放弃的分析:Future 不携带异常,不应出现告警
            await asyncio.sleep(1.2)
            assert "exception was never retrieved" not in caplog.text
            # 超时后返回的是默认报告,被放弃的分析结果不应写入模块结果存储
            assert mock_storage.result_store.record_event.await_count == 0
        finally:
            await pipeline.close()

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    async def test_close_is_safe(ssas_config: AgentSSASConfig) -> None:
        """验证 close 幂等:排队任务被取消、执行中任务跑完,关闭后仍可安全 run 并再次 close。"""
        order: list[str] = []
        started = threading.Event()
        gate = threading.Event()
        mock_mm, _module = TestModuleWorkerOffload._make_mock_mm(
            TestModuleWorkerOffload._make_blocking_analyze(order, started, gate)
        )
        pipeline = ThreatAnalysisPipeline(ssas_config, mock_mm)
        try:
            await pipeline.run(_make_unified_event(event_id="running"))
            await _wait_threading_event(started)
            await pipeline.run(_make_unified_event(event_id="queued"))
            await asyncio.sleep(0.05)  # 第二个任务已提交到工作线程队列

            await pipeline.close()  # 排队任务被取消,正在执行的任务允许跑完
            await pipeline.close()  # 幂等
            gate.set()
            await pipeline.wait_background_tasks()

            # 关闭后再次 run 不抛异常(懒创建新的工作线程)
            result = await pipeline.run(_make_unified_event(event_id="after"))
            await pipeline.wait_background_tasks()
            await pipeline.close()
        finally:
            gate.set()
            await pipeline.close()

        assert result.has_risk is False
        assert order == ["running", "after"]

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    async def test_close_cancels_unstarted_background_tasks(
        ssas_config: AgentSSASConfig,
    ) -> None:
        """验证 close 时尚未运行的后台任务被取消:不提交分析,也不重建工作线程。"""
        order: list[str] = []
        started = threading.Event()
        gate = threading.Event()
        mock_mm, _module = TestModuleWorkerOffload._make_mock_mm(
            TestModuleWorkerOffload._make_blocking_analyze(order, started, gate)
        )
        pipeline = ThreatAnalysisPipeline(ssas_config, mock_mm)
        try:
            await pipeline.run(_make_unified_event(event_id="e1"))  # 后台任务尚未首次运行
            await pipeline.close()  # 立即关闭
            await asyncio.sleep(0.05)
            gate.set()
            await pipeline.wait_background_tasks()
            assert order == []
            assert pipeline._workers == {}  # pylint: disable=protected-access
        finally:
            gate.set()
            await pipeline.close()

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    async def test_close_during_multi_module_execution(
        ssas_config: AgentSSASConfig,
    ) -> None:
        """验证多模块执行中关闭:各模块执行中的分析允许跑完,后台任务结束,且无线程重建。"""
        order_a: list[str] = []
        order_b: list[str] = []
        started_a = threading.Event()
        started_b = threading.Event()
        gate_a = threading.Event()
        gate_b = threading.Event()

        def _analyze_a(model_data: dict) -> dict:
            order_a.append(model_data["event_id"])
            started_a.set()
            gate_a.wait(timeout=5.0)
            return _make_safe_report()

        def _analyze_b(model_data: dict) -> dict:
            order_b.append(model_data["event_id"])
            started_b.set()
            gate_b.wait(timeout=5.0)
            return _make_safe_report()

        mock_mm = TestModuleWorkerOffload._make_two_module_mm(_analyze_a, _analyze_b)
        mock_mm.get_subscribers_with_mode = MagicMock(
            return_value=[("a", "notify"), ("b", "notify")]
        )
        pipeline = ThreatAnalysisPipeline(ssas_config, mock_mm)
        try:
            await pipeline.run(_make_unified_event(event_id="e1"))
            await _wait_threading_event(started_a)
            await _wait_threading_event(started_b)
            await pipeline.close()  # 取消等待结果的后台任务,关闭两条工作线程
            gate_a.set()
            gate_b.set()
            await asyncio.sleep(0.05)  # 等待两条执行中的分析跑完
            assert order_a == ["e1"] and order_b == ["e1"]  # 执行中的分析允许跑完
            assert not pipeline._background_tasks  # pylint: disable=protected-access
            assert pipeline._workers == {}  # pylint: disable=protected-access
        finally:
            gate_a.set()
            gate_b.set()
            await pipeline.close()


class TestPipelineAuthTimeout:
    """auth 模式超时控制测试。

    auth 分析始终在模块工作线程执行,因此直接用同步阻塞的慢 analyze 插件
    模拟超时:事件循环不被阻塞,asyncio.wait_for 的超时定时器能够按时触发。
    """

    @staticmethod
    def _make_pipeline_with_timeout(
        ssas_config: AgentSSASConfig, mock_mm: MagicMock, auth_timeout: float = 0.01
    ) -> ThreatAnalysisPipeline:
        """构造带超时配置的 ThreatAnalysisPipeline。"""
        ssas_config.auth_timeout = auth_timeout
        return ThreatAnalysisPipeline(ssas_config, mock_mm)

    @staticmethod
    def _make_slow_analyze(release: threading.Event) -> MagicMock:
        """构造同步阻塞的慢 analyze 插件:直到 release 置位(5s 兜底)才返回。"""

        def _slow_analyze(_model_data: dict) -> dict:
            release.wait(timeout=5.0)  # 同步阻塞,远超 auth timeout
            return {}

        return MagicMock(side_effect=_slow_analyze)

    @staticmethod
    async def _release_and_close(
        pipeline: ThreatAnalysisPipeline, release: threading.Event
    ) -> None:
        """放行慢 analyze 并关闭工作线程,避免守护线程跨用例残留。"""
        release.set()
        workers = list(pipeline._workers.values())  # pylint: disable=protected-access
        await pipeline.close()
        for worker in workers:
            worker._thread.join(timeout=5.0)  # pylint: disable=protected-access

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    async def test_auth_timeout_returns_allow_policy(
        ssas_config: AgentSSASConfig,
    ) -> None:
        """验证 auth 超时后按默认 allow 策略返回无风险报告。"""
        release = threading.Event()
        mock_mm = MagicMock()
        mock_mm.get_subscribers_with_mode = MagicMock(
            return_value=[("slow_module", "auth")]
        )
        mock_module = MagicMock()
        mock_module.config = {"auth_timeout_policy": "allow", "analytic_type_id": 1}

        mock_module.modeler.build_model = MagicMock(return_value={})
        # 慢的同步 analyze 插件在工作线程阻塞,远超 auth timeout
        mock_module.analyzer.analyze = TestPipelineAuthTimeout._make_slow_analyze(release)
        mock_mm.get_module = MagicMock(return_value=mock_module)
        mock_mm.get_storage = MagicMock(return_value=None)

        pipeline = TestPipelineAuthTimeout._make_pipeline_with_timeout(
            ssas_config, mock_mm, auth_timeout=0.01
        )
        try:
            result = await pipeline.run(_make_unified_event())
        finally:
            await TestPipelineAuthTimeout._release_and_close(pipeline, release)
        # 超时后按 allow 策略返回无风险
        assert isinstance(result, RiskAssessment)
        assert result.has_risk is False
        assert result.risk_level == RiskLevel.SAFE

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    async def test_auth_timeout_returns_reject_policy(
        ssas_config: AgentSSASConfig,
    ) -> None:
        """验证 auth 超时后按 reject 策略返回高风险报告。"""
        release = threading.Event()
        mock_mm = MagicMock()
        mock_mm.get_subscribers_with_mode = MagicMock(
            return_value=[("slow_module", "auth")]
        )
        mock_module = MagicMock()
        mock_module.config = {
            "auth_timeout_policy": "reject",
            "analytic_type_id": 1,
        }

        mock_module.modeler.build_model = MagicMock(return_value={})
        # 慢的同步 analyze 插件在工作线程阻塞,远超 auth timeout
        mock_module.analyzer.analyze = TestPipelineAuthTimeout._make_slow_analyze(release)
        mock_mm.get_module = MagicMock(return_value=mock_module)
        mock_mm.get_storage = MagicMock(return_value=None)

        pipeline = TestPipelineAuthTimeout._make_pipeline_with_timeout(
            ssas_config, mock_mm, auth_timeout=0.01
        )
        try:
            result = await pipeline.run(_make_unified_event())
        finally:
            await TestPipelineAuthTimeout._release_and_close(pipeline, release)
        # 超时后按 reject 策略返回高风险
        assert result.has_risk is True
        assert result.risk_level == RiskLevel.HIGH

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    async def test_auth_no_timeout_returns_normal_result(
        ssas_config: AgentSSASConfig,
    ) -> None:
        """验证 auth 模块在超时前正常返回时使用实际结果。"""
        mock_mm = MagicMock()
        mock_mm.get_subscribers_with_mode = MagicMock(
            return_value=[("fast_module", "auth")]
        )
        mock_module = MagicMock()
        mock_module.config = {"auth_timeout_policy": "allow", "analytic_type_id": 1}
        mock_module.modeler.build_model = MagicMock(
            return_value={"event_type": "tool_input"}
        )
        mock_module.analyzer.analyze = MagicMock(
            return_value={
                "has_risk": True,
                "risk_level": "critical",
                "risk_type": "tool_misuse",
                "risk_score": 90.0,
                "confidence": 0.95,
                "detected_threats": ["tool_misuse"],
                "evidence": {"reason": "detected"},
                "module_name": "fast_module",
            }
        )
        mock_mm.get_module = MagicMock(return_value=mock_module)
        mock_mm.get_storage = MagicMock(return_value=None)

        pipeline = TestPipelineAuthTimeout._make_pipeline_with_timeout(
            ssas_config, mock_mm, auth_timeout=5.0
        )
        unified = _make_unified_event()
        result = await pipeline.run(unified)
        # 正常返回,不触发超时
        assert result.has_risk is True
        assert result.risk_level == RiskLevel.CRITICAL

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    async def test_auth_timeout_1s_actually_waits(
        ssas_config: AgentSSASConfig,
    ) -> None:
        """验证配置 auth_timeout=1.0 时实际等待约 1 秒后超时。"""
        release = threading.Event()
        mock_mm = MagicMock()
        mock_mm.get_subscribers_with_mode = MagicMock(
            return_value=[("slow_module", "auth")]
        )
        mock_module = MagicMock()
        mock_module.config = {"auth_timeout_policy": "allow", "analytic_type_id": 1}

        mock_module.modeler.build_model = MagicMock(return_value={})
        # 慢的同步 analyze 插件在工作线程阻塞,远超 auth timeout
        mock_module.analyzer.analyze = TestPipelineAuthTimeout._make_slow_analyze(release)
        mock_mm.get_module = MagicMock(return_value=mock_module)
        mock_mm.get_storage = MagicMock(return_value=None)

        pipeline = TestPipelineAuthTimeout._make_pipeline_with_timeout(
            ssas_config, mock_mm, auth_timeout=1.0
        )
        start = time.monotonic()
        try:
            result = await pipeline.run(_make_unified_event())
        finally:
            await TestPipelineAuthTimeout._release_and_close(pipeline, release)
        elapsed = time.monotonic() - start
        # 实际等待约 1 秒(允许一定误差)
        assert elapsed >= 0.9, f"期望等待至少0.9s,实际 {elapsed:.3f}s"
        assert elapsed < 2.0, f"期望等待不超过2s,实际 {elapsed:.3f}s"
        # 超时后按 allow 策略返回无风险
        assert result.has_risk is False
        assert result.risk_level == RiskLevel.SAFE

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    async def test_auth_timeout_0_3s_actually_waits(
        ssas_config: AgentSSASConfig,
    ) -> None:
        """验证配置 auth_timeout=0.3 时实际等待约 0.3 秒后超时。"""
        release = threading.Event()
        mock_mm = MagicMock()
        mock_mm.get_subscribers_with_mode = MagicMock(
            return_value=[("slow_module", "auth")]
        )
        mock_module = MagicMock()
        mock_module.config = {"auth_timeout_policy": "allow", "analytic_type_id": 1}

        mock_module.modeler.build_model = MagicMock(return_value={})
        # 慢的同步 analyze 插件在工作线程阻塞,远超 auth timeout
        mock_module.analyzer.analyze = TestPipelineAuthTimeout._make_slow_analyze(release)
        mock_mm.get_module = MagicMock(return_value=mock_module)
        mock_mm.get_storage = MagicMock(return_value=None)

        pipeline = TestPipelineAuthTimeout._make_pipeline_with_timeout(
            ssas_config, mock_mm, auth_timeout=0.3
        )
        start = time.monotonic()
        try:
            result = await pipeline.run(_make_unified_event())
        finally:
            await TestPipelineAuthTimeout._release_and_close(pipeline, release)
        elapsed = time.monotonic() - start
        # 实际等待约 0.3 秒
        assert elapsed >= 0.25, f"期望等待至少0.25s,实际 {elapsed:.3f}s"
        assert elapsed < 1.0, f"期望等待不超过1s,实际 {elapsed:.3f}s"
        assert result.has_risk is False


class TestPipelineAlertPersistence:
    """告警统一落库测试(notify/auth 模式均写主库 alerts 表)。"""

    @staticmethod
    def _make_mock_mm(
        risk_report: dict | None,
    ) -> MagicMock:
        """构造 mock module_manager,analyze 返回指定报告。"""
        mock_mm = MagicMock()
        mock_module = MagicMock()
        mock_module.config = {"auth_timeout_policy": "allow", "analytic_type_id": 1}
        mock_module.modeler.build_model = MagicMock(
            return_value={"event_type": "tool_input"}
        )
        mock_module.analyzer.analyze = MagicMock(return_value=risk_report)
        mock_mm.get_module = MagicMock(return_value=mock_module)
        mock_mm.get_storage = MagicMock(return_value=None)
        return mock_mm

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level0
    async def test_notify_risk_report_writes_alert(
        ssas_config: AgentSSASConfig,
        sqlite_store,
    ) -> None:
        """验证全 notify 模式下有风险报告仍写入 alerts 表。"""
        risk_report = {
            "has_risk": True,
            "risk_level": "high",
            "risk_type": "tool_permission_denied",
            "risk_score": 75.0,
            "confidence": 0.9,
            "detected_threats": ["tool_permission_denied"],
            "recommended_actions": ["log"],
            "evidence": {"risk_source": "PermissionInterruptRail"},
            "module_name": "security_rail_detection",
        }
        mock_mm = TestPipelineAlertPersistence._make_mock_mm(risk_report)
        mock_mm.get_subscribers_with_mode = MagicMock(
            return_value=[("security_rail_detection", "notify")]
        )
        pipeline = ThreatAnalysisPipeline(ssas_config, mock_mm, storage=sqlite_store)
        unified = _make_unified_event()
        result = await pipeline.run(unified)
        # 同步返回仍为无风险(notify 不阻塞)
        assert result.has_risk is False
        # 等待后台任务完成(含告警落库)
        await asyncio.gather(*pipeline._background_tasks, return_exceptions=True)  # pylint: disable=protected-access
        alerts = await sqlite_store.get_alerts()
        assert len(alerts) == 1
        alert = alerts[0]
        # alert_id 格式为 {event_id}_{module_name}
        assert alert["alert_id"] == f"{unified.event_id}_security_rail_detection"
        assert alert["module_name"] == "security_rail_detection"
        assert alert["risk_level"] == "high"
        assert alert["risk_type"] == "tool_permission_denied"
        assert alert["session_id"] == "s1"
        assert alert["trace_id"] == "t1"

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level0
    async def test_notify_safe_report_no_alert(
        ssas_config: AgentSSASConfig,
        sqlite_store,
    ) -> None:
        """验证 notify 模式下无风险报告不写 alerts 表。"""
        safe_report = {
            "has_risk": False,
            "risk_level": "safe",
            "risk_type": "",
            "module_name": "security_rail_detection",
        }
        mock_mm = TestPipelineAlertPersistence._make_mock_mm(safe_report)
        mock_mm.get_subscribers_with_mode = MagicMock(
            return_value=[("security_rail_detection", "notify")]
        )
        pipeline = ThreatAnalysisPipeline(ssas_config, mock_mm, storage=sqlite_store)
        unified = _make_unified_event()
        await pipeline.run(unified)
        await asyncio.gather(*pipeline._background_tasks, return_exceptions=True)  # pylint: disable=protected-access
        alerts = await sqlite_store.get_alerts()
        assert alerts == []

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level0
    async def test_auth_risk_report_writes_alert(
        ssas_config: AgentSSASConfig,
        sqlite_store,
    ) -> None:
        """验证 auth 模式下有风险报告同步写入 alerts 表。"""
        risk_report = {
            "has_risk": True,
            "risk_level": "critical",
            "risk_type": "dangerous_tool_operation",
            "risk_score": 90.0,
            "confidence": 0.95,
            "detected_threats": ["dangerous_tool_operation"],
            "evidence": {},
            "module_name": "agent_moss",
        }
        mock_mm = TestPipelineAlertPersistence._make_mock_mm(risk_report)
        mock_mm.get_subscribers_with_mode = MagicMock(
            return_value=[("agent_moss", "auth")]
        )
        pipeline = ThreatAnalysisPipeline(ssas_config, mock_mm, storage=sqlite_store)
        unified = _make_unified_event()
        result = await pipeline.run(unified)
        # auth 模式同步返回有风险结果
        assert result.has_risk is True
        assert result.risk_level == RiskLevel.CRITICAL
        # 告警同步写入完成
        alerts = await sqlite_store.get_alerts()
        assert len(alerts) == 1
        assert alerts[0]["alert_id"] == f"{unified.event_id}_agent_moss"
        assert alerts[0]["risk_level"] == "critical"

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level0
    async def test_storage_none_no_alert_no_error(
        ssas_config: AgentSSASConfig,
    ) -> None:
        """验证 storage=None 时不写告警且不报错(兼容独立测试场景)。"""
        risk_report = {
            "has_risk": True,
            "risk_level": "high",
            "risk_type": "tool_misuse",
            "module_name": "test_module",
        }
        mock_mm = TestPipelineAlertPersistence._make_mock_mm(risk_report)
        mock_mm.get_subscribers_with_mode = MagicMock(
            return_value=[("test_module", "auth")]
        )
        # storage 缺省为 None
        pipeline = ThreatAnalysisPipeline(ssas_config, mock_mm)
        unified = _make_unified_event()
        result = await pipeline.run(unified)
        assert result.has_risk is True

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    async def test_multi_module_alerts_not_overwritten(
        ssas_config: AgentSSASConfig,
        sqlite_store,
    ) -> None:
        """验证同一事件多模块告警互不覆盖(alert_id 含 module_name)。"""
        # 两个 auth 模块,各自返回有风险报告
        reports = [
            {
                "has_risk": True,
                "risk_level": "high",
                "risk_type": "type_a",
                "module_name": "module_a",
            },
            {
                "has_risk": True,
                "risk_level": "medium",
                "risk_type": "type_b",
                "module_name": "module_b",
            },
        ]
        mock_mm = MagicMock()
        mock_mm.get_subscribers_with_mode = MagicMock(
            return_value=[("module_a", "auth"), ("module_b", "auth")]
        )
        modules = {}
        for name, report in zip(("module_a", "module_b"), reports):
            mock_module = MagicMock()
            mock_module.config = {
                "auth_timeout_policy": "allow",
                "analytic_type_id": 1,
            }
            mock_module.modeler.build_model = MagicMock(return_value={})
            mock_module.analyzer.analyze = MagicMock(return_value=report)
            modules[name] = mock_module
        mock_mm.get_module = MagicMock(side_effect=lambda n: modules.get(n))
        mock_mm.get_storage = MagicMock(return_value=None)

        pipeline = ThreatAnalysisPipeline(ssas_config, mock_mm, storage=sqlite_store)
        unified = _make_unified_event()
        await pipeline.run(unified)
        # 两个模块各写一条告警,互不覆盖
        alerts = await sqlite_store.get_alerts()
        assert len(alerts) == 2
        alert_ids = {a["alert_id"] for a in alerts}
        assert alert_ids == {
            f"{unified.event_id}_module_a",
            f"{unified.event_id}_module_b",
        }


class TestReportTimestampInjection:
    """报告 timestamp 注入与 result_store 90 天保留(P1 修复)。"""

    @staticmethod
    def _make_mock_mm(report: dict | None) -> MagicMock:
        """构造 mock module_manager,analyze 返回无 timestamp 的报告。"""
        mock_mm = MagicMock()
        mock_module = MagicMock()
        mock_module.config = {"auth_timeout_policy": "allow", "analytic_type_id": 1}
        mock_module.modeler.build_model = MagicMock(
            return_value={"event_type": "tool_input"}
        )
        mock_module.analyzer.analyze = MagicMock(return_value=report)
        mock_mm.get_module = MagicMock(return_value=mock_module)
        mock_mm.get_storage = MagicMock(return_value=None)
        return mock_mm

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level0
    async def test_report_injects_event_timestamp(
        ssas_config: AgentSSASConfig,
    ) -> None:
        """验证报告丰富环节注入事件时刻 timestamp(非 0)。"""
        # 分析器返回的报告顶层无 timestamp(复现 P1 根因)
        report = {
            "has_risk": True,
            "risk_level": "high",
            "risk_type": "tool_misuse",
            "risk_score": 75.0,
            "module_name": "test_module",
        }
        mock_mm = TestReportTimestampInjection._make_mock_mm(report)
        mock_mm.get_subscribers_with_mode = MagicMock(
            return_value=[("test_module", "auth")]
        )
        pipeline = ThreatAnalysisPipeline(ssas_config, mock_mm)
        unified = _make_unified_event()  # event_node.timestamp = 1715000000.0
        enriched = await pipeline._run_module_pipeline(  # pylint: disable=protected-access
            "test_module", unified.to_event_desc()
        )
        assert enriched is not None
        # 注入的 timestamp 为事件时刻(非 0)
        assert enriched["timestamp"] == 1715000000.0
        # 不覆盖插件已提供的 timestamp
        report_with_ts = dict(report, timestamp=1234567890.0)
        mock_mm2 = TestReportTimestampInjection._make_mock_mm(report_with_ts)
        pipeline2 = ThreatAnalysisPipeline(ssas_config, mock_mm2)
        enriched2 = await pipeline2._run_module_pipeline(  # pylint: disable=protected-access
            "test_module", unified.to_event_desc()
        )
        assert enriched2 is not None
        assert enriched2["timestamp"] == 1234567890.0

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level0
    async def test_report_survives_result_store_ttl_cleanup(
        ssas_config: AgentSSASConfig,
        sqlite_store,
    ) -> None:
        """验证报告落 result_store 后 timestamp 为事件时刻且 90 天 TTL 后保留。

        修复前报告 timestamp 落库 0.0,每次清理全删(90 天保留实为 0 天);
        修复后 90 天清理行仍在,极小 TTL 清理后被删。
        """

        report = {
            "has_risk": True,
            "risk_level": "high",
            "risk_type": "tool_misuse",
            "risk_score": 75.0,
            "module_name": "test_module",
        }
        mock_mm = TestReportTimestampInjection._make_mock_mm(report)
        mock_mm.get_subscribers_with_mode = MagicMock(
            return_value=[("test_module", "auth")]
        )
        pipeline = ThreatAnalysisPipeline(ssas_config, mock_mm)
        # 事件时刻取 1 天前(90 天内,极小 TTL 外)
        event_ts = time.time() - 1 * 86400
        unified = _make_unified_event()
        unified.event_node.timestamp = event_ts

        enriched = await pipeline._run_module_pipeline(  # pylint: disable=protected-access
            "test_module", unified.to_event_desc()
        )
        assert enriched is not None
        # 模拟 result_store 落库(mock get_storage 指向 sqlite_store)
        await sqlite_store.record_event(dict(enriched))

        row = sqlite_store._conn.execute(  # pylint: disable=protected-access
            "SELECT timestamp FROM events WHERE event_type = '' LIMIT 1"
        ).fetchone()
        # 落库行 timestamp 为事件时刻(非 0)
        assert row is not None
        assert row[0] == pytest.approx(event_ts, abs=1.0)

        # 90 天 TTL 清理后行仍在(不再被立即误删)
        deleted = await sqlite_store.cleanup_expired("events", 90)
        assert deleted == 0
        remaining = await sqlite_store.get_events(limit=10)
        assert len(remaining) == 1
        assert remaining[0]["module_name"] == "test_module"

        # 极小 TTL(0.001 天 ≈ 86 秒)清理后行被删(事件在 1 天前)
        deleted = await sqlite_store.cleanup_expired("events", 0.001)
        assert deleted == 1
        remaining = await sqlite_store.get_events(limit=10)
        assert remaining == []

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    async def test_report_without_event_node_timestamp_falls_back(
        ssas_config: AgentSSASConfig,
    ) -> None:
        """验证 event_node 缺 timestamp 时报告注入回退 0.0(不抛异常)。"""
        report = {
            "has_risk": False,
            "risk_level": "safe",
            "module_name": "test_module",
        }
        mock_mm = TestReportTimestampInjection._make_mock_mm(report)
        mock_mm.get_subscribers_with_mode = MagicMock(
            return_value=[("test_module", "auth")]
        )
        pipeline = ThreatAnalysisPipeline(ssas_config, mock_mm)
        unified = _make_unified_event()
        event_desc = unified.to_event_desc()
        # 移除 event_node 的 timestamp(异常输入场景)
        del event_desc["event_node"]["timestamp"]
        enriched = await pipeline._run_module_pipeline(  # pylint: disable=protected-access
            "test_module", event_desc
        )
        assert enriched is not None
        # 回退 0.0 但不抛异常(sqlite_store 侧的 time.time() 兜底仍生效)
        assert "timestamp" in enriched
