# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""AgentSSAS 威胁分析流水线模块。

ThreatAnalysisPipeline 从检测模块管理器查询订阅列表,
遍历执行每条流水线(建模→分析→存储→呈现),聚合报告为 RiskAssessment。
流水线同时负责将有风险的报告统一写入主库 alerts 表
(notify 与 auth 模式均覆盖),供告警查询与态势呈现使用。

订阅模式(notify / auth):
- notify 模式:异步检测,report_event 不等待结果,直接返回无风险 RiskAssessment。
  有风险的报告由后台任务写入主库 alerts 表(告警落库不受同步返回影响)。
  建模+分析的执行位置由 module.yaml 的 detection_execution 决定:
  event_loop(默认)在事件循环线程上直接执行;worker_thread 则提交到
  该模块独占的工作线程执行,并受 max_pending 上限约束。
- auth 模式:同步检测,report_event 必须等待该模块的检测结果完成后才能返回。
  建模+分析始终在该模块独占的工作线程上执行,因此 AgentSSASConfig.auth_timeout
  (默认 2 秒)始终生效:等待上界为当前正在执行的一个分析 + 自身分析;
  超时则按该模块的 auth_timeout_policy(默认 allow)生成默认报告,不阻断业务;
  该模块 auth 待处理数达到 max_pending 时不再入队,立即按同一默认策略返回。
  含 auth 订阅的模块必须声明 detection_execution: worker_thread(否则加载时
  抛 ValueError),使其 notify 与 auth 两条路径同在该模块工作线程执行,
  插件实例不会被事件循环线程与工作线程并发调用。
- 如果有任一订阅者是 auth 模式,report_event 同步等待所有 auth 模式检测完成
  (或超时后按默认策略返回)。

工作线程调度(每个检测模块独占一条线程,模块内严格串行):
- 同一路由键(会话)内严格 FIFO,路由键依次取 aux_ids.session_id、
  trace.trace_id、event_id 中第一个非空字符串;
- 不同会话之间 auth 任务优先于其他会话的 notify 任务(auth 可越过其他会话
  排队的 notify,但不能越过同会话更早的任务);
- notify 与 auth 待处理任务数(排队 + 执行中)按模块各自计数,共用 max_pending
  上限(不合并计数,notify 占满不会误伤有队列优先级的 auth):
  notify 达限时跳过该次分析;auth 达限时不再入队,立即按 auth_timeout_policy
  返回默认报告。
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from agent_ssas.core.framework.analysis_pipeline.module_worker import (
    PRIORITY_AUTH,
    PRIORITY_NOTIFY,
    ModuleWorker,
)
from agent_ssas.core.framework.config.settings import AgentSSASConfig
from agent_ssas.core.framework.core_types.assessment import RiskAssessment, RiskLevel
from agent_ssas.core.framework.core_types.event import UnifiedEvent
from agent_ssas.core.framework.presentation.threat_log import AgentSSASThreatLog

logger = logging.getLogger(__name__)

# 订阅模式常量(与 module_manager 保持一致)
MODE_NOTIFY = "notify"
MODE_AUTH = "auth"

# 建模+分析的执行位置(见 _run_module_pipeline 的 execution 参数)
EXECUTION_LOOP = "loop"
EXECUTION_NOTIFY = "notify"
EXECUTION_AUTH = "auth"


class ThreatAnalysisPipeline:
    """威胁分析流水线模块。

    从检测模块管理器(DetectionModuleManager)查询订阅列表,
    遍历执行每个订阅模块的流水线(建模→分析→存储→呈现),
    聚合所有报告为单个 RiskAssessment 返回给接入适配模块。

    订阅模式区分:
    - notify 模式的订阅者:后台异步执行(不等待结果),不影响 report_event 返回。
      后台任务完成后,有风险的报告统一写入主库 alerts 表。
      建模+分析在事件循环线程还是模块工作线程执行,由模块的 detection_execution 决定。
    - auth 模式的订阅者:同步等待结果,report_event 必须等待其完成后才返回。
      分析始终在模块工作线程执行,auth_timeout 超时始终生效,
      超时后按模块的 auth_timeout_policy 生成默认报告。

    每个检测模块独占一条工作线程(懒创建,首次需要时启动),
    不再使用时应调用 close() 释放。
    """

    def __init__(
        self,
        config: AgentSSASConfig,
        module_manager: Any,
        storage: Any | None = None,
    ) -> None:
        """初始化威胁分析流水线。

        Args:
            config: AgentSSAS 子系统配置,注入到呈现插件等内部组件。
            module_manager: 检测模块管理器实例,需提供以下接口:
                get_subscribers_with_mode(event_type) -> list[(module_name, mode)]、
                get_module(module_name) -> DetectionModule、
                get_storage(module_name) -> DetectionModule 的存储管理器。
                DetectionModule 需暴露 .modeler 和 .analyzer 插件属性。
            storage: 主库存储实例(SQLiteStore),用于将有风险的报告
                写入 alerts 表。为 None 时不写告警(兼容独立测试场景)。
        """
        self._config = config
        self._module_manager = module_manager
        # 主库存储,用于告警落库(notify/auth 模式统一覆盖)
        self._storage = storage
        # 呈现插件实例,用于流水线末端的呈现输出
        self._presentation = AgentSSASThreatLog(config)
        # 后台任务引用集合, 防止 task 被 GC 回收
        self._background_tasks: set[asyncio.Task[Any]] = set()
        # 每个检测模块独占的分析工作线程(按模块名懒创建)
        self._workers: dict[str, ModuleWorker] = {}
        # 各模块待处理任务数(排队 + 执行中),外层键为模块名、内层键为订阅模式
        # (notify / auth),两者各自计数、共用 max_pending 上限
        self._pending: dict[str, dict[str, int]] = {}

    def _worker_for(self, module_name: str) -> ModuleWorker:
        """获取检测模块独占的工作线程,不存在时懒创建。

        Args:
            module_name: 检测模块名。

        Returns:
            该模块对应的 ModuleWorker。
        """
        worker = self._workers.get(module_name)
        if worker is None:
            worker = ModuleWorker(module_name)
            self._workers[module_name] = worker
        return worker

    @staticmethod
    def _module_uses_worker_thread(module: Any) -> bool:
        """判断检测模块的建模 + 分析是否在该模块独占的工作线程执行。

        依据 module.yaml 解析结果 module.config["detection_execution"],
        仅取值为 "worker_thread" 时返回 True(默认 event_loop 返回 False)。
        该配置决定模块 notify 订阅的执行位置;auth 订阅不依赖该配置,
        始终在工作线程执行(模块管理器保证含 auth 订阅的模块必须声明 worker_thread,
        使 notify 与 auth 两条路径运行在同一工作线程,插件实例不会被并发调用)。

        Args:
            module: 检测模块实例。

        Returns:
            建模 + 分析是否提交到模块工作线程。
        """
        config = getattr(module, "config", None)
        return (
            isinstance(config, dict)
            and config.get("detection_execution") == "worker_thread"
        )

    @staticmethod
    def _routing_key(event_desc: dict[str, Any]) -> str:
        """计算工作线程调度使用的会话路由键。

        依次取 aux_ids.session_id、trace.trace_id、event_id 中第一个非空字符串,
        使会话内 FIFO 的顺序保证按路由键生效;都没有时返回空字符串。

        Args:
            event_desc: 事件描述 json。

        Returns:
            路由键字符串。
        """
        aux_ids = event_desc.get("aux_ids")
        if isinstance(aux_ids, dict):
            session_id = aux_ids.get("session_id")
            if isinstance(session_id, str) and session_id:
                return session_id
        trace = event_desc.get("trace")
        if isinstance(trace, dict):
            trace_id = trace.get("trace_id")
            if isinstance(trace_id, str) and trace_id:
                return trace_id
        event_id = event_desc.get("event_id")
        if isinstance(event_id, str) and event_id:
            return event_id
        return ""

    @staticmethod
    def _build_and_analyze(
        module_name: str,
        module: Any,
        event_desc: dict[str, Any],
    ) -> tuple[str, Any, Any]:
        """同步执行建模 + 分析,绝不抛出异常。

        可在事件循环线程或模块工作线程上调用。失败时记录日志并返回错误阶段,
        不向外抛异常(工作线程的 Future 也不携带异常)。

        Args:
            module_name: 检测模块名。
            module: 检测模块实例。
            event_desc: 事件描述 json。

        Returns:
            (stage, model_data, report):stage 为 "ok" 时后两者有效;
            为 "build_error" / "analyze_error" 时后两者为 None。
        """
        try:
            model_data = module.modeler.build_model(event_desc)
        except Exception:
            logger.exception("数据建模失败,跳过该模块: module_name=%s", module_name)
            return ("build_error", None, None)

        try:
            report = module.analyzer.analyze(model_data)
        except Exception:
            logger.exception("威胁分析失败,跳过该模块: module_name=%s", module_name)
            return ("analyze_error", None, None)

        return ("ok", model_data, report)

    async def _analyze_on_worker(
        self,
        module_name: str,
        module: Any,
        event_desc: dict[str, Any],
        priority: int,
    ) -> tuple[str, Any, Any]:
        """把建模 + 分析提交到模块独占的工作线程并等待结果。

        Args:
            module_name: 检测模块名。
            module: 检测模块实例。
            event_desc: 事件描述 json。
            priority: 任务优先级(0=auth,1=notify)。

        Returns:
            与 _build_and_analyze 相同的 (stage, model_data, report);
            等待失败或任务内部异常时返回 ("worker_error", None, None)。
        """
        cf = self._worker_for(module_name).submit(
            self._routing_key(event_desc),
            priority,
            self._build_and_analyze,
            module_name,
            module,
            event_desc,
        )
        try:
            ok, value = await asyncio.wrap_future(cf)
        except Exception:
            logger.exception("工作线程分析失败: module_name=%s", module_name)
            return ("worker_error", None, None)
        if not ok:
            # 工作线程不向 Future 抛异常,以 (False, exc) 返回
            logger.error(
                "工作线程分析失败: module_name=%s", module_name, exc_info=value
            )
            return ("worker_error", None, None)
        return value

    async def close(self) -> None:
        """关闭所有模块工作线程(幂等,可重复调用)。

        先取消并等待全部已登记的后台任务:尚未提交分析的 notify 后台任务不再
        提交(关闭后不会懒创建新的工作线程),正在等待工作线程结果的任务就此结束;
        正在事件循环线程上同步执行的分析跑完后任务才结束,close 随之返回。
        随后关闭各模块工作线程:排队中的分析任务被取消(等待方收到
        CancelledError),正在执行的分析允许跑完后线程退出,但其后续
        存储/呈现不再执行,不会在存储关闭后写入。关闭后再次 run() 仍可
        使用(懒创建新的工作线程)。
        """
        for task in list(self._background_tasks):
            task.cancel()
        await asyncio.gather(*self._background_tasks, return_exceptions=True)
        workers = list(self._workers.values())
        self._workers.clear()
        for worker in workers:
            worker.close()

    def track_background_task(self, task: asyncio.Task[Any]) -> None:
        """登记后台任务引用,防止被 GC 回收,完成后自动移除。

        Args:
            task: 需要保活的后台任务(如 TTL 清理任务)。
        """
        self._background_tasks.add(task)
        task.add_done_callback(self._background_tasks.discard)

    async def wait_background_tasks(self) -> None:
        """Wait for tracked background tasks, including alert persistence."""

        await asyncio.gather(*self._background_tasks, return_exceptions=True)

    async def cleanup_report_files(self, ttl_days: int) -> int:
        """清理过期的威胁报告 JSON 文件,返回删除的文件数。

        委托呈现插件(AgentSSASThreatLog)按文件名时间戳清理
        reports/threat_log/ 下的过期报告。ttl_days <= 0 时禁用清理。

        Args:
            ttl_days: 报告文件保留天数(<= 0 禁用)。

        Returns:
            删除的文件数。
        """
        return await self._presentation.cleanup_expired(ttl_days)

    async def run(self, unified: UnifiedEvent) -> RiskAssessment:
        """执行威胁分析流水线,返回聚合的 RiskAssessment。

        从 unified 获取事件类型,查询订阅该事件的检测模块列表(含模式),
        分离 auth 和 notify 订阅者:
        - notify 订阅者:后台异步执行(不等待结果),后台任务完成后
          有风险的报告统一写入主库 alerts 表。分析在事件循环线程还是
          模块工作线程执行由模块的 detection_execution 决定,工作线程模式下
          待处理数达到 max_pending 的模块本次跳过分析。
        - auth 订阅者:同步等待结果,聚合为 RiskAssessment 返回,
          有风险的报告同样写入主库 alerts 表。分析始终在模块工作线程执行,
          auth_timeout 始终生效(每个模块的等待上界 = 当前正在执行的一个分析 +
          自身分析;各模块并行等待,不逐个累加);该模块 auth 待处理数达到
          max_pending 时不再入队,立即按 auth_timeout_policy 返回默认报告。
        - 全 notify 时返回无风险 RiskAssessment(检测在后台异步进行)。

        工作线程内同一会话(路由键)严格 FIFO,跨会话 auth 优先于 notify。

        Args:
            unified: 统一事件,包含 event_node、trace 等结构。

        Returns:
            聚合后的 RiskAssessment。若无订阅模块则返回无风险结果。
            若全为 notify 模式订阅者,返回无风险结果(检测在后台异步进行)。
            若有 auth 模式订阅者,同步等待其结果后聚合返回。
        """
        event_type = unified.event_node.event_type
        subs = self._module_manager.get_subscribers_with_mode(event_type)

        # 未订阅直接返回无风险结果,避免无效遍历开销
        if not subs:
            logger.debug("事件类型 %s 无订阅模块,直接返回无风险结果", event_type)
            return RiskAssessment()

        # 分离 auth 和 notify 订阅者
        auth_modules = [name for name, mode in subs if mode == MODE_AUTH]
        notify_modules = [name for name, mode in subs if mode == MODE_NOTIFY]

        event_desc = unified.to_event_desc()

        # notify 模式:后台异步执行(不等待结果),完成后统一告警落库
        if notify_modules:
            task = asyncio.create_task(
                self._run_notify_pipeline(notify_modules, event_desc, unified)
            )
            self._background_tasks.add(task)
            task.add_done_callback(self._background_tasks.discard)

        # auth 模式:同步等待结果(含超时控制)
        if auth_modules:
            reports = await self._run_auth_subs_pipeline(
                auth_modules, event_desc
            )
            # 有风险的报告统一写入主库 alerts 表
            await self._write_alerts(reports, unified)
            return self._aggregate_reports(reports)

        # 全 notify:返回无风险结果(检测在后台异步进行)
        return RiskAssessment()

    async def _run_notify_pipeline(
        self,
        module_names: list[str],
        event_desc: dict[str, Any],
        unified: UnifiedEvent,
    ) -> None:
        """执行一组 notify 订阅模块的流水线,完成后统一告警落库。

        notify 建模+分析的执行位置由各模块的 detection_execution 决定:
        worker_thread 时提交到模块工作线程(按 max_pending 限流),
        否则在事件循环线程上直接执行。

        Args:
            module_names: notify 模式检测模块名列表。
            event_desc: 事件描述 json。
            unified: 统一事件,用于构建告警记录的关联字段。
        """
        reports = await self._run_subs_pipeline(
            module_names, event_desc, execution=EXECUTION_NOTIFY
        )
        # 有风险的报告统一写入主库 alerts 表
        # (后台任务无人 await,告警落库失败仅记日志,不影响其他流程)
        await self._write_alerts(reports, unified)

    async def _write_alerts(
        self,
        reports: list[dict[str, Any]],
        unified: UnifiedEvent,
    ) -> None:
        """将有风险的报告写入主库 alerts 表。

        遍历报告列表,筛选有风险(has_risk 为 True 且 risk_level 高于 safe)
        的报告,逐条写入主库存储的 alerts 表。告警落库失败仅记录日志,
        不影响检测与聚合流程(与 fail-open 策略一致)。

        alert_id 采用 "{event_id}_{module_name}" 格式,保证同一事件的
        多个模块告警互相独立且可追溯。

        Args:
            reports: 威胁分析报告列表(简化格式)。
            unified: 统一事件,用于构建告警记录的关联字段。
        """
        if self._storage is None:
            return

        for report in reports:
            if not isinstance(report, dict):
                continue
            if not report.get("has_risk", False):
                continue
            risk_level_str = report.get("risk_level", "safe")
            if self._parse_risk_level(risk_level_str) <= RiskLevel.SAFE:
                continue

            module_name = report.get("module_name", "unknown")
            try:
                alert = {
                    # event_id + module_name 保证多模块告警互不覆盖
                    "alert_id": f"{unified.event_id}_{module_name}",
                    "module_name": module_name,
                    "interaction_seq": unified.event_node.interaction_seq,
                    "session_id": unified.event_node.session_id,
                    "trace_id": unified.trace.trace_id,
                    "risk_level": risk_level_str,
                    "risk_type": report.get("risk_type", ""),
                    "timestamp": unified.event_node.timestamp,
                    "acknowledged": False,
                    "risk_score": report.get("risk_score", 0.0),
                    "confidence": report.get("confidence", 0.0),
                    "detected_threats": report.get("detected_threats", []),
                    "recommended_actions": report.get(
                        "recommended_actions", ["log"]
                    ),
                    "evidence": report.get("evidence", {}),
                }
                await self._storage.create_alert(alert)
            except Exception:
                logger.exception(
                    "告警落库失败: module_name=%s, event_id=%s",
                    module_name,
                    unified.event_id,
                )

    async def _run_subs_pipeline(
        self,
        module_names: list[str],
        event_desc: dict[str, Any],
        *,
        execution: str = EXECUTION_LOOP,
    ) -> list[dict[str, Any]]:
        """执行一组订阅模块的流水线,返回报告列表。

        各模块并发执行建模→分析→存储→呈现:子任务按 module_names 顺序调度,
        首次挂起前即完成分析任务的提交(工作线程模式提交到各自模块线程),
        因此同一事件内各模块按顺序提交、慢模块不推迟其他模块开始分析;
        同一会话先后到达的事件,其后台任务也按到达顺序调度,各模块接收
        分析任务的顺序与事件到达顺序一致(工作线程的会话内 FIFO 以此为前提)。
        随后统一等待汇总,收集非 None 的报告。
        execution 透传给 _run_module_pipeline,决定建模+分析的执行位置。

        Args:
            module_names: 检测模块名列表。
            event_desc: 事件描述 json。
            execution: 执行方式,"loop"(事件循环线程)/"notify"/"auth"。

        Returns:
            威胁分析报告列表(跳过失败模块)。
        """
        results = await asyncio.gather(
            *(
                self._run_module_pipeline(name, event_desc, execution=execution)
                for name in module_names
            ),
            return_exceptions=True,
        )
        return [report for report in results if isinstance(report, dict)]

    async def _run_auth_subs_pipeline(
        self,
        module_names: list[str],
        event_desc: dict[str, Any],
    ) -> list[dict[str, Any]]:
        """执行 auth 模式订阅模块的流水线(含超时控制),返回报告列表。

        各 auth 模块并发提交并各自等待,对每个模块使用 asyncio.wait_for 控制
        超时:模块之间不逐个累加等待,总等待上界为单个模块的上界。
        分析始终提交到模块工作线程执行,事件循环不被阻塞,因此超时定时器
        始终生效:每个模块的等待上界为该模块当前正在执行的一个分析 +
        自身的分析。超时后按模块的 auth_timeout_policy(默认 allow)生成默认
        报告,被取消的分析若仍在排队则不再执行,正在执行的则允许跑完(结果丢弃)。
        该模块 auth 待处理数(排队 + 执行中)达到 max_pending 时不再入队,
        直接按同一默认策略返回,不等待工作线程。

        Args:
            module_names: auth 模式检测模块名列表。
            event_desc: 事件描述 json。

        Returns:
            威胁分析报告列表(含超时后生成的默认报告)。
        """
        timeout = self._config.auth_timeout

        async def _run_with_timeout(module_name: str) -> dict[str, Any] | None:
            try:
                return await asyncio.wait_for(
                    self._run_module_pipeline(
                        module_name, event_desc, execution=EXECUTION_AUTH
                    ),
                    timeout=timeout,
                )
            except TimeoutError:
                logger.warning(
                    "auth 模式检测超时,按默认策略返回: "
                    "module_name=%s, timeout=%ss",
                    module_name,
                    timeout,
                )
                return self._make_timeout_report(module_name, event_desc)

        results = await asyncio.gather(
            *(_run_with_timeout(module_name) for module_name in module_names),
            return_exceptions=True,
        )
        return [report for report in results if isinstance(report, dict)]

    def _make_timeout_report(
        self,
        module_name: str,
        event_desc: dict[str, Any],
    ) -> dict[str, Any]:
        """根据检测模块的 auth_timeout_policy 生成默认报告。

        从 module.yaml 的 auth_timeout_policy 字段读取策略(默认 allow),
        生成对应的威胁分析报告。auth 超时与 auth 待处理数达到 max_pending
        两种情况均使用该默认报告。

        Args:
            module_name: 检测模块名。
            event_desc: 事件描述 json。

        Returns:
            超时默认报告 dict。
        """
        module = self._module_manager.get_module(module_name)
        module_config = getattr(module, "config", {}) or {}
        policy = module_config.get("auth_timeout_policy", "allow")
        aux_ids = event_desc.get("aux_ids", {})
        event_node = event_desc.get("event_node", {})
        analytic_type_id = module_config.get("analytic_type_id", 0)

        if policy == "reject":
            return {
                "has_risk": True,
                "risk_level": "high",
                "risk_type": "auth_timeout_reject",
                "risk_score": 75.0,
                "confidence": 1.0,
                "detected_threats": ["auth_timeout"],
                "recommended_actions": ["block"],
                "evidence": {
                    "reason": f"auth timeout, policy=reject, module={module_name}",
                },
                "module_name": module_name,
                "aux_ids": aux_ids,
                "event_node": event_node,
                "analytic_type_id": analytic_type_id,
            }
        # 默认 allow 策略
        return {
            "has_risk": False,
            "risk_level": "safe",
            "risk_type": "auth_timeout_allow",
            "risk_score": 0.0,
            "confidence": 0.0,
            "detected_threats": [],
            "recommended_actions": ["log"],
            "evidence": {
                "reason": f"auth timeout, policy=allow, module={module_name}",
            },
            "module_name": module_name,
            "aux_ids": aux_ids,
            "event_node": event_node,
            "analytic_type_id": analytic_type_id,
        }

    async def _run_module_pipeline(
        self,
        module_name: str,
        event_desc: dict[str, Any],
        *,
        execution: str = EXECUTION_LOOP,
    ) -> dict[str, Any] | None:
        """执行单个检测模块的流水线:建模→分析→存储→呈现。

        建模 + 分析(纯 CPU 计算)的执行位置由 execution 决定:
        - "loop":在事件循环线程上直接同步调用(默认,兼容直接调用方);
        - "notify":notify 模式。模块 detection_execution 为 worker_thread 时
          提交到该模块独占的工作线程(按会话路由键 FIFO、跨会话 auth 优先),
          该模块 notify 待处理数(排队 + 执行中)达到 max_pending 时
          跳过本次分析;否则与 "loop" 相同;
        - "auth":auth 模式,始终提交到该模块独占的工作线程,
          保证 asyncio.wait_for 的 auth_timeout 定时器能够触发;
          该模块 auth 待处理数达到 max_pending 时不再入队,立即返回默认报告。
        notify 与 auth 按模块各自计数、共用 max_pending 上限;名额在 finally
        中释放,超时取消的 auth 任务同样释放(其已开始的分析在工作线程继续
        跑完,结果丢弃)。
        任一步骤异常时记录日志并跳过该模块,不影响其他模块的执行。
        建模或分析失败时返回 None;存储或呈现失败时仍返回已产出的报告。
        模块启用 report_only_risks 时,无风险报告仍用于聚合,
        但跳过模块结果存储和 OCSF 呈现。

        Args:
            module_name: 检测模块名。
            event_desc: 事件描述 json,包含 event_node、aux_ids、trace 等字段。
            execution: 建模 + 分析的执行方式,取值 "loop" / "notify" / "auth"。

        Returns:
            威胁分析报告(简化格式);建模或分析失败时返回 None;
            auth 待处理数达限时返回按 auth_timeout_policy 生成的默认报告。
        """
        module = self._module_manager.get_module(module_name)
        if module is None:
            logger.warning("未找到检测模块: module_name=%s", module_name)
            return None

        # 数据建模 + 威胁分析:按执行方式选择在事件循环线程直接调用,
        # 或提交到模块独占的工作线程(auth 一律走工作线程,notify 由模块决定)
        if execution == EXECUTION_AUTH or self._module_uses_worker_thread(module):
            # execution 取值即订阅模式名(notify / auth),直接作为计数键
            counters = self._pending.setdefault(module_name, {})
            pending = counters.get(execution, 0)
            max_pending = self._config.max_pending
            if pending >= max_pending:
                # notify 与 auth 各自计数、共用上限:notify 达限时跳过本次分析;
                # auth 达限时不再入队,立即按 auth_timeout_policy 返回默认报告
                if execution == EXECUTION_AUTH:
                    logger.warning(
                        "auth 待处理任务已达上限,按默认策略返回: "
                        "module_name=%s pending=%s max=%s",
                        module_name,
                        pending,
                        max_pending,
                    )
                    return self._make_timeout_report(module_name, event_desc)
                logger.warning(
                    "notify 待处理任务已达上限,跳过分析: module_name=%s pending=%s max=%s",
                    module_name,
                    pending,
                    max_pending,
                )
                return None
            counters[execution] = pending + 1
            priority = PRIORITY_AUTH if execution == EXECUTION_AUTH else PRIORITY_NOTIFY
            try:
                outcome = await self._analyze_on_worker(
                    module_name, module, event_desc, priority
                )
            finally:
                counters[execution] -= 1
        else:
            outcome = self._build_and_analyze(module_name, module, event_desc)

        stage, _model_data, report = outcome
        if stage != "ok":
            # 建模/分析失败或工作线程等待失败,日志已在对应位置记录
            return None

        # 校验报告类型
        if not isinstance(report, dict):
            logger.warning(
                "威胁分析报告非 dict 类型,跳过该模块: module_name=%s, type=%s",
                module_name,
                type(report).__name__,
            )
            return None

        # 丰富报告:注入 aux_ids 和 module_name(若插件未提供)
        # aux_ids 来自事件描述,用于呈现模块关联构建 OCSF 报告
        aux_ids = event_desc.get("aux_ids", {})
        report.setdefault("aux_ids", aux_ids)
        # 注入 event_node 供呈现模块构建 OCSF 报告
        event_node = event_desc.get("event_node", {})
        report.setdefault("event_node", event_node)
        # 注入事件时刻(若插件未提供):result_store 按 timestamp 做 TTL 清理,
        # 缺失时回退 0.0 会导致报告被立即误删(数据生命周期 P1 修复)
        if isinstance(event_node, dict):
            report.setdefault("timestamp", event_node.get("timestamp", 0.0))
        # module_name 设为检测模块名(若插件未提供或为空字符串)
        if not report.get("module_name"):
            report["module_name"] = module_name
        report.setdefault("recommended_actions", [])
        # 注入 analytic_type_id(从 module.config 读取,供 OCSF 构建 analytic 对象)
        # analytic_type_id 在 module.yaml 顶层声明,表示检测模块的分析类型
        module_config = getattr(module, "config", {}) or {}
        if isinstance(module_config, dict):
            analytic_type_id = module_config.get("analytic_type_id", 0)
            if isinstance(analytic_type_id, int):
                report.setdefault("analytic_type_id", analytic_type_id)

        # 可选的模块级输出策略:分析仍然已完成,报告也仍返回给聚合层,
        # 但无风险结果不写入模块结果库,也不生成 OCSF 威胁日志。
        # 默认为 False,保持其他检测模块的现有审计行为。
        report_only_risks = (
            isinstance(module_config, dict)
            and module_config.get("report_only_risks", False) is True
        )
        if report_only_risks and not report.get("has_risk", False):
            logger.debug(
                "无风险报告不上报: module_name=%s", module_name
            )
            return report

        # 存储持久化(失败不影响后续呈现和聚合)
        try:
            storage = self._module_manager.get_storage(module_name)
            if storage is not None:
                await storage.result_store.record_event(report)
        except Exception:
            logger.exception(
                "存储持久化失败: module_name=%s", module_name
            )

        # 呈现输出(流水线最后一步,失败不影响聚合)
        try:
            await self._presentation.render(report)
        except Exception:
            logger.exception(
                "呈现输出失败: module_name=%s", module_name
            )

        return report

    def _aggregate_reports(self, reports: list[dict]) -> RiskAssessment:
        """聚合多检测模块报告为 RiskAssessment。

        按文档 7.10 节聚合策略:
        1. 取最高风险等级(safe < low < medium < high < critical)
        2. 合并 detected_threats(去重保序)
        3. 合并 recommended_actions(去重保序)
        4. 合并 evidence(以模块名为 key)
        5. risk_score 取最高
        6. confidence 取最高风险等级报告的 confidence

        Args:
            reports: 威胁分析报告列表(简化格式)。

        Returns:
            聚合后的 RiskAssessment。空列表返回无风险结果。
        """
        if not reports:
            return RiskAssessment()

        max_risk_level = RiskLevel.SAFE
        # 最高风险等级的报告,用于取 risk_type 和 confidence
        max_level_report: dict | None = None
        max_risk_score = 0.0
        has_risk = False
        detected_threats: list[str] = []
        recommended_actions: list[str] = []
        evidence: dict[str, Any] = {}

        for report in reports:
            if not isinstance(report, dict):
                continue

            # 解析风险等级
            risk_level_str = report.get("risk_level", "safe")
            risk_level = self._parse_risk_level(risk_level_str)

            # 取最高风险等级,记录对应报告(首个最高等级报告优先)
            if max_level_report is None or risk_level > max_risk_level:
                max_risk_level = risk_level
                max_level_report = report

            # has_risk:任一报告有风险即为有风险
            if report.get("has_risk", False):
                has_risk = True

            # risk_score 取最高
            score = report.get("risk_score", 0.0)
            if isinstance(score, (int, float)) and score > max_risk_score:
                max_risk_score = float(score)

            # 合并 detected_threats(去重保序)
            for threat in report.get("detected_threats", []):
                if isinstance(threat, str) and threat not in detected_threats:
                    detected_threats.append(threat)

            # 合并 recommended_actions(去重保序)
            for action in report.get("recommended_actions", []):
                if isinstance(action, str) and action not in recommended_actions:
                    recommended_actions.append(action)

            # 合并 evidence(以模块名为 key,仅收录非空证据)
            module_name = report.get("module_name", "")
            ev = report.get("evidence", {})
            if isinstance(ev, dict) and ev:
                evidence[module_name] = ev

        # 若任一报告的风险等级高于 SAFE,则 has_risk 为 True
        if max_risk_level > RiskLevel.SAFE:
            has_risk = True

        # confidence 和 risk_type 取最高风险等级报告的值
        confidence = 0.0
        risk_type = ""
        if max_level_report is not None:
            conf = max_level_report.get("confidence", 0.0)
            if isinstance(conf, (int, float)):
                confidence = float(conf)
            risk_type = max_level_report.get("risk_type", "")

        # recommended_actions 为空时默认 ["log"]
        if not recommended_actions:
            recommended_actions = ["log"]

        return RiskAssessment(
            has_risk=has_risk,
            risk_level=max_risk_level,
            risk_type=risk_type,
            risk_score=max_risk_score,
            confidence=confidence,
            detected_threats=detected_threats,
            recommended_actions=recommended_actions,
            evidence=evidence,
        )

    @staticmethod
    def _parse_risk_level(risk_level_str: str) -> RiskLevel:
        """将风险等级字符串解析为 RiskLevel 枚举。

        未知值回退为 SAFE,保证聚合流程对异常输入的健壮性。

        Args:
            risk_level_str: 风险等级字符串,如 "high"、"safe"。

        Returns:
            对应的 RiskLevel 枚举值。
        """
        try:
            return RiskLevel(risk_level_str)
        except ValueError:
            logger.warning(
                "未知风险等级字符串,回退为 SAFE: risk_level=%s",
                risk_level_str,
            )
            return RiskLevel.SAFE
