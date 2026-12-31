# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""AgentSSAS 聚合事件栈管理模块。

维护聚合栈,基础事件按到达顺序入栈;
当遇到结束事件(tool_output / llm_output / invoke_end)时,
从栈顶弹出相关节点,合并为对应的聚合事件(one_toolcall_event /
one_llmcall_event / one_interaction_event)。

同时维护有界的活跃会话表:会话因容量淘汰、空闲超时或宿主上报 session_end
而离开会话表时,若其在途交互(栈中仍有 invoke_start)尚未结束,则合成带
end_reason 标记的 one_interaction_event,再清理该会话的全部栈事件。
"""

from __future__ import annotations

import logging
from collections import OrderedDict
from typing import NamedTuple

from agent_ssas.core.framework.config.settings import (
    DEFAULT_MAX_CACHED_AGGREGATION_SESSIONS,
)
from agent_ssas.core.framework.core_types.event import (
    CURRENT_EVENT_VERSION,
    END_REASON_EVICTED,
    END_REASON_IDLE_TIMEOUT,
    END_REASON_NORMAL,
    END_REASON_SESSION_END,
    UnifiedEvent,
)

logger = logging.getLogger(__name__)


class _TrackedSession(NamedTuple):
    """活跃会话表中单个会话的跟踪状态。"""

    trace_id: str  # 最近一次 trace_id(trace 切换时据此清理旧 trace 事件)
    last_seen: float  # 最近一次事件时间戳(空闲超时判定依据)


class EventAggregator:
    """聚合事件栈管理器。

    维护一个聚合栈,基础事件按到达顺序入栈;
    遇到结束事件时触发聚合,生成对应的聚合事件。
    聚合事件通过 aggregate 方法返回(当聚合发生时,返回聚合事件 dict 列表)。

    聚合事件类型与触发条件(见文档 5.8.3 节):
    - one_toolcall_event: 收到 tool_output 时触发(合并 tool_input + tool_output)
    - one_llmcall_event: 收到 llm_output 时触发(合并 llm_input + llm_output + 其间的工具调用)
    - one_interaction_event: 收到 invoke_end 时触发(合并整个 interaction 的所有事件)

    会话生命周期(不依赖 session_end 事件,session_end 为增强信号):
    - 活跃会话表容量为 max_cached_aggregation_sessions(与 preprocessor 聚合结构
      缓存、IDManager 序号池共用同一配置),超出时淘汰最久未活跃的会话;
    - 可选空闲超时 session_idle_timeout(秒,默认 0 关闭),以事件时间戳懒判定;
    - 会话离开活跃表(淘汰/空闲超时/session_end)时,若栈中仍有该会话的
      invoke_start,则为每个在途交互合成一条 one_interaction_event
      (output_content 为空,end_reason 分别为 evicted / idle_timeout / session_end),
      完备会话(无在途交互)不产生聚合事件;随后清理该会话全部栈事件。
    """

    def __init__(
        self,
        max_cached_aggregation_sessions: int = DEFAULT_MAX_CACHED_AGGREGATION_SESSIONS,
        session_idle_timeout: float = 0.0,
    ) -> None:
        # 聚合栈,存储基础事件的 UnifiedEvent(按到达顺序)
        self._stack: list[UnifiedEvent] = []
        # 有界活跃会话 LRU: session_id -> 跟踪状态(最近 trace_id / 最近活跃时间)
        self._active_session_traces: OrderedDict[str, _TrackedSession] = OrderedDict()
        self._max_cached_aggregation_sessions = max_cached_aggregation_sessions
        # 聚合会话空闲超时(秒),<= 0 表示关闭
        self._session_idle_timeout = session_idle_timeout
        # 累计因会话离开活跃表(淘汰/空闲超时/session_end)而从栈中移除的事件数
        self._evicted_inflight_event_count = 0

    @property
    def evicted_inflight_event_count(self) -> int:
        """累计被移除的在途事件数(用于判断是否需要调大 max_cached_aggregation_sessions)。"""
        return self._evicted_inflight_event_count

    def push(self, unified: UnifiedEvent) -> None:
        """基础事件入栈。

        将解析后的基础事件 UnifiedEvent 压入聚合栈,
        等待对应的结束事件到达时触发聚合。

        参数 unified: 解析后的基础事件。
        """
        self._stack.append(unified)

    def aggregate(self, unified: UnifiedEvent) -> list[dict]:
        """根据结束事件触发聚合,返回生成的聚合事件列表。

        当传入的是结束事件(tool_output / llm_output / invoke_end)时,
        从栈中弹出相关节点,合并为聚合事件。
        非结束事件不触发聚合,返回空列表。

        此外,本方法还负责会话跟踪与生命周期处理,其产生的聚合事件
        (end_reason 非空)排在当前事件自身触发的聚合事件之前返回:
        - 更新当前会话在活跃会话表中的位置,容量超出时淘汰最旧会话;
        - 收到 session_end 时结束该会话并从活跃表移除;
        - 开启空闲超时时,先结束已空闲超时的其他会话。

        参数 unified: 当前到达的基础事件。

        返回: 生成的聚合事件 dict 列表(可能为空)。
        """
        event_type = unified.event_node.event_type
        session_results = self._expire_idle_sessions(unified)
        if event_type == "session_end":
            return session_results + self._handle_session_end(unified)

        session_results += self._track_session(unified)
        if event_type == "invoke_start":
            self._prune_stale_interactions(unified)
            return session_results
        if event_type == "tool_output":
            return session_results + self._aggregate_toolcall(unified)
        if event_type == "llm_output":
            return session_results + self._aggregate_llmcall(unified)
        if event_type == "invoke_end":
            return session_results + self._aggregate_interaction(unified)
        return session_results

    def _track_session(self, current: UnifiedEvent) -> list[dict]:
        """维护有界活跃会话 LRU，并在 trace 切换/会话淘汰时清理旧事件。

        每次事件不再全量扫描共享栈；只有会话 trace 发生变化或最旧会话
        被淘汰时才扫描对应会话事件，避免中断后不再恢复的会话无限累积。
        被淘汰会话若仍有在途交互,返回其合成的 end_reason="evicted" 聚合事件。
        """
        session_id = current.event_node.session_id
        trace_id = current.trace.trace_id
        if not session_id:
            return []
        previous = self._active_session_traces.pop(session_id, None)
        self._active_session_traces[session_id] = _TrackedSession(
            trace_id, current.event_node.timestamp,
        )
        if previous is not None:
            if trace_id and previous.trace_id != trace_id:
                removed = self._prune_session_events(
                    session_id,
                    keep_trace_id=trace_id,
                )
                if removed:
                    logger.debug(
                        "aggregator session %s trace switched %s -> %s, "
                        "removed %d stale event(s)",
                        session_id, previous.trace_id, trace_id, removed,
                    )
            return []
        if len(self._active_session_traces) > self._max_cached_aggregation_sessions:
            evicted_session_id, _ = self._active_session_traces.popitem(last=False)
            return self._finalize_session(evicted_session_id, END_REASON_EVICTED)
        return []

    def _handle_session_end(self, end_event: UnifiedEvent) -> list[dict]:
        """宿主上报 session_end:结束该会话的在途交互并释放其活跃表条目。"""
        session_id = end_event.event_node.session_id
        self._active_session_traces.pop(session_id, None)
        if not session_id:
            return []
        return self._finalize_session(session_id, END_REASON_SESSION_END)

    def _expire_idle_sessions(self, current: UnifiedEvent) -> list[dict]:
        """结束空闲超过 session_idle_timeout 的会话(懒触发,以事件时间戳判定)。

        当前事件所属会话刚收到事件,不再视为空闲;未开启空闲超时时直接返回。
        """
        if self._session_idle_timeout <= 0:
            return []
        current_session_id = current.event_node.session_id
        now = current.event_node.timestamp
        results: list[dict] = []
        for session_id, tracked in list(self._active_session_traces.items()):
            if session_id == current_session_id:
                continue
            if now - tracked.last_seen <= self._session_idle_timeout:
                continue
            self._active_session_traces.pop(session_id, None)
            results.extend(self._finalize_session(session_id, END_REASON_IDLE_TIMEOUT))
        return results

    def _finalize_session(self, session_id: str, end_reason: str) -> list[dict]:
        """结束离开活跃表的会话:为在途交互合成聚合事件,并清理其全部栈事件。

        只为栈中仍有 invoke_start 的交互合成 one_interaction_event(output_content
        为空、end_reason 为传入值);完备会话没有在途交互,不产生聚合事件,
        仅清理零散残留事件并记录日志,对下游透明。

        参数:
            session_id: 离开活跃表的会话 ID。
            end_reason: 合成事件的结束原因(END_REASON_* 常量)。

        返回: 合成的 one_interaction_event dict 列表(可能为空)。
        """
        session_events = [
            (index, event)
            for index, event in enumerate(self._stack)
            if event.event_node.session_id == session_id
        ]
        if not session_events:
            return []

        aggregated: list[dict] = []
        for start_index, start_event in session_events:
            node = start_event.event_node
            if node.event_type != "invoke_start":
                continue
            trace_id = start_event.trace.trace_id
            end_time = node.timestamp
            for _index, other in session_events:
                other_node = other.event_node
                if (
                    other_node.interaction_seq == node.interaction_seq
                    and other.trace.trace_id == trace_id
                ):
                    end_time = max(end_time, other_node.timestamp)
            aggregated.append(self._build_interaction_event(
                contents=(node.input_content, ""),
                time_range=(node.timestamp, end_time),
                llm_calls=self._collect_llm_calls(
                    start_index, session_id, node.interaction_seq, trace_id,
                ),
                aux_ids=self._build_aux_ids(start_event),
                end_reason=end_reason,
            ))

        self._prune_session_events(session_id)
        removed = len(session_events)
        self._evicted_inflight_event_count += removed
        logger.info(
            "aggregator released session %s (end_reason=%s): "
            "finalized %d in-flight interaction(s), removed %d stack event(s)",
            session_id, end_reason, len(aggregated), removed,
        )
        return aggregated

    def _prune_session_events(
        self,
        session_id: str,
        keep_trace_id: str | None = None,
    ) -> int:
        """清理指定会话的事件，可按 trace_id 保留当前 trace 的事件，返回移除数。"""
        retained: list[UnifiedEvent] = []
        removed = 0
        for event in self._stack:
            if event.event_node.session_id != session_id:
                retained.append(event)
                continue
            if keep_trace_id is not None and event.trace.trace_id == keep_trace_id:
                retained.append(event)
                continue
            removed += 1
        self._stack = retained
        return removed

    def _prune_stale_interactions(self, start_event: UnifiedEvent) -> None:
        """新交互开始时清理同一会话中更早的未完成交互事件。

        序号池淘汰后 interaction_seq 可能重用（例如从 0 重新开始），
        因此不能只按 ``interaction_seq <`` 比较，必须清理本次
        invoke_start 之前同一会话的所有交互事件。
        """
        node = start_event.event_node
        if node.interaction_seq < 0:
            return
        start_index = -1
        for i in range(len(self._stack) - 1, -1, -1):
            if self._stack[i] is start_event:
                start_index = i
                break
        boundary = start_index if start_index >= 0 else len(self._stack)
        retained: list[UnifiedEvent] = []
        for index, event in enumerate(self._stack):
            if index >= boundary:
                retained.append(event)
                continue
            event_node = event.event_node
            if event_node.session_id != node.session_id:
                retained.append(event)
                continue
            if event_node.interaction_seq < 0:
                retained.append(event)
                continue
        self._stack = retained

    def _latest_invoke_start_index(
        self,
        session_id: str,
        interaction_seq: int,
        trace_id: str,
    ) -> int:
        """返回栈中当前交互最近一次 invoke_start 的下标，不存在时返回 -1。"""
        for i in range(len(self._stack) - 1, -1, -1):
            event = self._stack[i]
            node = event.event_node
            if node.event_type != "invoke_start":
                continue
            if node.session_id != session_id:
                continue
            if node.interaction_seq != interaction_seq:
                continue
            if event.trace.trace_id != trace_id:
                continue
            return i
        return -1

    def _remove_interaction_events(
        self,
        session_id: str,
        interaction_seq: int,
        start_index: int = 0,
        llm_call_seq: int | None = None,
        trace_id: str | None = None,
    ) -> None:
        """移除指定会话、交互（及可选 LLM 调用）在起始下标之后的事件。"""
        retained: list[UnifiedEvent] = []
        for index, event in enumerate(self._stack):
            if index < start_index:
                retained.append(event)
                continue
            event_node = event.event_node
            if event_node.session_id != session_id:
                retained.append(event)
                continue
            if trace_id is not None and event.trace.trace_id != trace_id:
                retained.append(event)
                continue
            if event_node.interaction_seq != interaction_seq:
                retained.append(event)
                continue
            if llm_call_seq is not None and event_node.llm_call_seq != llm_call_seq:
                retained.append(event)
                continue
        self._stack = retained

    def _aggregate_toolcall(self, end_event: UnifiedEvent) -> list[dict]:
        """聚合一次工具调用,生成 one_toolcall_event。

        从栈中查找同一 tool_call_seq 的 tool_input 事件,
        合并输入和输出内容,生成 one_toolcall_event。

        参数 end_event: tool_output 结束事件。

        返回: 包含一个 one_toolcall_event dict 的列表。
        """
        end_node = end_event.event_node
        tool_call_seq = end_node.tool_call_seq
        node_id = end_node.node_id
        trace_id = end_event.trace.trace_id
        invoke_start_index = self._latest_invoke_start_index(
            end_node.session_id, end_node.interaction_seq, trace_id,
        )
        search_floor = invoke_start_index + 1 if invoke_start_index >= 0 else 0

        # 从栈中查找本次 invoke_start 之后、同一会话/交互/LLM 调用的 tool_input
        start_event = None
        start_index = -1
        for i in range(len(self._stack) - 1, search_floor - 1, -1):
            event = self._stack[i]
            node = event.event_node
            if node.event_type != "tool_input":
                continue
            if node.tool_call_seq != tool_call_seq:
                continue
            if node.session_id != end_node.session_id:
                continue
            if node.interaction_seq != end_node.interaction_seq:
                continue
            if node.llm_call_seq != end_node.llm_call_seq:
                continue
            if event.trace.trace_id != trace_id:
                continue
            start_event = event
            start_index = i
            break

        # 构建 one_toolcall_event
        if start_event is not None:
            input_content = start_event.event_node.input_content
            tool_name = start_event.event_node.action_name
            start_time = start_event.event_node.timestamp
        else:
            input_content = ""
            tool_name = end_event.event_node.action_name
            start_time = end_event.event_node.timestamp

        end_time = end_event.event_node.timestamp
        aggregated = self._build_toolcall_event(
            node_id=node_id,
            tool_name=tool_name,
            contents=(input_content, end_event.event_node.output_content),
            time_range=(start_time, end_time),
            aux_ids=self._build_aux_ids(end_event),
        )

        # 从栈中移除已聚合的 tool_input
        if start_index >= 0:
            self._stack.pop(start_index)

        return [aggregated]

    def _aggregate_llmcall(self, end_event: UnifiedEvent) -> list[dict]:
        """聚合一次 LLM 调用,生成 one_llmcall_event。

        从栈中查找同一 llm_call_seq 的 llm_input 事件和其间的工具调用,
        合并为 one_llmcall_event。

        参数 end_event: llm_output 结束事件。

        返回: 包含一个 one_llmcall_event dict 的列表。
        """
        end_node = end_event.event_node
        llm_call_seq = end_node.llm_call_seq
        session_id = end_node.session_id
        interaction_seq = end_node.interaction_seq
        node_id = end_node.node_id
        trace_id = end_event.trace.trace_id
        invoke_start_index = self._latest_invoke_start_index(
            session_id, interaction_seq, trace_id,
        )
        search_floor = invoke_start_index + 1 if invoke_start_index >= 0 else 0

        # 只在本交互本次 invoke_start 之后查找同一 trace 的 llm_input，
        # 避免序号重用/重置后把上次中断的旧输入配到本次输出。
        start_index = -1
        tool_calls: list[dict] = []
        for i in range(len(self._stack) - 1, search_floor - 1, -1):
            event = self._stack[i]
            node = event.event_node
            if node.event_type != "llm_input":
                continue
            if node.llm_call_seq != llm_call_seq:
                continue
            if node.session_id != session_id:
                continue
            if node.interaction_seq != interaction_seq:
                continue
            if event.trace.trace_id != trace_id:
                continue
            start_index = i
            break

        if start_index >= 0:
            start_event = self._stack[start_index]
            input_content = start_event.event_node.input_content
            start_time = start_event.event_node.timestamp
            # 收集本交互本 LLM 调用期间的 tool_input/tool_output 事件
            for j in range(start_index + 1, len(self._stack)):
                stack_node = self._stack[j].event_node
                if stack_node.event_type not in ("tool_input", "tool_output"):
                    continue
                if stack_node.session_id != session_id:
                    continue
                if stack_node.interaction_seq != interaction_seq:
                    continue
                if stack_node.llm_call_seq != llm_call_seq:
                    continue
                if self._stack[j].trace.trace_id != trace_id:
                    continue
                if stack_node.tool_call_seq >= 0:
                    tool_calls.append(self._build_toolcall_event(
                        node_id=stack_node.node_id,
                        tool_name=stack_node.action_name,
                        contents=(stack_node.input_content, stack_node.output_content),
                        time_range=(stack_node.timestamp, stack_node.timestamp),
                        aux_ids=self._build_aux_ids(self._stack[j]),
                    ))
        else:
            input_content = ""
            start_time = end_event.event_node.timestamp

        aggregated = self._build_llmcall_event(
            node_id=node_id,
            contents=(input_content, end_event.event_node.output_content),
            time_range=(start_time, end_event.event_node.timestamp),
            tool_calls=tool_calls,
            aux_ids=self._build_aux_ids(end_event),
        )

        # 只移除本会话本交互本次 LLM 调用已聚合的事件，保留其他在途事件
        if start_index >= 0:
            self._remove_interaction_events(
                session_id=session_id,
                interaction_seq=interaction_seq,
                start_index=start_index,
                llm_call_seq=llm_call_seq,
                trace_id=trace_id,
            )

        return [aggregated]

    def _find_invoke_start(
        self,
        session_id: str,
        interaction_seq: int,
        trace_id: str,
    ) -> tuple[int, str, float]:
        """在栈中查找同一会话/交互/trace 的 invoke_start。

        返回: (栈下标, 用户输入 input_content, 开始时间戳);未找到时下标为 -1,
            input_content 为空串,开始时间戳为 0.0。
        """
        for i in range(len(self._stack) - 1, -1, -1):
            event = self._stack[i]
            node = event.event_node
            if node.event_type != "invoke_start":
                continue
            if node.interaction_seq != interaction_seq:
                continue
            if node.session_id != session_id:
                continue
            if event.trace.trace_id != trace_id:
                continue
            return i, node.input_content, node.timestamp
        return -1, "", 0.0

    def _collect_llm_calls(
        self,
        start_index: int,
        session_id: str,
        interaction_seq: int,
        trace_id: str,
    ) -> list[dict]:
        """收集 start_index 之后同一会话/交互/trace 的 llm_output,构建 LLM 调用序列。"""
        llm_calls: list[dict] = []
        for j in range(start_index + 1, len(self._stack)):
            stack_event = self._stack[j]
            stack_node = stack_event.event_node
            if stack_node.event_type != "llm_output":
                continue
            if stack_node.session_id != session_id:
                continue
            if stack_node.interaction_seq != interaction_seq:
                continue
            if stack_event.trace.trace_id != trace_id:
                continue
            llm_calls.append(self._build_llmcall_event(
                node_id=stack_node.node_id,
                contents=("", stack_node.output_content),
                time_range=(stack_node.timestamp, stack_node.timestamp),
                tool_calls=[],
                aux_ids=self._build_aux_ids(stack_event),
            ))
        return llm_calls

    def _aggregate_interaction(
        self, end_event: UnifiedEvent, end_reason: str = END_REASON_NORMAL,
    ) -> list[dict]:
        """聚合一个 interaction,生成 one_interaction_event。

        从栈中查找同一 interaction_seq 的 invoke_start 和其间的事件,
        合并为 one_interaction_event。

        参数:
            end_event: invoke_end 结束事件。
            end_reason: 结束原因标记(真实 invoke_end 聚合时为空串)。

        返回: 包含一个 one_interaction_event dict 的列表。
        """
        end_node = end_event.event_node
        interaction_seq = end_node.interaction_seq
        session_id = end_node.session_id
        trace_id = end_event.trace.trace_id

        start_index, input_content, start_time = self._find_invoke_start(
            session_id, interaction_seq, trace_id,
        )
        llm_calls: list[dict] = []
        if start_index >= 0:
            llm_calls = self._collect_llm_calls(
                start_index, session_id, interaction_seq, trace_id,
            )
        else:
            start_time = end_node.timestamp

        aggregated = self._build_interaction_event(
            contents=(input_content, end_node.output_content),
            time_range=(start_time, end_node.timestamp),
            llm_calls=llm_calls,
            aux_ids=self._build_aux_ids(end_event),
            end_reason=end_reason,
        )

        # 只移除本会话本交互已聚合的事件；缺少 invoke_start 的异常结束也定向清理
        cleanup_from = max(start_index, 0)
        self._remove_interaction_events(
            session_id=session_id,
            interaction_seq=interaction_seq,
            start_index=cleanup_from,
            trace_id=trace_id,
        )

        return [aggregated]

    @staticmethod
    def _build_aux_ids(event: UnifiedEvent) -> dict:
        """构建聚合事件的 aux_ids 子结构。

        参数 event: 触发聚合的结束事件。

        返回: 包含 interaction_seq、session_id、agent_id、trace_id 等的 dict。
        """
        return {
            "interaction_seq": event.event_node.interaction_seq,
            "session_id": event.event_node.session_id,
            "agent_id": event.event_node.agent_id,
            "trace_id": event.trace.trace_id,
            "llm_call_seq": event.event_node.llm_call_seq,
            "tool_call_seq": event.event_node.tool_call_seq,
            "tool_call_id": event.event_node.tool_call_id,
        }

    @staticmethod
    def _build_toolcall_event(
        node_id: str,
        tool_name: str,
        contents: tuple[str, str],
        time_range: tuple[float, float],
        aux_ids: dict,
    ) -> dict:
        """构建 one_toolcall_event 聚合事件 dict。

        参数:
            node_id: 节点唯一标识。
            tool_name: 工具名称。
            contents: (输入参数, 执行结果) 二元组。
            time_range: (开始时间戳, 结束时间戳) 二元组。
            aux_ids: 辅助 ID 子结构。

        返回: one_toolcall_event dict。
        """
        input_content, output_content = contents
        start_time, end_time = time_range
        return {
            "event_type": "one_toolcall_event",
            "event_version": CURRENT_EVENT_VERSION,
            "aux_ids": aux_ids,
            "node_id": node_id,
            "tool_name": tool_name,
            "input_content": input_content,
            "output_content": output_content,
            "start_time": start_time,
            "end_time": end_time,
            "duration": end_time - start_time if end_time >= start_time else 0.0,
        }

    @staticmethod
    def _build_llmcall_event(
        node_id: str,
        contents: tuple[str, str],
        time_range: tuple[float, float],
        tool_calls: list[dict],
        aux_ids: dict,
    ) -> dict:
        """构建 one_llmcall_event 聚合事件 dict。

        参数:
            node_id: 节点唯一标识。
            contents: (模型输入 messages, 模型输出 response) 二元组。
            time_range: (开始时间戳, 结束时间戳) 二元组。
            tool_calls: 工具调用序列。
            aux_ids: 辅助 ID 子结构。

        返回: one_llmcall_event dict。
        """
        input_content, output_content = contents
        start_time, end_time = time_range
        return {
            "event_type": "one_llmcall_event",
            "event_version": CURRENT_EVENT_VERSION,
            "aux_ids": aux_ids,
            "node_id": node_id,
            "input_content": input_content,
            "output_content": output_content,
            "start_time": start_time,
            "end_time": end_time,
            "duration": end_time - start_time if end_time >= start_time else 0.0,
            "tool_calls": tool_calls,
        }

    @staticmethod
    def _build_interaction_event(
        contents: tuple[str, str],
        time_range: tuple[float, float],
        llm_calls: list[dict],
        aux_ids: dict,
        end_reason: str = END_REASON_NORMAL,
    ) -> dict:
        """构建 one_interaction_event 聚合事件 dict。

        参数:
            contents: (用户输入, Agent 输出) 二元组。
            time_range: (开始时间戳, 结束时间戳) 二元组。
            llm_calls: LLM 调用序列。
            aux_ids: 辅助 ID 子结构。
            end_reason: 结束原因标记,空串表示真实 invoke_end 正常聚合,
                evicted / idle_timeout / session_end 表示系统合成结束。

        返回: one_interaction_event dict。
        """
        input_content, output_content = contents
        start_time, end_time = time_range
        return {
            "event_type": "one_interaction_event",
            "event_version": CURRENT_EVENT_VERSION,
            "aux_ids": aux_ids,
            "input_content": input_content,
            "output_content": output_content,
            "start_time": start_time,
            "end_time": end_time,
            "duration": end_time - start_time if end_time >= start_time else 0.0,
            "llm_calls": llm_calls,
            "end_reason": end_reason,
        }

    def clear(self) -> None:
        """清空聚合栈与活跃会话表(累计淘汰计数保留,便于持续观测)。"""
        self._stack.clear()
        self._active_session_traces.clear()
