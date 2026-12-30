# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""AgentSSAS 聚合事件栈管理模块。

维护聚合栈,基础事件按到达顺序入栈;
当遇到结束事件(tool_output / llm_output / invoke_end)时,
从栈顶弹出相关节点,合并为对应的聚合事件(one_toolcall_event /
one_llmcall_event / one_interaction_event)。
"""

from __future__ import annotations

from collections import OrderedDict

from agent_ssas.core.framework.core_types.event import (
    CURRENT_EVENT_VERSION,
    UnifiedEvent,
)


class EventAggregator:
    """聚合事件栈管理器。

    维护一个聚合栈,基础事件按到达顺序入栈;
    遇到结束事件时触发聚合,生成对应的聚合事件。
    聚合事件通过 parse 方法返回(当聚合发生时,parse 返回聚合事件而非基础事件)。

    聚合事件类型与触发条件(见文档 5.8.3 节):
    - one_toolcall_event: 收到 tool_output 时触发(合并 tool_input + tool_output)
    - one_llmcall_event: 收到 llm_output 时触发(合并 llm_input + llm_output + 其间的工具调用)
    - one_interaction_event: 收到 invoke_end 时触发(合并整个 interaction 的所有事件)
    """

    _MAX_ACTIVE_SESSIONS = 100

    def __init__(self) -> None:
        # 聚合栈,存储基础事件的 UnifiedEvent(按到达顺序)
        self._stack: list[UnifiedEvent] = []
        # 有界活跃会话 LRU: session_id -> 最近一次 trace_id
        self._active_session_traces: OrderedDict[str, str] = OrderedDict()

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

        参数 unified: 当前到达的基础事件。

        返回: 生成的聚合事件 dict 列表(可能为空)。
        """
        event_type = unified.event_node.event_type

        self._track_session(unified)
        if event_type == "invoke_start":
            self._prune_stale_interactions(unified)
            return []
        if event_type == "tool_output":
            return self._aggregate_toolcall(unified)
        if event_type == "llm_output":
            return self._aggregate_llmcall(unified)
        if event_type == "invoke_end":
            return self._aggregate_interaction(unified)
        return []

    def _track_session(self, current: UnifiedEvent) -> None:
        """维护有界活跃会话 LRU，并在 trace 切换/会话淘汰时清理旧事件。

        每次事件不再全量扫描共享栈；只有会话 trace 发生变化或最旧会话
        被淘汰时才扫描对应会话事件，避免中断后不再恢复的会话无限累积。
        """
        session_id = current.event_node.session_id
        trace_id = current.trace.trace_id
        if not session_id:
            return
        previous_trace = self._active_session_traces.pop(session_id, None)
        self._active_session_traces[session_id] = trace_id
        if previous_trace is not None:
            if trace_id and previous_trace != trace_id:
                self._prune_session_events(
                    session_id,
                    keep_trace_id=trace_id,
                )
            return
        if len(self._active_session_traces) > self._MAX_ACTIVE_SESSIONS:
            evicted_session_id, _ = self._active_session_traces.popitem(last=False)
            self._prune_session_events(evicted_session_id)

    def _prune_session_events(
        self,
        session_id: str,
        keep_trace_id: str | None = None,
    ) -> None:
        """清理指定会话的事件，可按 trace_id 保留当前 trace 的事件。"""
        retained: list[UnifiedEvent] = []
        for event in self._stack:
            if event.event_node.session_id != session_id:
                retained.append(event)
                continue
            if keep_trace_id is not None and event.trace.trace_id == keep_trace_id:
                retained.append(event)
                continue
        self._stack = retained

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

    def _aggregate_interaction(self, end_event: UnifiedEvent) -> list[dict]:
        """聚合一个 interaction,生成 one_interaction_event。

        从栈中查找同一 interaction_seq 的所有事件,
        合并为 one_interaction_event。

        参数 end_event: invoke_end 结束事件。

        返回: 包含一个 one_interaction_event dict 的列表。
        """
        end_node = end_event.event_node
        interaction_seq = end_node.interaction_seq
        session_id = end_node.session_id

        # 从栈中查找同一 interaction 的 invoke_start 和其间的事件
        trace_id = end_event.trace.trace_id
        start_index = -1
        llm_calls: list[dict] = []
        input_content = ""
        output_content = end_event.event_node.output_content
        start_time = end_event.event_node.timestamp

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
            start_index = i
            input_content = node.input_content
            start_time = node.timestamp
            break

        # 收集其间同一会话、同一交互的 LLM 调用
        if start_index >= 0:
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

        aggregated = self._build_interaction_event(
            contents=(input_content, output_content),
            time_range=(start_time, end_event.event_node.timestamp),
            llm_calls=llm_calls,
            aux_ids=self._build_aux_ids(end_event),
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
    ) -> dict:
        """构建 one_interaction_event 聚合事件 dict。

        参数:
            contents: (用户输入, Agent 输出) 二元组。
            time_range: (开始时间戳, 结束时间戳) 二元组。
            llm_calls: LLM 调用序列。
            aux_ids: 辅助 ID 子结构。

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
        }

    def clear(self) -> None:
        """清空聚合栈。"""
        self._stack.clear()
