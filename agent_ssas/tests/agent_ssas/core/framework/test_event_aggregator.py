# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""EventAggregator 聚合隔离单元测试。"""

from __future__ import annotations

from agent_ssas.core.framework.core_types.event import EventNode, Trace, UnifiedEvent
from agent_ssas.core.framework.data_preprocessor.event_aggregator import EventAggregator


def _event(
    session_id: str,
    event_type: str,
    *,
    interaction_seq: int = 0,
    llm_call_seq: int = -1,
    tool_call_seq: int = -1,
    input_content: str = "",
    output_content: str = "",
    action_name: str = "",
    trace_id: str | None = None,
) -> UnifiedEvent:
    node = EventNode(
        node_id=(
            f"{session_id}-{event_type}-{interaction_seq}-"
            f"{llm_call_seq}-{tool_call_seq}"
        ),
        node_type=event_type.split("_")[0],
        parent_node_id="",
        next_node_id="",
        session_id=session_id,
        interaction_seq=interaction_seq,
        event_type=event_type,
        action_name=action_name,
        input_content=input_content,
        output_content=output_content,
        llm_call_seq=llm_call_seq,
        tool_call_seq=tool_call_seq,
    )
    return UnifiedEvent(
        event_node=node,
        trace=Trace(trace_id=trace_id or f"trace-{session_id}"),
        event_id=(
            f"event-{session_id}-{event_type}-{interaction_seq}-"
            f"{llm_call_seq}-{tool_call_seq}"
        ),
    )


def _process(aggregator: EventAggregator, event: UnifiedEvent) -> list[dict]:
    aggregator.push(event)
    return aggregator.aggregate(event)


def test_interleaved_sessions_keep_llm_inputs_isolated() -> None:
    """两个会话交错聚合时，各自 llm_input 不能被对方 llm_output 复用或删除。"""
    aggregator = EventAggregator()
    _process(aggregator, _event("session-a", "invoke_start"))
    _process(aggregator, _event("session-b", "invoke_start"))
    _process(
        aggregator,
        _event("session-a", "llm_input", llm_call_seq=0, input_content="A prompt"),
    )
    _process(
        aggregator,
        _event("session-b", "llm_input", llm_call_seq=0, input_content="B prompt"),
    )

    a_result = _process(
        aggregator,
        _event("session-a", "llm_output", llm_call_seq=0, output_content="A output"),
    )
    b_result = _process(
        aggregator,
        _event("session-b", "llm_output", llm_call_seq=0, output_content="B output"),
    )

    assert len(a_result) == 1
    assert a_result[0]["aux_ids"]["session_id"] == "session-a"
    assert a_result[0]["input_content"] == "A prompt"
    assert a_result[0]["output_content"] == "A output"
    assert len(b_result) == 1
    assert b_result[0]["aux_ids"]["session_id"] == "session-b"
    assert b_result[0]["input_content"] == "B prompt"
    assert b_result[0]["output_content"] == "B output"


def test_llmcall_tool_calls_are_scoped_to_session() -> None:
    """llm_output 聚合只收集本会话工具调用，且不删除其他会话在途事件。"""
    aggregator = EventAggregator()
    _process(
        aggregator,
        _event("session-a", "llm_input", llm_call_seq=0, input_content="A prompt"),
    )
    _process(
        aggregator,
        _event(
            "session-a",
            "tool_input",
            llm_call_seq=0,
            tool_call_seq=0,
            action_name="A_tool",
            input_content="A args",
        ),
    )
    _process(
        aggregator,
        _event(
            "session-b",
            "tool_input",
            llm_call_seq=0,
            tool_call_seq=0,
            action_name="B_tool",
            input_content="B args",
        ),
    )

    result = _process(
        aggregator,
        _event("session-a", "llm_output", llm_call_seq=0, output_content="A output"),
    )

    assert len(result) == 1
    assert [call["tool_name"] for call in result[0]["tool_calls"]] == ["A_tool"]
    assert any(
        event.event_node.session_id == "session-b"
        and event.event_node.action_name == "B_tool"
        for event in aggregator._stack  # pylint: disable=protected-access
    )


def test_interleaved_interactions_keep_events_and_llm_calls_isolated() -> None:
    """invoke_end 只收集/清理本会话交互，不混入或删除其他会话事件。"""
    aggregator = EventAggregator()
    _process(
        aggregator,
        _event("session-a", "invoke_start", input_content="A query"),
    )
    _process(
        aggregator,
        _event("session-b", "invoke_start", input_content="B query"),
    )
    _process(
        aggregator,
        _event("session-b", "llm_output", llm_call_seq=7, output_content="B output"),
    )

    a_result = _process(
        aggregator,
        _event("session-a", "invoke_end", output_content="A result"),
    )
    assert len(a_result) == 1
    assert a_result[0]["aux_ids"]["session_id"] == "session-a"
    assert a_result[0]["input_content"] == "A query"
    assert a_result[0]["output_content"] == "A result"
    assert a_result[0]["llm_calls"] == []

    b_result = _process(
        aggregator,
        _event("session-b", "invoke_end", output_content="B result"),
    )
    assert len(b_result) == 1
    assert b_result[0]["aux_ids"]["session_id"] == "session-b"
    assert b_result[0]["input_content"] == "B query"
    assert b_result[0]["output_content"] == "B result"
    assert [call["output_content"] for call in b_result[0]["llm_calls"]] == ["B output"]


def test_llmcall_tool_calls_are_scoped_to_interaction_and_call() -> None:
    """llm_output 只收集本交互本次 LLM 调用的工具事件。"""
    aggregator = EventAggregator()
    _process(
        aggregator,
        _event("session-a", "llm_input", llm_call_seq=0, input_content="A prompt"),
    )
    _process(
        aggregator,
        _event(
            "session-a",
            "tool_input",
            llm_call_seq=0,
            tool_call_seq=0,
            action_name="A_tool_call0",
        ),
    )
    _process(
        aggregator,
        _event(
            "session-a",
            "tool_input",
            llm_call_seq=1,
            tool_call_seq=1,
            action_name="A_tool_call1",
        ),
    )
    _process(
        aggregator,
        _event(
            "session-a",
            "tool_input",
            interaction_seq=1,
            llm_call_seq=0,
            tool_call_seq=2,
            action_name="A_tool_next_interaction",
        ),
    )

    result = _process(
        aggregator,
        _event("session-a", "llm_output", llm_call_seq=0, output_content="A output"),
    )

    assert [call["tool_name"] for call in result[0]["tool_calls"]] == ["A_tool_call0"]
    assert any(
        event.event_node.interaction_seq == 1
        and event.event_node.action_name == "A_tool_next_interaction"
        for event in aggregator._stack  # pylint: disable=protected-access
    )


def test_interrupted_interaction_input_not_reused_by_next_interaction() -> None:
    """上一轮中断残留的 llm_input 不能被下一轮缺少输入的 llm_output 复用。"""
    aggregator = EventAggregator()
    _process(
        aggregator,
        _event("session-b", "invoke_start", input_content="B query"),
    )
    _process(
        aggregator,
        _event("session-a", "invoke_start", input_content="A0 query"),
    )
    _process(
        aggregator,
        _event("session-a", "llm_input", llm_call_seq=0, input_content="A0 prompt"),
    )

    _process(
        aggregator,
        _event("session-b", "llm_input", llm_call_seq=0, input_content="B prompt"),
    )
    _process(
        aggregator,
        _event("session-b", "llm_output", llm_call_seq=0, output_content="B output"),
    )
    b_end = _process(
        aggregator,
        _event("session-b", "invoke_end", output_content="B result"),
    )
    assert b_end[0]["input_content"] == "B query"
    assert b_end[0]["output_content"] == "B result"

    # 会话 A 开始第 1 轮交互，此时上一轮中断残留事件应被定向清理
    _process(
        aggregator,
        _event("session-a", "invoke_start", interaction_seq=1, input_content="A1 query"),
    )
    assert not any(
        event.event_node.session_id == "session-a"
        and event.event_node.interaction_seq == 0
        for event in aggregator._stack  # pylint: disable=protected-access
    )

    result = _process(
        aggregator,
        _event(
            "session-a",
            "llm_output",
            interaction_seq=1,
            llm_call_seq=0,
            output_content="A1 output",
        ),
    )
    assert len(result) == 1
    assert result[0]["input_content"] == ""
    assert result[0]["output_content"] == "A1 output"
    assert any(
        event.event_node.session_id == "session-a"
        and event.event_node.interaction_seq == 1
        and event.event_node.event_type == "invoke_start"
        for event in aggregator._stack  # pylint: disable=protected-access
    )

    a1_end = _process(
        aggregator,
        _event(
            "session-a",
            "invoke_end",
            interaction_seq=1,
            output_content="A1 result",
        ),
    )
    assert a1_end[0]["input_content"] == "A1 query"
    assert a1_end[0]["output_content"] == "A1 result"


def test_abnormal_invoke_end_cleans_up_interaction_events() -> None:
    """缺少 invoke_start 的 invoke_end 也应定向清理本交互未完成事件。"""
    aggregator = EventAggregator()
    _process(
        aggregator,
        _event("session-b", "invoke_start", input_content="B query"),
    )
    _process(
        aggregator,
        _event("session-a", "llm_input", llm_call_seq=0, input_content="A prompt"),
    )

    result = _process(
        aggregator,
        _event("session-a", "invoke_end", output_content="A result"),
    )

    assert result[0]["input_content"] == ""
    assert result[0]["output_content"] == "A result"
    stack_sessions = [
        event.event_node.session_id
        for event in aggregator._stack  # pylint: disable=protected-access
    ]
    assert stack_sessions == ["session-b"]


def test_sequence_reset_with_new_trace_and_invoke_start_does_not_reuse_input() -> None:
    """序号池淘汰后 interaction/llm_call 序号从 0 重置，旧输入不得复用。"""
    aggregator = EventAggregator()
    _process(
        aggregator,
        _event("session-b", "invoke_start", input_content="B query"),
    )
    _process(
        aggregator,
        _event(
            "session-a", "invoke_start", input_content="A0 query",
            trace_id="trace-a0",
        ),
    )
    _process(
        aggregator,
        _event(
            "session-a", "llm_input", llm_call_seq=0,
            input_content="A0 stale prompt", trace_id="trace-a0",
        ),
    )

    _process(
        aggregator,
        _event(
            "session-a", "invoke_start", interaction_seq=0,
            input_content="A1 query", trace_id="trace-a1",
        ),
    )
    assert not any(
        event.event_node.session_id == "session-a"
        and event.trace.trace_id == "trace-a0"
        for event in aggregator._stack  # pylint: disable=protected-access
    )
    result = _process(
        aggregator,
        _event(
            "session-a", "llm_output", interaction_seq=0, llm_call_seq=0,
            output_content="A1 output", trace_id="trace-a1",
        ),
    )
    assert len(result) == 1
    assert result[0]["input_content"] == ""
    assert result[0]["output_content"] == "A1 output"
    assert any(
        event.event_node.session_id == "session-b"
        for event in aggregator._stack  # pylint: disable=protected-access
    )


def test_new_trace_without_invoke_start_does_not_reuse_stale_input() -> None:
    """新 trace 直接到达 llm_output 时也不能跨旧 trace 回溯旧 llm_input。"""
    aggregator = EventAggregator()
    _process(
        aggregator,
        _event(
            "session-a", "invoke_start", input_content="A0 query",
            trace_id="trace-a0",
        ),
    )
    _process(
        aggregator,
        _event(
            "session-a", "llm_input", llm_call_seq=0,
            input_content="A0 stale prompt", trace_id="trace-a0",
        ),
    )
    result = _process(
        aggregator,
        _event(
            "session-a", "llm_output", interaction_seq=0, llm_call_seq=0,
            output_content="A1 output", trace_id="trace-a1",
        ),
    )
    assert len(result) == 1
    assert result[0]["input_content"] == ""
    assert result[0]["output_content"] == "A1 output"


def test_interrupted_sessions_are_bounded_and_active_session_still_works() -> None:
    """大量中断会话被有界淘汰后，活跃会话仍能正确聚合并保持内存有界。"""
    aggregator = EventAggregator()
    for i in range(120):
        session_id = f"abandoned-{i:03d}"
        _process(
            aggregator,
            _event(
                session_id, "invoke_start", input_content="stale query",
                trace_id=f"trace-{session_id}",
            ),
        )
        _process(
            aggregator,
            _event(
                session_id, "llm_input", llm_call_seq=0,
                input_content="stale prompt", trace_id=f"trace-{session_id}",
            ),
        )

    active_session = "active-session"
    _process(
        aggregator,
        _event(
            active_session, "invoke_start", input_content="active query",
            trace_id="trace-active",
        ),
    )
    _process(
        aggregator,
        _event(
            active_session, "llm_input", llm_call_seq=0,
            input_content="active prompt", trace_id="trace-active",
        ),
    )

    active_sessions = set()
    for event in aggregator._stack:  # pylint: disable=protected-access
        active_sessions.add(event.event_node.session_id)
    assert len(active_sessions) <= 100
    assert len(aggregator._active_session_traces) <= 100  # pylint: disable=protected-access
    assert "abandoned-000" not in active_sessions
    assert active_session in active_sessions

    result = _process(
        aggregator,
        _event(
            active_session, "llm_output", llm_call_seq=0,
            output_content="active output", trace_id="trace-active",
        ),
    )
    assert len(result) == 1
    assert result[0]["input_content"] == "active prompt"
    assert result[0]["output_content"] == "active output"
