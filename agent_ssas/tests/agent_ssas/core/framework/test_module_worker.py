# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""ModuleWorker 单元测试。

验证检测模块独占工作线程的调度与生命周期:
同一路由键内严格 FIFO、跨键 auth 优先于其他会话的 notify(但不越过同会话
更早的任务)、Future 可经 asyncio.wrap_future 在协程中等待、任务异常以
(False, exc) 返回而不写入 Future、close 幂等且取消排队任务。
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import threading
import time
from collections.abc import Callable

import pytest

from agent_ssas.core.framework.analysis_pipeline.module_worker import (
    PRIORITY_AUTH,
    PRIORITY_NOTIFY,
    ModuleWorker,
)

# 等待工作线程动作的超时(秒),远大于正常耗时,仅在异常时兜底
_TIMEOUT = 5.0


def _wait_pending(worker: ModuleWorker, expected: int, timeout: float = _TIMEOUT) -> None:
    """轮询等待 pending() 收敛到期望值。

    Future 写入结果与 pending 计数递减不在同一临界区,因此 Future 完成后
    pending() 可能短暂仍为旧值,需轮询而非直接断言。
    """
    deadline = time.monotonic() + timeout
    while worker.pending() != expected:
        if time.monotonic() > deadline:
            pytest.fail(f"pending() 未在 {timeout}s 内收敛到 {expected},当前 {worker.pending()}")
        time.sleep(0.01)


def _make_blocking(
    order: list[str], name: str, started: threading.Event, gate: threading.Event
) -> Callable[[], str]:
    """构造进入即置位 started、阻塞在 gate 上、放行后记录 name 的任务函数。"""

    def _run() -> str:
        started.set()
        gate.wait(timeout=_TIMEOUT)
        order.append(name)
        return name

    return _run


def _make_record(order: list[str], name: str) -> Callable[[], str]:
    """构造执行时记录 name 的即时任务函数。"""

    def _run() -> str:
        order.append(name)
        return name

    return _run


class TestModuleWorker:
    """ModuleWorker 调度规则与生命周期。"""

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    def test_same_key_fifo() -> None:
        """验证同一路由键内任务严格按提交顺序串行执行。"""
        worker = ModuleWorker("fifo")
        gate = threading.Event()
        started = threading.Event()
        order: list[str] = []

        try:
            futures = [
                worker.submit("k", PRIORITY_NOTIFY, _make_blocking(order, "1", started, gate)),
                worker.submit("k", PRIORITY_NOTIFY, _make_record(order, "2")),
                worker.submit("k", PRIORITY_NOTIFY, _make_record(order, "3")),
            ]
            # 首个任务已开始执行,后两个任务排队中,三者均计入 pending
            assert started.wait(timeout=_TIMEOUT)
            assert worker.pending() == 3

            gate.set()
            assert [f.result(timeout=_TIMEOUT) for f in futures] == [
                (True, "1"),
                (True, "2"),
                (True, "3"),
            ]
            assert order == ["1", "2", "3"]
            _wait_pending(worker, 0)
        finally:
            gate.set()
            worker.close()

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    def test_auth_jumps_other_key_notify_but_not_own_key() -> None:
        """验证 auth 越过其他会话排队的 notify,但不打断正在执行的任务、不越过同会话更早任务。"""
        worker = ModuleWorker("priority")
        order: list[str] = []
        gate_t = threading.Event()
        started_t = threading.Event()
        gate_b = threading.Event()
        started_b = threading.Event()
        futures: list[concurrent.futures.Future] = []

        try:
            # 场景一:会话 t 的 notify 正在执行、t2 排队,此时会话 s 提交 auth
            futures.append(
                worker.submit("t", PRIORITY_NOTIFY, _make_blocking(order, "t1", started_t, gate_t))
            )
            futures.append(worker.submit("t", PRIORITY_NOTIFY, _make_record(order, "t2")))
            assert started_t.wait(timeout=_TIMEOUT)
            futures.append(worker.submit("s", PRIORITY_AUTH, _make_record(order, "s-auth")))

            gate_t.set()
            # futures 按提交顺序排列(t1、t2、s-auth),执行顺序以 order 为准
            assert [f.result(timeout=_TIMEOUT) for f in futures] == [
                (True, "t1"),
                (True, "t2"),
                (True, "s-auth"),
            ]
            # auth 越过了其他会话的 t2,但没有打断正在执行的 t1
            assert order == ["t1", "s-auth", "t2"]

            # 场景二:同会话 s 先提交 notify 再提交 auth,两者均在 worker 忙时排队
            futures.clear()
            futures.append(
                worker.submit("b", PRIORITY_NOTIFY, _make_blocking(order, "busy", started_b, gate_b))
            )
            assert started_b.wait(timeout=_TIMEOUT)
            futures.append(worker.submit("s", PRIORITY_NOTIFY, _make_record(order, "s-notify")))
            futures.append(worker.submit("s", PRIORITY_AUTH, _make_record(order, "s-auth")))

            gate_b.set()
            assert [f.result(timeout=_TIMEOUT) for f in futures] == [
                (True, "busy"),
                (True, "s-notify"),
                (True, "s-auth"),
            ]
            # 同会话内仍严格 FIFO,auth 不越过更早提交的 notify
            assert order == ["t1", "s-auth", "t2", "busy", "s-notify", "s-auth"]
        finally:
            gate_t.set()
            gate_b.set()
            worker.close()

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    async def test_future_awaitable_via_wrap_future() -> None:
        """验证 submit 返回的 Future 可经 asyncio.wrap_future 在协程中等待。"""
        worker = ModuleWorker("wrap")
        try:
            future = worker.submit("k", PRIORITY_NOTIFY, lambda: 42)
            assert await asyncio.wrap_future(future) == (True, 42)
        finally:
            worker.close()

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    def test_fn_exception_returned_not_raised() -> None:
        """验证任务函数抛出的异常以 (False, exc) 返回而非写入 Future,且线程继续可用。"""
        worker = ModuleWorker("exception")
        raised: list[BaseException] = []

        def _boom() -> None:
            exc = RuntimeError("boom")
            raised.append(exc)
            raise exc

        try:
            future = worker.submit("k", PRIORITY_NOTIFY, _boom)
            ok, exc = future.result(timeout=_TIMEOUT)
            assert ok is False
            assert exc is raised[0]
            # Future 本身不携带异常,等待方放弃后不会出现 "exception was never retrieved"
            assert future.exception() is None

            # 线程仍存活:后续任务正常完成
            follow = worker.submit("k", PRIORITY_NOTIFY, lambda: "alive")
            assert follow.result(timeout=_TIMEOUT) == (True, "alive")
            thread = worker._thread  # pylint: disable=protected-access
            assert thread.is_alive()
        finally:
            worker.close()

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    def test_close_cancels_queued_and_is_idempotent() -> None:
        """验证 close 取消排队任务、允许执行中任务跑完、幂等,关闭后 submit 返回已取消 Future。"""
        worker = ModuleWorker("close")
        gate = threading.Event()
        started = threading.Event()

        def _blocking() -> str:
            started.set()
            gate.wait(timeout=_TIMEOUT)
            return "done"

        try:
            running = worker.submit("k", PRIORITY_NOTIFY, _blocking)
            assert started.wait(timeout=_TIMEOUT)
            queued = [worker.submit("k", PRIORITY_NOTIFY, lambda: "q") for _ in range(2)]
            assert worker.pending() == 3

            worker.close()
            assert all(f.cancelled() for f in queued)
            # 幂等:重复关闭不抛异常
            worker.close()
            # 关闭后 submit 直接返回已取消的 Future
            after = worker.submit("k", PRIORITY_NOTIFY, lambda: "never")
            assert after.cancelled()
            # 仅正在执行的任务仍计入 pending
            assert worker.pending() == 1

            # 放行后正在执行的任务跑完,线程随之退出
            gate.set()
            assert running.result(timeout=_TIMEOUT) == (True, "done")
            thread = worker._thread  # pylint: disable=protected-access
            thread.join(timeout=_TIMEOUT)
            assert not thread.is_alive()
        finally:
            gate.set()
            worker.close()
