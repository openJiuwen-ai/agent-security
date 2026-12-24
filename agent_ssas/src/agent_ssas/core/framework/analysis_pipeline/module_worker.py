# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""检测模块独占分析工作线程。

ModuleWorker 为单个检测模块提供一条独占的守护线程,串行执行提交进来的
纯 CPU 任务(数据建模 + 威胁分析),避免分析计算独占事件循环线程,
保证 asyncio 的超时定时器(如 auth_timeout)能够按时触发。

调度规则:
- 每条线程同一时刻只执行一个任务,模块内严格串行。
- 任务按路由键(会话)分桶,同一桶内严格 FIFO(按提交顺序)。
- 跨桶调度时只比较各桶的队头任务,取 (priority, seq) 最小者执行:
  priority 0(auth)优先于 priority 1(notify),因此 auth 任务可以越过
  其他会话排队的 notify 任务,但不会越过同会话内更早提交的任务。
- 任务函数抛出的任何异常都不会写入 Future 的 exception,而是以
  (True, value) / (False, exc) 作为结果返回,避免 Future 在等待方已放弃
  (如 auth 超时取消)后出现 "exception was never retrieved" 告警。
"""

from __future__ import annotations

import collections
import concurrent.futures
import threading
from collections.abc import Callable
from typing import Any, NamedTuple

# 任务优先级:数值越小越优先。auth 任务(0)优先于 notify 任务(1)。
PRIORITY_AUTH = 0
PRIORITY_NOTIFY = 1


class _Job(NamedTuple):
    """工作线程中的一个待执行任务。"""

    key: str
    priority: int
    seq: int
    fn: Callable[..., Any]
    args: tuple[Any, ...]
    future: concurrent.futures.Future[Any]


class ModuleWorker:
    """检测模块独占的单线程串行执行器。

    每个检测模块独占一条守护线程(线程名 ssas-analysis-{name}),
    提交进来的任务按以下规则串行执行:
    - 同一路由键(会话)内严格 FIFO;
    - 不同路由键之间按 (priority, seq) 挑选队头任务执行,
      auth(priority=0)可以越过其他会话排队的 notify(priority=1),
      但不能越过同会话更早的任务;
    - 任务异常不抛入 Future,统一以 (ok, value) 返回。
    """

    def __init__(self, name: str) -> None:
        """创建并启动守护线程。

        Args:
            name: 检测模块名,用于拼接线程名 ssas-analysis-{name}。
        """
        self._cond = threading.Condition()
        # 按路由键分桶的任务队列,每桶 deque 头部为该会话最早提交的任务
        self._queues: dict[str, collections.deque[_Job]] = {}
        # 单调递增的提交序号,作为同优先级下的 FIFO 依据
        self._seq = 0
        self._closed = False
        # 排队 + 执行中的任务总数
        self._inflight = 0
        self._thread = threading.Thread(
            target=self._run, name=f"ssas-analysis-{name}", daemon=True
        )
        self._thread.start()

    def submit(
        self, key: str, priority: int, fn: Callable[..., Any], *args: Any
    ) -> concurrent.futures.Future[Any]:
        """提交任务并返回对应的 Future。

        Future 的结果为 (ok, value) 元组:ok 为 True 时 value 是 fn 的返回值,
        ok 为 False 时 value 是 fn 抛出的异常对象。worker 已关闭时直接返回
        已取消的 Future。

        Args:
            key: 路由键(会话),同键任务严格 FIFO。
            priority: 优先级,数值越小越优先(0=auth,1=notify)。
            fn: 待在工作线程上执行的同步函数。
            *args: 传给 fn 的位置参数。

        Returns:
            任务对应的 concurrent.futures.Future。
        """
        future: concurrent.futures.Future[Any] = concurrent.futures.Future()
        with self._cond:
            if self._closed:
                future.cancel()
                return future
            self._seq += 1
            self._queues.setdefault(key, collections.deque()).append(
                _Job(key, priority, self._seq, fn, args, future)
            )
            self._inflight += 1
            self._cond.notify()
        return future

    def pending(self) -> int:
        """返回排队 + 执行中的任务总数(测试与调试用)。"""
        with self._cond:
            return self._inflight

    def close(self) -> None:
        """关闭工作线程(幂等,可重复调用)。

        排队中的任务被移出队列并取消(等待方收到 CancelledError),
        正在执行的任务允许跑完,线程在当前任务结束后退出。
        """
        with self._cond:
            self._closed = True
            drained = [job for queue in self._queues.values() for job in queue]
            self._queues.clear()
            self._inflight -= len(drained)
            self._cond.notify_all()
        for job in drained:
            job.future.cancel()

    def _run(self) -> None:
        """线程主循环:等待任务 → 挑选任务 → 锁外执行,直至关闭且队列为空。"""
        while True:
            with self._cond:
                while not self._closed and not self._queues:
                    self._cond.wait()
                if not self._queues:
                    # 已关闭且无排队任务,线程退出
                    return
                job = self._pick_next_locked()
            self._execute(job)

    def _pick_next_locked(self) -> _Job:
        """在锁内挑选下一个任务并从桶中移除(调用方保证队列非空)。

        只比较各桶队头的 (priority, seq),取最小者;弹出后桶空则删除键,
        保证同会话更早的任务一定先于该会话的后续任务被选中。

        Returns:
            被选中的任务。
        """
        best_key, job = min(
            ((key, queue[0]) for key, queue in self._queues.items()),
            key=lambda item: (item[1].priority, item[1].seq),
        )
        queue = self._queues[best_key]
        queue.popleft()
        if not queue:
            del self._queues[best_key]
        return job

    def _execute(self, job: _Job) -> None:
        """锁外执行任务,结果以 (ok, value) 写入 Future,绝不 set_exception。"""
        # 等待方已取消(如 auth 超时)时不再执行,避免对已取消的 Future 写结果
        if not job.future.set_running_or_notify_cancel():
            self._release_slot()
            return
        try:
            value = job.fn(*job.args)
        except BaseException as exc:
            outcome = (False, exc)
        else:
            outcome = (True, value)
        # 先释放名额再写结果,保证等待方看到结果时 pending() 已回落
        self._release_slot()
        job.future.set_result(outcome)

    def _release_slot(self) -> None:
        """任务离开系统(执行完或被跳过)时扣减排队 + 执行中计数。"""
        with self._cond:
            self._inflight -= 1
