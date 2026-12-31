# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

# agent_ssas/core/framework/access_adapter/http_server.py
"""AgentSSAS HTTP 服务端(FastAPI)。

暴露 POST /api/v1/events 端点,接收 AgentSSASSecurityRail 通过
AgentSSASRemoteBackend 转发的事件,调用进程内 AgentSSASBackend
执行实际分析,返回 RiskAssessment;另暴露 POST/GET /api/v1/session_seqs
端点,持久化/读取会话序号快照(HTTP 模式下 rail 序号池淘汰与恢复用)。

当 AgentSSASConfig.http_token 不为 None 时,启用 Bearer token 认证中间件,
未携带有效 Authorization 头的请求返回 401。
"""

from __future__ import annotations

import asyncio
import hmac
import ipaddress
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from starlette.middleware.base import BaseHTTPMiddleware

from agent_ssas.core.framework.access_adapter.agent_backend import AgentSSASBackend
from agent_ssas.core.framework.config.settings import AgentSSASConfig

logger = logging.getLogger(__name__)

# 免认证路径集合(健康检查等运维端点)
_NO_AUTH_PATHS: frozenset[str] = frozenset({"/health"})


def _is_loopback_host(host: str) -> bool:
    """Whether ``host`` can only be reached from the local machine."""
    value = (host or "").strip()
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    if value.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(value).is_loopback
    except ValueError:
        return False


class TokenAuthMiddleware(BaseHTTPMiddleware):
    """HTTP Bearer token 认证中间件。

    当 ``app.state.ssas_token`` 不为 None 时,校验请求的 Authorization 头
    是否为 "Bearer <token>"。未携带或不匹配时返回 401。
    /health 端点免认证。
    """

    async def dispatch(self, request: Request, call_next):
        """校验 Authorization 头。"""
        if request.url.path in _NO_AUTH_PATHS:
            return await call_next(request)

        expected_token: str | None = getattr(request.app.state, "ssas_token", None)
        if expected_token is None:
            return await call_next(request)

        supplied = request.headers.get("Authorization", "").encode("latin-1", "replace")
        expected = f"Bearer {expected_token}".encode()
        if not hmac.compare_digest(supplied, expected):
            return JSONResponse(
                status_code=401,
                content={"detail": "Unauthorized"},
            )
        return await call_next(request)


class EventRequest(BaseModel):
    """事件上报请求体。"""

    raw_event: dict[str, Any]


class AssessmentResponse(BaseModel):
    """风险评估响应体。"""

    assessment: dict[str, Any]


class SessionSeqRequest(BaseModel):
    """会话序号快照写入请求体(rail 序号池 LRU 淘汰会话时调用)。"""

    session_id: str
    seqs: dict[str, int]


class SessionSeqResponse(BaseModel):
    """会话序号快照响应体(写入回显 / 读取结果,无快照时 seqs 为空 dict)。"""

    session_id: str
    seqs: dict[str, int]


def create_app(config: AgentSSASConfig | None = None) -> FastAPI:
    """创建 FastAPI 应用实例。

    Args:
        config: AgentSSASCore 子系统配置。None 时使用默认配置。
            当 config.http_token 不为 None 时启用 Bearer token 认证。

    Returns:
        FastAPI 应用实例,已注册 POST /api/v1/events 端点。
    """
    if config is None:
        # 无参调用同样要走 from_dict,否则 SSAS_HTTP_* 环境变量不会生效。
        config = AgentSSASConfig.from_dict(None)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        """应用生命周期钩子。

        startup: 不主动初始化后端(保持懒初始化语义,首次请求时创建)。
        shutdown: 关闭 app.state.ssas_backend 释放 SQLite WAL 句柄等资源。
            异常仅记 warning,不阻断 uvicorn 关闭流程。
            外部经 initialize_app() 注入的后端由本钩子统一关闭
            (server 是后端的唯一宿主,所有权归属 server)。
        """
        yield
        backend: AgentSSASBackend | None = getattr(app.state, "ssas_backend", None)
        if backend is not None:
            try:
                await backend.close()
            except Exception:
                logger.warning("SSAS HTTP 服务端关闭后端异常,忽略", exc_info=True)

    app = FastAPI(
        title="AgentSSAS HTTP Server",
        description="AgentSSAS HTTP 服务模式 — 事件上报与风险评估",
        version="0.1.0",
        lifespan=lifespan,
    )

    # 使用 app.state 存储后端实例,支持懒初始化
    app.state.ssas_config = config
    app.state.ssas_backend: AgentSSASBackend | None = None
    # 懒初始化互斥锁:initialize() 中有 await(模块扫描/文件 IO),并发冷启动
    # 请求会各建一个 backend(SQLite WAL 句柄 + 清理任务泄漏),输者无人关闭。
    app.state.ssas_backend_lock = asyncio.Lock()

    # 空 token 视为配置错误并拒绝启动,避免"配置了认证却静默放行"。
    token = config.normalized_http_token()
    app.state.ssas_token = token
    if token is not None and not token:
        raise ValueError(
            "ssas.http_token is set but empty; remove it to disable authentication "
            "or configure a non-empty token"
        )

    # 未启用认证时只允许回环绑定,避免事件上报接口默认暴露到网络。
    if token is None and not _is_loopback_host(config.http_host):
        raise ValueError(
            "ssas.http_host must be a loopback address when ssas.http_token is not "
            "configured; bind a loopback address or configure a non-empty token"
        )

    # 当配置了 http_token 时,启用 Bearer token 认证中间件
    if token is not None:
        app.add_middleware(TokenAuthMiddleware)
        logger.info("SSAS HTTP 服务端启用 Bearer token 认证")

    async def _get_backend() -> AgentSSASBackend:
        """获取(懒初始化)进程内后端,各业务端点共用。"""
        backend: AgentSSASBackend | None = app.state.ssas_backend
        if backend is not None:
            return backend
        async with app.state.ssas_backend_lock:
            # 双检:持锁期间前一个请求可能已完成初始化
            if app.state.ssas_backend is None:
                backend = AgentSSASBackend(app.state.ssas_config)
                try:
                    await backend.initialize()
                except (Exception, asyncio.CancelledError):
                    # 构造即建立 SQLite 连接(WAL 句柄),initialize 可能已
                    # 启动周期清理任务;失败不回滚的话,每次重试都泄漏一份。
                    # close() 对未完成初始化的实例安全(各清理步骤自吞异常)。
                    # CancelledError 显式列入:请求被取消时同样要回收,
                    # 再原样上抛。
                    try:
                        await backend.close()
                    except Exception:
                        logger.warning(
                            "SSAS HTTP 服务端初始化失败后关闭后端异常,忽略",
                            exc_info=True,
                        )
                    raise
                app.state.ssas_backend = backend
                logger.info("SSAS HTTP 服务端后端懒初始化完成")
            return app.state.ssas_backend

    @app.post("/api/v1/events", response_model=AssessmentResponse)
    async def report_event(request: EventRequest) -> AssessmentResponse:
        """上报 raw_event,返回风险评估结果。

        对应 AgentSSASBackendProtocol.report_event 的 HTTP 映射。
        事件类型由 raw_event.common.event_type + event_class 字段区分。
        """
        backend = await _get_backend()
        assessment = await backend.report_event(request.raw_event)
        return AssessmentResponse(assessment=assessment.to_dict())

    @app.post("/api/v1/session_seqs", response_model=SessionSeqResponse)
    async def save_session_seqs(request: SessionSeqRequest) -> SessionSeqResponse:
        """持久化会话序号快照(对应 AgentSSASBackend.save_session_seqs 的 HTTP 映射)。

        HTTP 模式下 rail 的 IDManager 序号池在客户端进程,淘汰会话的序号快照
        经此端点写入服务端存储,使会话回归时序号可续接而非从 0 重计。
        """
        backend = await _get_backend()
        await backend.save_session_seqs(request.session_id, request.seqs)
        return SessionSeqResponse(session_id=request.session_id, seqs=request.seqs)

    @app.get("/api/v1/session_seqs", response_model=SessionSeqResponse)
    async def load_session_seqs(session_id: str) -> SessionSeqResponse:
        """读取会话序号快照(对应 AgentSSASBackend.load_session_seqs 的 HTTP 映射)。"""
        backend = await _get_backend()
        seqs = await backend.load_session_seqs(session_id)
        return SessionSeqResponse(session_id=session_id, seqs=seqs)

    @app.get("/health")
    async def health_check() -> dict[str, str]:
        """健康检查端点(免认证)。"""
        return {"status": "ok"}

    return app


async def initialize_app(app: FastAPI, config: AgentSSASConfig) -> None:
    """显式初始化应用后端(用于非懒初始化场景)。

    Args:
        app: FastAPI 应用实例。
        config: AgentSSASCore 子系统配置。
    """
    backend = AgentSSASBackend(config)
    await backend.initialize()
    app.state.ssas_backend = backend
    app.state.ssas_config = config
    logger.info("SSAS HTTP 服务端后端初始化完成")
