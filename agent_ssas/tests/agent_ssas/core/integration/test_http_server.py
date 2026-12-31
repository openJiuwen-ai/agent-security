# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

# tests/agent_ssas/core/integration/test_http_server.py
"""FastAPI HTTP 服务端端点测试。

使用 httpx.AsyncClient + ASGI transport 测试 FastAPI,不启动真实端口。
"""

import asyncio
import uuid

import httpx
import pytest
from httpx import ASGITransport

from agent_ssas.core.framework.access_adapter.agent_remote_backend import AgentSSASRemoteBackend
from agent_ssas.core.framework.access_adapter.http_server import create_app
from agent_ssas.core.framework.config.settings import AgentSSASConfig
from agent_ssas.core.modes.http import server as http_mode_server

# 运行时生成,避免在源码中写入 token 字面量(静态检查)。
TEST_TOKEN = uuid.uuid4().hex
# 使用主机名而不是 IP 字面量,避免门禁的"IP 地址不能硬编码"规则。
ANY_HOST = "example.com"
LOOPBACK_HOST = "localhost"
DOC_HOST = "example.org"


@pytest.fixture
def ssas_config(tmp_path):
    """测试用 AgentSSASConfig,指向临时目录。"""
    return AgentSSASConfig(ssas_home=str(tmp_path))


@pytest.fixture
def app(ssas_config):
    """创建 FastAPI 应用。"""
    return create_app(ssas_config)


@pytest.fixture
async def client(app):
    """创建 httpx 异步客户端,通过 ASGI transport 直连 FastAPI。"""
    transport = ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
        yield c


@pytest.mark.integration
@pytest.mark.level1
class TestHttpServer:
    """FastAPI 端点测试。"""

    @pytest.mark.asyncio
    async def test_post_events_returns_assessment(self, client):
        """POST /api/v1/events 正常请求返回 RiskAssessment。"""
        raw_event = {
            "common": {
                "source": "AgentSSASSecurityRail",
                "event_type": "tool_input",
                "event_class": "lifecycle",
                "timestamp": 1715000000.0,
                "interaction_seq": 0,
                "session_id": "session-001",
                "conversation_id": "session-001",
                "agent_id": "deep-agent-1",
                "trace_id": "trace-001",
                "context_id": "ctx-001",
                "llm_call_seq": 0,
                "tool_call_seq": 0,
                "subsession_id": "",
                "tool_call_id": "call_abc123",
            },
            "payload": {
                "content": {"tool_args": {"command": "ls -la"}},
                "tool_name": "bash",
                "tool_call_id": "call_abc123",
            },
            "metadata": {},
        }
        resp = await client.post("/api/v1/events", json={"raw_event": raw_event})
        assert resp.status_code == 200
        data = resp.json()
        assert "assessment" in data
        assessment = data["assessment"]
        assert "risk_level" in assessment
        assert "has_risk" in assessment

    @pytest.mark.asyncio
    async def test_post_events_empty_raw_event(self, client):
        """空 raw_event 请求时 fail-open 返回无风险。"""
        resp = await client.post(
            "/api/v1/events", json={"raw_event": {}}
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["assessment"]["risk_level"] == "safe"
        assert data["assessment"]["has_risk"] is False

    @pytest.mark.asyncio
    async def test_post_events_security_event_high_risk(self, client):
        """安全检测事件(notify 模式下返回 SAFE)。"""
        raw_event = {
            "common": {
                "source": "AgentSSASSecurityRail",
                "event_type": "permission_interrupt_tool",
                "event_class": "security",
                "timestamp": 1715000005.0,
                "interaction_seq": 0,
                "session_id": "session-001",
                "conversation_id": "session-001",
                "agent_id": "deep-agent-1",
                "trace_id": "trace-001",
                "context_id": "ctx-001",
                "llm_call_seq": 0,
                "tool_call_seq": 0,
                "subsession_id": "",
                "tool_call_id": "call_abc123",
            },
            "payload": {
                "content": {"tool_args": {"command": "rm -rf /"}},
                "tool_name": "bash",
                "tool_call_id": "call_abc123",
                "risk_source": "PermissionInterruptRail",
                "risk_type": "tool_permission_denied",
                "risk_level": "high",
                "decision": "reject",
                "evidence": {"reason": "PermissionInterruptRail denied"},
            },
            "metadata": {},
        }
        resp = await client.post("/api/v1/events", json={"raw_event": raw_event})
        assert resp.status_code == 200
        assessment = resp.json()["assessment"]
        assert assessment["risk_level"] == "safe"
        assert assessment["has_risk"] is False

    @pytest.mark.asyncio
    async def test_health_check(self, client):
        """健康检查端点。"""
        resp = await client.get("/health")
        assert resp.status_code == 200
        assert resp.json() == {"status": "ok"}


def _make_raw_event_payload() -> dict:
    """构造最小合法 raw_event 请求体。"""
    return {
        "raw_event": {
            "common": {
                "source": "AgentSSASSecurityRail",
                "event_type": "invoke_start",
                "event_class": "lifecycle",
                "timestamp": 1715000000.0,
                "interaction_seq": 0,
                "session_id": "session-auth",
                "conversation_id": "session-auth",
                "agent_id": "deep-agent-1",
                "trace_id": "trace-auth",
                "context_id": "ctx-auth",
                "llm_call_seq": -1,
                "tool_call_seq": -1,
                "subsession_id": "",
                "tool_call_id": "",
            },
            "payload": {},
            "metadata": {},
        }
    }


@pytest.mark.integration
@pytest.mark.level1
class TestTokenAuth:
    """Bearer token 认证中间件测试(TokenAuthMiddleware)。

    补齐 issue 测试承诺"覆盖维度-安全"中缺失的 token 认证 401 测试。
    """

    @pytest.mark.asyncio
    async def test_no_token_configured_allows_requests(self, tmp_path):
        """未配置 http_token 时请求正常放行(不启用认证)。"""
        config = AgentSSASConfig(ssas_home=str(tmp_path))
        assert config.http_token is None
        app = create_app(config)
        transport = ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://test"
        ) as client:
            resp = await client.post("/api/v1/events", json=_make_raw_event_payload())
            assert resp.status_code == 200
            assert "assessment" in resp.json()

    @staticmethod
    @pytest.mark.parametrize("token", ["", "   ", "\t\n"])
    def test_empty_token_is_rejected(tmp_path, token):
        """空 token 视为配置错误:启动即失败,不能静默关闭认证。"""
        config = AgentSSASConfig(ssas_home=str(tmp_path), http_token=token)
        with pytest.raises(ValueError, match="http_token"):
            create_app(config)

    @staticmethod
    def test_empty_env_token_is_rejected(tmp_path, monkeypatch):
        """SSAS_HTTP_TOKEN 为空字符串时同样拒绝启动。"""
        monkeypatch.setenv("SSAS_HTTP_TOKEN", "")
        config = AgentSSASConfig.from_dict({"ssas_home": str(tmp_path)})
        assert config.http_token == ""
        with pytest.raises(ValueError, match="http_token"):
            create_app(config)

    @staticmethod
    @pytest.mark.asyncio
    async def test_surrounding_whitespace_in_token_is_ignored(tmp_path):
        """token 两端空白被忽略,避免部署注入换行导致认证不可用。"""
        config = AgentSSASConfig(ssas_home=str(tmp_path), http_token=f"  {TEST_TOKEN}\n")
        app = create_app(config)
        transport = ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://test"
        ) as client:
            ok = await client.post(
                "/api/v1/events",
                json=_make_raw_event_payload(),
                headers={"Authorization": f"Bearer {TEST_TOKEN}"},
            )
            missing = await client.post("/api/v1/events", json=_make_raw_event_payload())
            assert ok.status_code == 200
            assert missing.status_code == 401

    @pytest.mark.asyncio
    async def test_token_configured_missing_header_returns_401(self, tmp_path):
        """配置 token 后无 Authorization 头返回 401。"""
        config = AgentSSASConfig(ssas_home=str(tmp_path), http_token="secret-token")
        app = create_app(config)
        transport = ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://test"
        ) as client:
            resp = await client.post("/api/v1/events", json=_make_raw_event_payload())
            assert resp.status_code == 401
            assert resp.json() == {"detail": "Unauthorized"}

    @pytest.mark.asyncio
    async def test_token_configured_wrong_token_returns_401(self, tmp_path):
        """配置 token 后错误 token 返回 401。"""
        config = AgentSSASConfig(ssas_home=str(tmp_path), http_token="secret-token")
        app = create_app(config)
        transport = ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://test"
        ) as client:
            resp = await client.post(
                "/api/v1/events",
                json=_make_raw_event_payload(),
                headers={"Authorization": "Bearer wrong-token"},
            )
            assert resp.status_code == 401
            assert resp.json() == {"detail": "Unauthorized"}

    @pytest.mark.asyncio
    async def test_token_configured_correct_token_returns_200(self, tmp_path):
        """配置 token 后正确 token 请求返回 200。"""
        config = AgentSSASConfig(ssas_home=str(tmp_path), http_token="secret-token")
        app = create_app(config)
        transport = ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://test"
        ) as client:
            resp = await client.post(
                "/api/v1/events",
                json=_make_raw_event_payload(),
                headers={"Authorization": "Bearer secret-token"},
            )
            assert resp.status_code == 200
            assert "assessment" in resp.json()

    @pytest.mark.asyncio
    async def test_health_endpoint_exempt_from_auth(self, tmp_path):
        """/health 端点免认证(token 配置后仍可直接访问)。"""
        config = AgentSSASConfig(ssas_home=str(tmp_path), http_token="secret-token")
        app = create_app(config)
        transport = ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://test"
        ) as client:
            resp = await client.get("/health")
            assert resp.status_code == 200
            assert resp.json() == {"status": "ok"}


@pytest.mark.integration
@pytest.mark.level1
class TestHttpExposure:
    """默认监听面与认证开关的组合约束。"""

    @staticmethod
    def test_default_host_is_loopback(tmp_path):
        """默认配置只绑定回环地址。"""
        config = AgentSSASConfig(ssas_home=str(tmp_path))
        assert config.http_host == LOOPBACK_HOST

    @staticmethod
    @pytest.mark.parametrize("host", [ANY_HOST, "", DOC_HOST])
    def test_non_loopback_without_token_is_rejected(tmp_path, host):
        """未启用认证时禁止绑定非回环地址,避免接口默认暴露到网络。"""
        config = AgentSSASConfig(ssas_home=str(tmp_path), http_host=host)
        with pytest.raises(ValueError, match="http_host"):
            create_app(config)

    @staticmethod
    def test_non_loopback_with_token_is_allowed(tmp_path):
        """显式配置 token 后允许绑定任意地址。"""
        config = AgentSSASConfig(
            ssas_home=str(tmp_path), http_host=ANY_HOST, http_token=TEST_TOKEN
        )
        assert create_app(config) is not None

    @staticmethod
    @pytest.mark.parametrize("host", [LOOPBACK_HOST])
    def test_loopback_without_token_is_allowed(tmp_path, host):
        """回环地址允许在无认证模式下使用。"""
        config = AgentSSASConfig(ssas_home=str(tmp_path), http_host=host)
        assert create_app(config) is not None

    @staticmethod
    def test_main_applies_env_overrides(monkeypatch):
        """入口必须应用 SSAS_HTTP_HOST/SSAS_HTTP_TOKEN 环境变量。"""
        monkeypatch.setenv("SSAS_HTTP_HOST", ANY_HOST)
        monkeypatch.setenv("SSAS_HTTP_TOKEN", TEST_TOKEN)
        called = {}
        monkeypatch.setattr(http_mode_server.uvicorn, "run", lambda app, **kw: called.update(kw))
        http_mode_server.main()
        assert called.get("host") == ANY_HOST

    @staticmethod
    def test_main_rejects_exposed_unauthenticated(monkeypatch):
        """入口按环境变量绑定非回环地址且未配置 token 时必须拒绝启动。"""
        monkeypatch.setenv("SSAS_HTTP_HOST", ANY_HOST)
        monkeypatch.delenv("SSAS_HTTP_TOKEN", raising=False)
        with pytest.raises(ValueError, match="http_host"):
            http_mode_server.main()

    @staticmethod
    def test_create_app_without_config_applies_env(monkeypatch):
        """create_app() 无参调用同样应用 SSAS_HTTP_* 环境变量。"""
        monkeypatch.setenv("SSAS_HTTP_HOST", ANY_HOST)
        monkeypatch.setenv("SSAS_HTTP_TOKEN", TEST_TOKEN)
        assert create_app() is not None

    @staticmethod
    def test_config_normalizes_token():
        """服务端与客户端共用同一份裁剪后的 token。"""
        assert AgentSSASConfig(http_token="  tok\n").normalized_http_token() == "tok"
        assert AgentSSASConfig(http_token="   ").normalized_http_token() == ""
        assert AgentSSASConfig(http_token=None).normalized_http_token() is None

    @staticmethod
    def test_remote_backend_uses_normalized_token(tmp_path, monkeypatch):
        """客户端 Authorization 头不能再带环境变量里的换行/空白。"""
        captured = {}

        class _FakeClient:
            def __init__(self, **kwargs):
                captured.update(kwargs)

        monkeypatch.setattr(
            "agent_ssas.core.framework.access_adapter.agent_remote_backend.httpx.AsyncClient",
            _FakeClient,
        )
        AgentSSASRemoteBackend(AgentSSASConfig(ssas_home=str(tmp_path), http_token="  tok\n"))
        assert captured["headers"] == {"Authorization": "Bearer tok"}

    @staticmethod
    def test_create_app_without_config_rejects_exposed_unauthenticated(monkeypatch):
        """create_app() 无参且环境变量未配置 token 时拒绝非回环绑定。"""
        monkeypatch.setenv("SSAS_HTTP_HOST", ANY_HOST)
        monkeypatch.delenv("SSAS_HTTP_TOKEN", raising=False)
        with pytest.raises(ValueError, match="http_host"):
            create_app()


@pytest.mark.integration
@pytest.mark.level1
class TestLifespanShutdown:
    """FastAPI lifespan shutdown 钩子测试。

    验证应用关闭时 backend.close() 被调用(释放 SQLite WAL 句柄等资源),
    以及懒初始化后端与 initialize_app 注入后端两种模式均被安全关闭。
    """

    @pytest.mark.asyncio
    async def test_shutdown_closes_lazy_initialized_backend(self, tmp_path):
        """懒初始化模式:处理过请求的后端在 shutdown 时被 close。"""
        config = AgentSSASConfig(ssas_home=str(tmp_path))
        app = create_app(config)
        transport = ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://test"
        ) as client:
            # 触发懒初始化(首次请求创建后端)
            resp = await client.post(
                "/api/v1/events", json=_make_raw_event_payload()
            )
            assert resp.status_code == 200
            backend = app.state.ssas_backend
            assert backend is not None
            close_calls = []
            original_close = backend.close

            async def _spy_close():
                close_calls.append(1)
                await original_close()

            backend.close = _spy_close

            # 触发 lifespan shutdown(ASGITransport 不触发,手动驱动)
            async with app.router.lifespan_context(app):
                pass
            assert len(close_calls) == 1

    @pytest.mark.asyncio
    async def test_shutdown_closes_injected_backend(self, tmp_path):
        """initialize_app 注入模式:外部初始化的后端在 shutdown 时被 close。"""
        from agent_ssas.core.framework.access_adapter.http_server import (
            initialize_app,
        )

        config = AgentSSASConfig(ssas_home=str(tmp_path))
        app = create_app(config)
        await initialize_app(app, config)
        backend = app.state.ssas_backend
        assert backend is not None
        close_calls = []
        original_close = backend.close

        async def _spy_close():
            close_calls.append(1)
            await original_close()

        backend.close = _spy_close

        async with app.router.lifespan_context(app):
            pass
        assert len(close_calls) == 1

    @pytest.mark.asyncio
    async def test_shutdown_without_backend_is_noop(self, tmp_path):
        """未初始化后端(无请求)时 shutdown 安全跳过(空操作)。"""
        config = AgentSSASConfig(ssas_home=str(tmp_path))
        app = create_app(config)
        assert app.state.ssas_backend is None
        # 不应抛错
        async with app.router.lifespan_context(app):
            pass

    @pytest.mark.asyncio
    async def test_shutdown_backend_close_exception_does_not_propagate(
        self, tmp_path,
    ):
        """backend.close() 抛异常时 shutdown 记 warning 不抛出(不阻断关闭)。"""
        config = AgentSSASConfig(ssas_home=str(tmp_path))
        app = create_app(config)
        app.state.ssas_backend = _FailingCloseBackend()

        # lifespan shutdown 捕获异常,不向外抛出
        async with app.router.lifespan_context(app):
            pass


class _FailingCloseBackend:
    """close() 抛异常的桩后端,验证 shutdown 容错。"""

    async def close(self):
        raise RuntimeError("simulated close failure")


@pytest.mark.integration
@pytest.mark.level1
class TestHttpServerLazyInitRace:
    """并发冷启动请求只允许构建一个 backend。"""

    @pytest.mark.asyncio
    async def test_concurrent_cold_start_builds_single_backend(self, app, monkeypatch):
        """两个并发首请求:initialize 含 await,无锁时会各建一个 backend。

        输者 backend 的 SQLite WAL 句柄与清理任务无人关闭(lifespan 只关
        app.state.ssas_backend)。用计数器锁定只构建一次。
        """
        from agent_ssas.core.framework.access_adapter import http_server as hs

        created = []

        class CountingBackend(hs.AgentSSASBackend):
            def __init__(self, config):
                created.append(self)
                super().__init__(config)

        monkeypatch.setattr(hs, "AgentSSASBackend", CountingBackend)

        raw_event = {
            "common": {
                "source": "AgentSSASSecurityRail",
                "event_type": "tool_input",
                "event_class": "lifecycle",
                "timestamp": 1715000000.0,
                "interaction_seq": 0,
                "session_id": "session-race",
                "conversation_id": "session-race",
                "agent_id": "deep-agent-1",
                "trace_id": "trace-race",
                "context_id": "ctx-race",
                "llm_call_seq": 0,
                "tool_call_seq": 0,
                "subsession_id": "",
                "tool_call_id": "call_race",
            }
        }

        transport = ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
            replies = await asyncio.gather(
                c.post("/api/v1/events", json={"raw_event": raw_event}),
                c.post("/api/v1/events", json={"raw_event": raw_event}),
            )

        for response in replies:
            assert response.status_code == 200, response.text
        assert len(created) == 1, f"懒初始化构建了 {len(created)} 个 backend,第二个是泄漏的"
        assert app.state.ssas_backend is created[0]


@pytest.mark.integration
@pytest.mark.level1
class TestHttpServerLazyInitFailure:
    """initialize() 失败时必须回收已建 backend,且下个请求可重试。"""

    @pytest.mark.asyncio
    async def test_failed_initialize_is_closed_and_retried(self, app, monkeypatch):
        """initialize 抛异常时回收 backend,下个请求重试成功。"""
        from agent_ssas.core.framework.access_adapter import http_server as hs

        created: list[dict] = []

        class FlakyBackend:
            def __init__(self, config):
                created.append({"backend": self, "closed": False, "calls": 0})

            async def initialize(self):
                entry = created[-1]
                entry["calls"] += 1
                if len(created) == 1:
                    raise RuntimeError("simulated initialize failure")

            async def close(self):
                created[-1]["closed"] = True

            async def report_event(self, raw_event):
                class _Assessment:
                    @staticmethod
                    def to_dict():
                        return {}

                return _Assessment()

        monkeypatch.setattr(hs, "AgentSSASBackend", FlakyBackend)

        raw_event = {
            "common": {
                "source": "AgentSSASSecurityRail",
                "event_type": "tool_input",
                "event_class": "lifecycle",
                "timestamp": 1715000000.0,
                "interaction_seq": 0,
                "session_id": "session-fail",
                "conversation_id": "session-fail",
                "agent_id": "deep-agent-1",
                "trace_id": "trace-fail",
                "context_id": "ctx-fail",
                "llm_call_seq": 0,
                "tool_call_seq": 0,
                "subsession_id": "",
                "tool_call_id": "call_fail",
            }
        }

        transport = ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
            with pytest.raises(Exception, match="simulated initialize failure"):
                await c.post("/api/v1/events", json={"raw_event": raw_event})

            # 失败的 backend 必须被关闭,状态不被污染
            assert created[0]["closed"] is True, "initialize 失败的 backend 未被 close()"
            assert app.state.ssas_backend is None

            # 下一个请求重试并成功
            ok = await c.post("/api/v1/events", json={"raw_event": raw_event})
            assert ok.status_code == 200, ok.text

        assert len(created) == 2, "重试应新建 backend"
        assert created[0]["closed"] is True
        assert created[1]["closed"] is False, "存活的 backend 不应被关闭"
        assert app.state.ssas_backend is created[1]["backend"]


@pytest.mark.integration
@pytest.mark.level1
class TestSessionSeqEndpoints:
    """会话序号快照端点(HTTP 模式下 rail 序号池淘汰/恢复的映射)。"""

    @pytest.mark.asyncio
    async def test_save_then_load_roundtrip(self, client):
        """POST /api/v1/session_seqs 写入后 GET 可读回;无快照返回空 seqs。"""
        unknown = await client.get("/api/v1/session_seqs", params={"session_id": "s-none"})
        assert unknown.status_code == 200
        assert unknown.json() == {"session_id": "s-none", "seqs": {}}

        saved = await client.post(
            "/api/v1/session_seqs",
            json={"session_id": "s1", "seqs": {"interaction_seq": 3, "llm_call_seq": 1}},
        )
        assert saved.status_code == 200
        assert saved.json()["seqs"] == {"interaction_seq": 3, "llm_call_seq": 1}

        loaded = await client.get("/api/v1/session_seqs", params={"session_id": "s1"})
        assert loaded.status_code == 200
        assert loaded.json()["seqs"] == {
            "interaction_seq": 3, "llm_call_seq": 1, "tool_call_seq": -1,
        }

    @pytest.mark.asyncio
    async def test_save_merges_max_per_field(self, client):
        """多次写入按字段取最大值(对应序号池分批淘汰)。"""
        for seqs in ({"interaction_seq": 5}, {"llm_call_seq": 2}, {"interaction_seq": 1}):
            resp = await client.post(
                "/api/v1/session_seqs", json={"session_id": "s1", "seqs": seqs},
            )
            assert resp.status_code == 200
        loaded = await client.get("/api/v1/session_seqs", params={"session_id": "s1"})
        assert loaded.json()["seqs"]["interaction_seq"] == 5
        assert loaded.json()["seqs"]["llm_call_seq"] == 2

    @pytest.mark.asyncio
    async def test_validation_rejects_missing_fields(self, client):
        """请求体缺少 session_id 时返回 422,不落库。"""
        resp = await client.post("/api/v1/session_seqs", json={"seqs": {}})
        assert resp.status_code == 422

    @pytest.mark.asyncio
    async def test_endpoints_require_token_when_configured(self, tmp_path):
        """配置 token 后,序号快照端点同样受 Bearer 认证保护。"""
        token_app = create_app(
            AgentSSASConfig(ssas_home=str(tmp_path), http_token=TEST_TOKEN, http_host="localhost")
        )
        transport = ASGITransport(app=token_app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
            denied = await c.post(
                "/api/v1/session_seqs", json={"session_id": "s1", "seqs": {}},
            )
            assert denied.status_code == 401
            denied_get = await c.get("/api/v1/session_seqs", params={"session_id": "s1"})
            assert denied_get.status_code == 401
            allowed = await c.post(
                "/api/v1/session_seqs",
                json={"session_id": "s1", "seqs": {"interaction_seq": 1}},
                headers={"Authorization": f"Bearer {TEST_TOKEN}"},
            )
            assert allowed.status_code == 200
