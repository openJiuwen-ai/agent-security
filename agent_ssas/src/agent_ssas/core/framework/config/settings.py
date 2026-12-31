# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""AgentSSAS 配置模块。

从 jiuwenswarm 的 config.yaml 的 ssas 段加载配置,
环境变量覆盖(SSAS_ 前缀),注入到各模块。
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

import yaml

logger = logging.getLogger(__name__)


class AgentSSASMode(str, Enum):
    """SSAS 运行模式枚举。

    INPROCESS: 进程内库模式,零网络延迟。
    HTTP: 独立 HTTP 服务模式。
    """

    INPROCESS = "inprocess"
    HTTP = "http"


# 默认只绑定回环地址,避免未认证的管理端点暴露到网络。
_DEFAULT_HTTP_HOST = "localhost"

# 聚合会话缓存上限默认值:聚合器会话表 / preprocessor 聚合结构缓存 /
# IDManager 序号池三处共用,超过后按 LRU 淘汰最久未活跃的会话。
DEFAULT_MAX_CACHED_AGGREGATION_SESSIONS = 200


@dataclass
class AgentSSASConfig:
    """AgentSSAS 子系统配置。

    从 config.yaml 的 ssas 段加载,环境变量覆盖。
    注入到各模块(接入适配、数据预处理、流水线、
    数据建模、威胁分析、存储、呈现、检测模块管理器)。
    """

    # 全局开关
    enabled: bool = True

    # 运行模式
    mode: AgentSSASMode = AgentSSASMode.INPROCESS

    # HTTP 模式
    http_endpoint: str = "http://localhost:8443"
    http_timeout: float = 5.0
    http_token: str | None = None
    # 默认仅绑定回环地址:未配置 token 时管理端点不得暴露到网络。
    http_host: str = _DEFAULT_HTTP_HOST
    http_port: int = 8443

    # 存储(遵循 JIUWENSWARM_HOME 约定)
    # None 时按 SSAS_HOME → JIUWENSWARM_DATA_DIR → JIUWENSWARM_HOME → ~/.jiuwenswarm 顺序解析
    ssas_home: str | None = None
    # 预留字段:当前仅支持 sqlite,其他值无效(v0.1,实际后端固定为 SQLiteStore)
    storage_backend: str = "sqlite"
    event_ttl_days: int = 30
    alert_ttl_days: int = 90
    # OCSF 威胁报告 JSON 文件保留天数(reports/threat_log/,默认与告警一致)
    report_file_ttl_days: int = 90
    # 周期性 TTL 后台清理间隔(小时);低流量进程的过期数据保留期上界保障
    # (0 视为禁用周期清理,仅保留启动清理与计数触发清理)
    cleanup_interval_hours: int = 24

    # Rail 配置
    rail_priority: int = 80
    enable_exception_hooks: bool = True
    risk_report_threshold: str = "low"  # safe / low / medium / high / critical

    # auth 模式超时(秒):auth 订阅者超过此时间未返回时,按模块默认策略处理
    auth_timeout: float = 2.0
    # 每模块待处理上限(排队 + 执行中),notify 与 auth 各自计数、共用同一上限:
    # notify 达限时跳过本次分析并记录 warning;auth 达限时不再入队,
    # 立即按 auth_timeout_policy 返回默认报告并记录 warning
    max_pending: int = 256
    # 聚合会话缓存上限(默认 200):只约束"为聚合事件服务的按会话状态"——
    # 聚合器会话表、preprocessor 中组装聚合事件的 Session/Trace/Interaction
    # 结构、以及与之同步淘汰的 IDManager 序号池;不是 agent_ssas 全局事件
    # 缓存上限,也不限制系统可承载的会话数。超过上限时按 LRU 淘汰,被淘汰
    # 会话若仍有在途交互,会产出 end_reason="evicted" 的交互级聚合事件。
    # HTTP 模式下客户端(rail 序号池)与服务端(聚合器)需各自配置同一数量级。
    max_cached_aggregation_sessions: int = DEFAULT_MAX_CACHED_AGGREGATION_SESSIONS
    # 聚合会话空闲超时(秒,默认 0 关闭):大于 0 时,会话超过该时长没有新事件
    # 到达,则其仍在途的交互按 end_reason="idle_timeout" 合成结束并释放缓存。
    # 以事件时间戳判定(懒触发,有新事件到达时才扫描),不使用后台定时器。
    aggregation_session_idle_timeout: float = 0.0

    # AgentSSASSecurityRail 决策策略模式名
    # observe_only: 仅观察,全部放行(默认,避免二次阻断)
    # active_protection: 按风险等级处理(critical→阻断, high/medium/low→告警)
    # 策略定义在 decision_policies.yaml 中
    decision_policy: str = "observe_only"

    # 各模块插件专有配置(预留扩展)
    modules: dict[str, dict[str, Any]] = field(default_factory=dict)

    @staticmethod
    def _resolve_ssas_home() -> Path:
        """解析存储根目录。

        按 SSAS_HOME → JIUWENSWARM_DATA_DIR → JIUWENSWARM_HOME → ~/.jiuwenswarm
        顺序解析,返回第一个非空环境变量对应的路径,否则回退到用户主目录。
        """
        home = os.environ.get("SSAS_HOME")
        if home:
            return Path(home)
        home = os.environ.get("JIUWENSWARM_DATA_DIR")
        if home:
            return Path(home)
        home = os.environ.get("JIUWENSWARM_HOME")
        if home:
            return Path(home)
        return Path.home() / ".jiuwenswarm"

    @property
    def storage_path(self) -> str:
        """存储路径,从 ssas_home 推导。

        ssas_home 为 None 时自动解析环境变量。
        返回 ssas_home / "ssas" 的字符串形式。
        """
        home = self.ssas_home or self._resolve_ssas_home()
        return str(Path(home) / "ssas")

    def normalized_http_token(self) -> str | None:
        """返回去掉首尾空白的 HTTP token。

        ``None`` 表示关闭认证;配置了但为空串时返回空串,由服务端启动校验
        负责 fail-closed。客户端与服务端共用该方法,避免一端裁剪、另一端
        保留换行导致鉴权失败。
        """
        if self.http_token is None:
            return None
        if not isinstance(self.http_token, str):
            raise ValueError("ssas.http_token must be a string or null")
        return self.http_token.strip()

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> AgentSSASConfig:
        """从 dict 加载配置。

        用于从 config.yaml 的 ssas 段加载配置。
        仅识别已知字段,忽略未知字段。mode 字段自动转换为 AgentSSASMode 枚举。
        加载后应用 SSAS_ 前缀环境变量覆盖。

        Args:
            data: 配置字典,对应 config.yaml 的 ssas 段内容。

        Returns:
            AgentSSASConfig 实例。

        Raises:
            TypeError: data 不是 dict 类型时。
        """
        if data is None:
            config = cls()
            config._apply_env_overrides()
            return config
        if not isinstance(data, dict):
            raise TypeError(f"data 必须为 dict,实际类型: {type(data).__name__}")

        # 已知字段集合
        known_fields = {
            "enabled",
            "mode",
            "http_endpoint",
            "http_timeout",
            "http_token",
            "http_host",
            "http_port",
            "ssas_home",
            "storage_backend",
            "event_ttl_days",
            "alert_ttl_days",
            "report_file_ttl_days",
            "cleanup_interval_hours",
            "rail_priority",
            "enable_exception_hooks",
            "risk_report_threshold",
            "auth_timeout",
            "max_pending",
            "max_cached_aggregation_sessions",
            "aggregation_session_idle_timeout",
            "decision_policy",
            "modules",
        }

        # 构造构造参数,仅取已知字段
        kwargs: dict[str, Any] = {}
        for key in known_fields:
            if key in data:
                kwargs[key] = data[key]

        # mode 字段转换为 AgentSSASMode 枚举
        if "mode" in kwargs:
            mode_value = kwargs["mode"]
            if isinstance(mode_value, str):
                # 兼容字符串形式的 mode
                try:
                    kwargs["mode"] = AgentSSASMode(mode_value)
                except ValueError:
                    # 未知 mode 值,保留原值让 dataclass 校验
                    kwargs["mode"] = mode_value
            elif not isinstance(mode_value, AgentSSASMode):
                # 既不是字符串也不是 AgentSSASMode,保留原值让 dataclass 校验
                kwargs["mode"] = mode_value

        # storage_backend 为预留字段:当前仅支持 sqlite(v0.1,无其他后端实现)。
        # 非 sqlite 值不抛错(fail-open 风格),值按传入记录保持行为透明,
        # 仅记 warning 提示配置无效,实际后端仍为 SQLiteStore。
        backend_value = kwargs.get("storage_backend")
        if isinstance(backend_value, str) and backend_value != "sqlite":
            logger.warning(
                "storage_backend=%r 为预留字段,当前版本仅支持 sqlite,"
                "配置值不生效(实际后端固定为 SQLiteStore)",
                backend_value,
            )

        config = cls(**kwargs)
        config._apply_env_overrides()
        return config

    def _apply_env_overrides(self) -> None:
        """应用 SSAS_ 前缀环境变量覆盖配置。

        环境变量优先级高于 config.yaml 中的配置值。
        支持 SSAS_ 前缀 + 字段名(大写)格式,如 SSAS_MODE、SSAS_ENABLED。
        存储路径相关环境变量(SSAS_HOME 等)不带 SSAS_ 前缀,由 _resolve_ssas_home 处理。
        """
        # bool 字段映射(snake_case 命名)
        bool_fields = {
            "SSAS_ENABLED": "enabled",
            "SSAS_ENABLE_EXCEPTION_HOOKS": "enable_exception_hooks",
        }
        for env_key, field_name in bool_fields.items():
            val = os.environ.get(env_key)
            if val is not None:
                # 与本仓库 _config_bool(detection_modules 内两处)的既有约定
                # 一致:{"1", "true", "yes", "on"} 视为真。此前只认 "true",
                # 运维按惯例写 SSAS_ENABLED=1 会静默关闭整个安全子系统。
                setattr(self, field_name, val.strip().lower() in {"1", "true", "yes", "on"})

        # int 字段映射(snake_case 命名)
        int_fields = {
            "SSAS_RAIL_PRIORITY": "rail_priority",
            "SSAS_HTTP_PORT": "http_port",
            "SSAS_EVENT_TTL_DAYS": "event_ttl_days",
            "SSAS_ALERT_TTL_DAYS": "alert_ttl_days",
            "SSAS_REPORT_FILE_TTL_DAYS": "report_file_ttl_days",
            "SSAS_CLEANUP_INTERVAL_HOURS": "cleanup_interval_hours",
            "SSAS_MAX_PENDING": "max_pending",
            "SSAS_MAX_CACHED_AGGREGATION_SESSIONS": "max_cached_aggregation_sessions",
        }
        for env_key, field_name in int_fields.items():
            val = os.environ.get(env_key)
            if val is not None:
                try:
                    setattr(self, field_name, int(val))
                except ValueError:
                    pass

        # float 字段映射(snake_case 命名)
        float_fields = {
            "SSAS_HTTP_TIMEOUT": "http_timeout",
            "SSAS_AUTH_TIMEOUT": "auth_timeout",
            "SSAS_AGGREGATION_SESSION_IDLE_TIMEOUT": "aggregation_session_idle_timeout",
        }
        for env_key, field_name in float_fields.items():
            val = os.environ.get(env_key)
            if val is not None:
                try:
                    setattr(self, field_name, float(val))
                except ValueError:
                    pass

        # SSAS_MODE 特殊处理(枚举)
        mode_val = os.environ.get("SSAS_MODE")
        if mode_val:
            try:
                self.mode = AgentSSASMode(mode_val)
            except ValueError:
                pass

        # 字符串字段映射(snake_case 命名)
        str_fields = {
            "SSAS_HTTP_ENDPOINT": "http_endpoint",
            "SSAS_HTTP_HOST": "http_host",
            "SSAS_HTTP_TOKEN": "http_token",
            "SSAS_HOME": "ssas_home",
            "SSAS_DECISION_POLICY": "decision_policy",
            "SSAS_RISK_REPORT_THRESHOLD": "risk_report_threshold",
        }
        for env_key, field_name in str_fields.items():
            val = os.environ.get(env_key)
            if val is not None:
                setattr(self, field_name, val)

        # 环境变量覆盖后再次校验(直接构造与 dataclasses.replace 由 __post_init__ 校验)
        self._normalize_max_pending()
        self._normalize_max_cached_aggregation_sessions()
        self._normalize_aggregation_session_idle_timeout()

    def __post_init__(self) -> None:
        """直接构造与 dataclasses.replace 同样执行 max_pending 等字段的校验。"""
        self._normalize_max_pending()
        self._normalize_max_cached_aggregation_sessions()
        self._normalize_aggregation_session_idle_timeout()

    def _normalize_max_cached_aggregation_sessions(self) -> None:
        """max_cached_aggregation_sessions 非法时回退默认值 200 并告警。

        与 max_pending 的"按 1 处理"语义不同:缓存上限不是检测开关,若按 1
        处理会让聚合会话表持续淘汰、在途交互被反复强制结束,严重退化检测
        输入;因此非 int(含 bool)或小于 1 时回退到默认值,保证基本的
        聚合能力。所有构造路径(直接构造/replace/from_dict/环境变量)共用。
        """
        value = self.max_cached_aggregation_sessions
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            logger.warning(
                "max_cached_aggregation_sessions=%r 无效,已回退默认值 %d"
                "(必须为不小于 1 的整数)",
                value,
                DEFAULT_MAX_CACHED_AGGREGATION_SESSIONS,
            )
            self.max_cached_aggregation_sessions = (
                DEFAULT_MAX_CACHED_AGGREGATION_SESSIONS
            )

    def _normalize_aggregation_session_idle_timeout(self) -> None:
        """aggregation_session_idle_timeout 非法时按 0(关闭)处理并告警。"""
        value = self.aggregation_session_idle_timeout
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
            logger.warning(
                "aggregation_session_idle_timeout=%r 无效,已按 0(关闭)处理"
                "(必须为不小于 0 的秒数)",
                value,
            )
            self.aggregation_session_idle_timeout = 0.0
            return
        self.aggregation_session_idle_timeout = float(value)

    def _normalize_max_pending(self) -> None:
        """max_pending 小于 1 时按 1 处理(fail-open,与其他配置项一致)。

        上限为 0 或负数会让所有 notify 分析被跳过、所有 auth 分析直接返回默认报告,
        属于明显误配;记录 warning 并回退为 1,保证至少允许一个任务在途。
        直接构造(含 dataclasses.replace)经 __post_init__ 调用,
        配置加载在环境变量覆盖后再次调用,保证所有构造路径共用同一校验。
        """
        if not isinstance(self.max_pending, int) or self.max_pending < 1:
            logger.warning(
                "max_pending=%r 无效,已按 1 处理(必须为不小于 1 的整数)",
                self.max_pending,
            )
            self.max_pending = 1

    @classmethod
    def from_yaml(cls, path: str | Path) -> AgentSSASConfig:
        """从 config.yaml 文件加载配置。

        读取 YAML 文件,提取 ssas 段,调用 from_dict 构造配置。
        from_dict 内部会应用 SSAS_ 前缀环境变量覆盖。

        Args:
            path: config.yaml 文件路径。

        Returns:
            AgentSSASConfig 实例。

        Raises:
            FileNotFoundError: 文件不存在时。
            yaml.YAMLError: YAML 解析失败时。
            TypeError: ssas 段不是 dict 时。
        """
        path = Path(path)
        if not path.exists():
            raise FileNotFoundError(f"配置文件不存在: {path}")

        with open(path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)

        # 提取 ssas 段,如果文件中没有 ssas 段则使用默认配置
        if not isinstance(data, dict):
            raise TypeError(f"配置文件根节点必须为 dict,实际类型: {type(data).__name__}")

        ssas_section = data.get("ssas", {})
        return cls.from_dict(ssas_section)
