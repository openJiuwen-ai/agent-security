# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""检测模块管理器单元测试。

验证 initialize 加载所有模块、get_subscribers 返回正确订阅列表、
通配符 * 订阅、disabled 模块不加载。
"""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_ssas.core.framework.config.settings import AgentSSASConfig
from agent_ssas.core.framework.module_manager import DetectionModuleManager


def _write_module_yaml(tmp_path: Path, extra: str = "") -> Path:
    """写入最小合法 module.yaml(含 name 与 plugins 列表),返回文件路径。

    Args:
        tmp_path: pytest 临时目录。
        extra: 插入在 plugins 段之前的附加顶层字段 YAML 片段。

    Returns:
        module.yaml 文件路径。
    """
    module_yaml = tmp_path / "module.yaml"
    module_yaml.write_text(
        "name: test_module\n"
        f"{extra}"
        "plugins:\n"
        "  - type: data_modeling\n"
        "    name: BlankDataModeler\n"
        "  - type: threat_analysis\n"
        "    name: BlankThreatAnalyzer\n",
        encoding="utf-8",
    )
    return module_yaml


class TestDetectionModuleManager:
    """检测模块管理器。"""

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level0
    async def test_initialize_loads_all_modules(ssas_home: Path) -> None:
        """验证 initialize 加载所有已启用的检测模块。

        test_detection 默认 disabled,security_rail_detection 默认 enabled。
        通过 config.modules 可覆盖 test_detection 为 enabled。
        (agent_moss 模块未随本仓库分发,不做加载断言。)
        """
        # test_detection 默认 disabled,不加载
        config = AgentSSASConfig(ssas_home=str(ssas_home))
        manager = DetectionModuleManager(config)
        await manager.initialize()
        # test_detection 默认未启用
        assert manager.get_module("test_detection") is None
        # security_rail_detection 默认启用
        assert manager.get_module("security_rail_detection") is not None
        security_rail = manager.get_module("security_rail_detection")
        assert security_rail is not None
        assert security_rail.config["analytic_type_id"] == 1

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level0
    async def test_config_override_enables_module(ssas_home: Path) -> None:
        """验证 config.yaml 的 ssas.modules 段可覆盖 module.yaml 的 enabled 字段。"""
        config = AgentSSASConfig(
            ssas_home=str(ssas_home),
            modules={"test_detection": {"enabled": True}},
        )
        manager = DetectionModuleManager(config)
        await manager.initialize()
        # test_detection 通过 config 覆盖启用
        assert manager.get_module("test_detection") is not None

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level0
    async def test_get_subscribers_for_specific_event(
        ssas_home: Path,
    ) -> None:
        """验证 get_subscribers 返回订阅特定事件类型的模块。

        security_rail_detection 订阅 permission_interrupt_tool 事件。
        """
        config = AgentSSASConfig(ssas_home=str(ssas_home))
        manager = DetectionModuleManager(config)
        await manager.initialize()
        subs = manager.get_subscribers("permission_interrupt_tool")
        assert "security_rail_detection" in subs

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level0
    async def test_wildcard_subscription(ssas_home: Path) -> None:
        """验证通配符 * 订阅匹配所有事件。

        test_detection 模块订阅 "*",应对所有事件类型返回。
        test_detection 默认 disabled,通过 config 覆盖启用。
        """
        config = AgentSSASConfig(
            ssas_home=str(ssas_home),
            modules={"test_detection": {"enabled": True}},
        )
        manager = DetectionModuleManager(config)
        await manager.initialize()
        # 对任意事件类型查询,test_detection 都应在结果中
        subs = manager.get_subscribers("tool_input")
        assert "test_detection" in subs
        subs = manager.get_subscribers("llm_output")
        assert "test_detection" in subs
        subs = manager.get_subscribers("invoke_start")
        # invoke_start 被 test_detection 通配订阅
        assert "test_detection" in subs

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    async def test_get_subscribers_no_match(ssas_home: Path) -> None:
        """验证无订阅者时返回空列表(仅通配订阅者出现)。"""
        config = AgentSSASConfig(
            ssas_home=str(ssas_home),
            modules={"test_detection": {"enabled": True}},
        )
        manager = DetectionModuleManager(config)
        await manager.initialize()
        # 未知事件类型:只有通配 * 订阅的 test_detection 出现
        subs = manager.get_subscribers("nonexistent_event_type")
        assert "test_detection" in subs
        # 显式订阅该事件的其他模块不存在
        assert "security_rail_detection" not in subs

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    async def test_get_subscribers_dedup(ssas_home: Path) -> None:
        """验证订阅列表去重,同一模块不重复出现。"""
        config = AgentSSASConfig(
            ssas_home=str(ssas_home),
            modules={"test_detection": {"enabled": True}},
        )
        manager = DetectionModuleManager(config)
        await manager.initialize()
        subs = manager.get_subscribers("invoke_start")
        # test_detection 既通配订阅又不应重复出现
        assert subs.count("test_detection") == 1

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    async def test_disabled_module_not_loaded(ssas_home: Path) -> None:
        """验证 disabled 模块不加载。

        test_detection 默认 enabled: false,验证其未被加载。
        security_rail_detection 默认 enabled: true,应被加载。
        (agent_moss 模块未随本仓库分发,不做加载断言。)
        """
        config = AgentSSASConfig(ssas_home=str(ssas_home))
        manager = DetectionModuleManager(config)
        await manager.initialize()
        # test_detection 默认 disabled,不应被加载
        assert manager.get_module("test_detection") is None
        # security_rail_detection 默认 enabled,应被加载
        assert manager.get_module("security_rail_detection") is not None

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    async def test_get_storage_returns_manager(ssas_home: Path) -> None:
        """验证 get_storage 返回模块的存储管理器。"""
        config = AgentSSASConfig(
            ssas_home=str(ssas_home),
            modules={"test_detection": {"enabled": True}},
        )
        manager = DetectionModuleManager(config)
        await manager.initialize()
        storage = manager.get_storage("test_detection")
        assert storage is not None
        assert storage.process_store is not None
        assert storage.result_store is not None

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    def test_parse_module_yaml_detection_execution_default(tmp_path: Path) -> None:
        """验证 module.yaml 未配置 detection_execution 时默认为 event_loop。"""
        module_yaml = _write_module_yaml(tmp_path)
        config = DetectionModuleManager._parse_module_yaml(module_yaml)  # pylint: disable=protected-access
        assert config["detection_execution"] == "event_loop"

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    def test_parse_module_yaml_detection_execution_worker_thread(
        tmp_path: Path,
    ) -> None:
        """验证 module.yaml 配置 detection_execution: worker_thread 时正常解析。"""
        module_yaml = _write_module_yaml(tmp_path, "detection_execution: worker_thread\n")
        config = DetectionModuleManager._parse_module_yaml(module_yaml)  # pylint: disable=protected-access
        assert config["detection_execution"] == "worker_thread"

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    def test_parse_module_yaml_detection_execution_invalid(tmp_path: Path) -> None:
        """验证 detection_execution 取值非法时抛出 ValueError。"""
        module_yaml = _write_module_yaml(tmp_path, "detection_execution: threads\n")
        with pytest.raises(ValueError, match="detection_execution"):
            DetectionModuleManager._parse_module_yaml(module_yaml)  # pylint: disable=protected-access

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    @pytest.mark.parametrize("event_spec", ["tool_input:auth", "one_toolcall_event:auth"])
    def test_parse_module_yaml_rejects_auth_subscription_on_event_loop(
        tmp_path: Path, event_spec: str
    ) -> None:
        """验证含 auth 订阅的模块未声明 worker_thread 时加载抛出 ValueError。"""
        module_yaml = _write_module_yaml(
            tmp_path, f'subscribed_events:\n  - "{event_spec}"\n'
        )
        with pytest.raises(ValueError, match="detection_execution: worker_thread"):
            DetectionModuleManager._parse_module_yaml(module_yaml)  # pylint: disable=protected-access

    @staticmethod
    @pytest.mark.unit
    @pytest.mark.level1
    def test_parse_module_yaml_accepts_auth_subscription_with_worker_thread(
        tmp_path: Path,
    ) -> None:
        """验证含 auth 订阅的模块声明 detection_execution: worker_thread 时正常加载。"""
        module_yaml = _write_module_yaml(
            tmp_path,
            'subscribed_events:\n  - "tool_input:auth"\ndetection_execution: worker_thread\n',
        )
        config = DetectionModuleManager._parse_module_yaml(module_yaml)  # pylint: disable=protected-access
        assert config["detection_execution"] == "worker_thread"
