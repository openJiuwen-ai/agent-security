"""The engine and manager leave enough in the log to tell who decided a tool call."""

from __future__ import annotations

import logging
from copy import deepcopy

import pytest

from agent_shield.tool_permission import new_permission_manager
from agent_shield.tool_permission.engine import PermissionEngine, _redact_args_for_log
from agent_shield.tool_permission.toolguard.tiered import TieredPolicyComponent

ENGINE_LOGGER = "agent_shield.tool_permission.engine"
MANAGER_LOGGER = "agent_shield.tool_permission.manager"

CONFIG = {
    "defaults": {"*": "allow"},
    "tools": {"bash": "deny", "read_file": "deny", "web_search": "deny"},
    "shell_allowlist": None,
}


def _decisions(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [
        r.getMessage()
        for r in caplog.records
        if r.name == ENGINE_LOGGER and "permission.engine.decision" in r.getMessage()
    ]


@pytest.mark.asyncio
async def test_decision_line_names_winner_and_every_subscribed_component(caplog) -> None:
    engine = PermissionEngine(CONFIG, label="k1")
    with caplog.at_level(logging.INFO, logger=ENGINE_LOGGER):
        await engine.check_permission("bash", {"command": "ls"})

    (line,) = _decisions(caplog)
    assert "key=k1" in line
    assert "tool_name=bash" in line
    assert "tool_args={'command': 'ls'}" in line
    assert "kind=original shell=True decision=deny matched_rule=tools.bash" in line
    assert "winner=TieredPolicyComponent basis=component" in line
    assert "TieredPolicyComponent=deny(tools.bash)" in line
    assert "DestructiveWarningComponent=none" in line


@pytest.mark.asyncio
async def test_non_shell_tool_still_runs_tiered_and_logs(caplog) -> None:
    engine = PermissionEngine(CONFIG)
    with caplog.at_level(logging.INFO, logger=ENGINE_LOGGER):
        await engine.check_permission("web_search", {"query": "x"})

    (line,) = _decisions(caplog)
    assert "tool_name=web_search" in line
    assert "tool_args={'query': 'x'}" in line
    assert "kind=original shell=False decision=deny matched_rule=tools.web_search" in line
    assert "TieredPolicyComponent=deny(tools.web_search)" in line
    assert "basis=component" in line


@pytest.mark.asyncio
async def test_file_tool_logs_tiered_and_file_guard(caplog) -> None:
    engine = PermissionEngine(CONFIG)
    with caplog.at_level(logging.INFO, logger=ENGINE_LOGGER):
        await engine.check_permission("read_file", {"path": "a.txt"})

    (line,) = _decisions(caplog)
    assert "tool_name=read_file" in line
    assert "tool_args={'path': 'a.txt'}" in line
    assert "kind=original shell=False" in line
    assert "TieredPolicyComponent=deny(tools.read_file)" in line
    assert "FileGuardComponent=none" in line


@pytest.mark.asyncio
async def test_decision_logs_short_args_plain_and_masks_long_strings(caplog) -> None:
    """Short arg strings stay plain; longer ones are length-masked in the log."""
    engine = PermissionEngine(CONFIG)
    secret = "S" * 40
    args = {"command": "echo hi", "output": secret, "description": "keep me"}
    with caplog.at_level(logging.INFO, logger=ENGINE_LOGGER):
        await engine.check_permission("bash", args)

    (line,) = _decisions(caplog)
    assert "tool_name=bash" in line
    assert "echo hi" in line
    assert "keep me" in line
    assert secret not in line
    assert "SSSS…SSSS(len=40)" in line


@pytest.mark.parametrize(
    "key",
    [
        "api_token", "auth_token", "session_token", "bearer_token", "access_key", "key_secret",
        "passwd", "credential", "credentials", "jwt", "bearer", "Api Key", "authToken",
        "access_token", "apiKey", " Authorization ", "client_secret", "Cookie", "cookies",
        "idToken", "PASSWORD", "private_key", "Proxy-Authorization", "refreshToken",
        "secret", "secretKey", "Set-Cookie", "ToKeN", "X-API-Key",
    ],
)
def test_credential_fields_are_fully_masked(key) -> None:
    assert _redact_args_for_log({key: "fake"}) == {key: "***"}


@pytest.mark.parametrize("value", [123, ["fake"], {"session": "fake"}])
def test_credential_field_masks_the_entire_value(value) -> None:
    assert _redact_args_for_log({"cookies": value}) == {"cookies": "***"}


@pytest.mark.parametrize(
    "key", ["max_tokens", "token_count", "tokenizer", "secret_path", "sort_key"]
)
def test_other_fields_keep_length_based_masking(key) -> None:
    assert _redact_args_for_log({key: "x" * 32}) == {key: "x" * 32}
    assert _redact_args_for_log({key: "x" * 33}) == {key: "xxxx…xxxx(len=33)"}


@pytest.mark.asyncio
async def test_decision_masks_nested_credentials_without_changing_args(caplog) -> None:
    engine = PermissionEngine(CONFIG)
    headers = {"Authorization": "Bearer sk_fake_key", "X-API-Key": "fake_key"}
    args = {"requests": [headers], "token": "S" * 40, "max_tokens": 128}
    args["api_token"] = "fake_key"
    original = deepcopy(args)
    with caplog.at_level(logging.INFO, logger=ENGINE_LOGGER):
        await engine.check_permission("web_search", args)

    (line,) = _decisions(caplog)
    assert args == original
    assert "decision=deny matched_rule=tools.web_search" in line
    assert "'max_tokens': 128" in line
    for key in ("Authorization", "X-API-Key", "token", "api_token"):
        assert f"'{key}': '***'" in line
    assert "fake_key" not in line
    assert "SSSS" not in line


@pytest.mark.asyncio
async def test_destructive_warning_is_visible_in_components(caplog) -> None:
    """Warning-only components must not collapse to none in the decision line."""
    engine = PermissionEngine(CONFIG)
    with caplog.at_level(logging.INFO, logger=ENGINE_LOGGER):
        await engine.check_permission("bash", {"command": "echo DROP TABLE users"})

    (line,) = _decisions(caplog)
    assert "DestructiveWarningComponent=warn(['May drop database objects'])" in line


@pytest.mark.asyncio
async def test_component_failure_is_logged_and_still_raised(caplog, monkeypatch) -> None:
    engine = PermissionEngine(CONFIG, label="k2")

    async def boom(*args, **kwargs):
        raise RuntimeError("boom")

    # Locate by type: component order shifted after HighRiskCommandComponent landed.
    tiered = next(c for c in engine.components if isinstance(c, TieredPolicyComponent))
    monkeypatch.setattr(tiered, "evaluate", boom)
    with caplog.at_level(logging.INFO, logger=ENGINE_LOGGER), pytest.raises(RuntimeError):
        await engine.check_permission("bash", {"command": "ls"})

    assert any(
        "component_failed key=k2 tool=bash kind=original component=TieredPolicyComponent"
        in r.getMessage()
        for r in caplog.records
    )


@pytest.mark.asyncio
async def test_manager_tags_decisions_with_key_and_logs_config_changes(caplog) -> None:
    manager = new_permission_manager()
    changed = {
        **CONFIG,
        "tools": {**CONFIG["tools"], "bash": "allow"},
    }
    with caplog.at_level(logging.INFO, logger="agent_shield"):
        manager.update_config(CONFIG, "u1")
        manager.update_config(CONFIG, "u1")  # identical → no config lines
        manager.update_config(changed, "u1")
        await manager.check_permission("bash", {"command": "ls"}, "u1")
        await manager.check_permission("bash", {"command": "ls"}, config=CONFIG)
        manager.remove_config("u1")

    configs = [
        r.getMessage()
        for r in caplog.records
        if "permission.config " in r.getMessage()
    ]
    assert any(
        "key=u1 op=create field=tools value=" in line and "bash" in line
        for line in configs
    )
    identical_tools_updates = [
        line
        for line in configs
        if "key=u1 op=update field=tools value=" in line and "'bash': 'deny'" in line
    ]
    assert not identical_tools_updates, "identical republish must not re-log fields"
    assert any(
        "key=u1 op=update field=tools value=" in line and "'bash': 'allow'" in line
        for line in configs
    ), configs
    assert any(line == "permission.config key=u1 op=remove" for line in configs)
    lines = _decisions(caplog)
    assert "key=u1 " in lines[0]
    assert "key=(one-off) " in lines[1]


@pytest.mark.asyncio
async def test_unregistered_key_logs_a_warning(caplog) -> None:
    manager = new_permission_manager()
    with caplog.at_level(logging.WARNING, logger=MANAGER_LOGGER), pytest.raises(KeyError):
        await manager.check_permission("bash", {"command": "ls"}, "nobody")

    assert any("unregistered_key key=nobody" in r.getMessage() for r in caplog.records)
