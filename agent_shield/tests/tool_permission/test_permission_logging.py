"""The engine and manager leave enough in the log to tell who decided a tool call."""

from __future__ import annotations

import ast
import asyncio
import logging
from copy import deepcopy

import pytest

from agent_shield.tool_permission import new_permission_manager
from agent_shield.tool_permission.engine import PermissionEngine, _redact_args_for_log
from agent_shield.tool_permission.netguard.iptext import ipv4
from agent_shield.tool_permission.runtime import grants
from agent_shield.tool_permission.runtime.engine import PermissionEngine as RuntimeEngine
from agent_shield.tool_permission.toolguard.tiered import TieredPolicyComponent

ENGINE_LOGGER = "agent_shield.tool_permission.engine"
MANAGER_LOGGER = "agent_shield.tool_permission.manager"
PUBLIC_PEER = ipv4(8, 8, 8, 8)

CONFIG = {
    "defaults": {"*": "allow"},
    "tools": {"bash": "deny", "read_file": "deny", "web_search": "deny"},
    "shell_allowlist": None,
}


def _audit_details(line: str) -> list[dict]:
    _, marker, payload = line.rpartition(" audit=")
    assert marker, line
    return ast.literal_eval(payload)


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
    assert "'command': {'input_ref':" in line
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
    assert "tool_args={'path': {'input_ref':" in line
    assert "kind=original shell=False" in line
    assert "TieredPolicyComponent=deny(tools.read_file)" in line
    assert "FileGuardComponent=none" in line


@pytest.mark.asyncio
async def test_decision_protects_commands_and_shortens_long_strings(caplog) -> None:
    """Hide the command while preserving ordinary short descriptions."""
    engine = PermissionEngine(CONFIG)
    secret = "S" * 40
    args = {"command": "echo hi", "output": secret, "description": "keep me"}
    with caplog.at_level(logging.INFO, logger=ENGINE_LOGGER):
        await engine.check_permission("bash", args)

    (line,) = _decisions(caplog)
    assert "tool_name=bash" in line
    assert "echo hi" not in line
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


@pytest.mark.asyncio
@pytest.mark.parametrize("level", ["allow", "ask", "deny"])
@pytest.mark.parametrize("order", ["", "ep", "pe"])
async def test_file_audit_reuses_actual_access_and_first_grant(
    caplog, tmp_path, monkeypatch, level, order,
):
    from agent_shield.tool_permission.config_log import log_config_diff

    args = [{"file_path": str(tmp_path / name / "report.txt")} for name in ("reports", "exports")]
    exact = grants.build_operation_grant("read_file", args[0], {})
    parent = grants.build_operation_grant(
        "read_file", args[0], {}, mode="allow_with_scope", scope="parent"
    )
    rules = {"e": dict(exact, id="e"), "p": dict(parent, id="p")}
    config = {
        "tools": {"read_file": "ask" if order else "allow"},
        "runtime": {"workspace_root": str(tmp_path / "workspace")},
        "file_guard": {"enabled": True, "defaults": {"read": level}},
        "package_builtin_rules": False,
        "approval_overrides": [rules.get(key) for key in order],
    }
    if order:
        engine = RuntimeEngine(config, workspace_root=tmp_path / "workspace")
    else:
        engine = PermissionEngine(config)
    calls = []
    match = grants.matches_operation_grant

    def tracked(grant, tool, subject):
        calls.append(grant["id"])
        return match(grant, tool, subject)

    monkeypatch.setattr(grants, "matches_operation_grant", tracked)
    with caplog.at_level(logging.WARNING, logger=ENGINE_LOGGER):
        baseline = await engine.check_permission("read_file", args[0])
    assert calls == list(order[:1])
    calls.clear()
    with caplog.at_level(logging.INFO, logger=ENGINE_LOGGER):
        result = await engine.check_permission("read_file", args[0])
        assert calls == list(order[:1])
        await asyncio.gather(*(engine.check_permission("read_file", a) for a in args[::-1]))
    assert result == baseline
    assert result.permission.value == level
    records = [r for r in caplog.records if r.name == ENGINE_LOGGER]
    first, *concurrent = [_audit_details(line)[0] for line in _decisions(caplog)]
    concurrent.remove(first)
    (other,) = concurrent
    assert first != other
    assert "approval_ids" not in other
    if order:
        assert first["approval_ids"] == [order[0]]
    else:
        assert "approval_ids" not in first
    assert "report.txt" not in repr([r.args for r in records])
    with caplog.at_level(logging.INFO, logger="agent_shield.tool_permission.config_log"):
        log_config_diff(key="k", previous=None, config={"approval_overrides": [exact]})
    ref = first["resources"][0]["ref"]
    assert ref != other["resources"][0]["ref"]
    assert any(
        ref in record.getMessage() for record in caplog.records
        if record.name == "agent_shield.tool_permission.config_log"
    )


@pytest.mark.asyncio
async def test_fetch_query_distinguishes_targets_without_exposing_values(caplog):
    engine = PermissionEngine({"defaults": {"*": "allow"}})
    with caplog.at_level(logging.INFO, logger=ENGINE_LOGGER):
        for token in ["fake_a", "fake_b", "fake_a"]:
            await engine.check_permission("fetch_webpage", {"url": f"https://example.org/?t={token}"})
    first, second, repeated = _decisions(caplog)
    assert "resource_ref" in first
    assert first == repeated and first != second
    assert "fake_" not in repr([r.args for r in caplog.records if r.name == ENGINE_LOGGER])


@pytest.mark.asyncio
async def test_legacy_approval_keeps_id_and_hides_command_and_invalid_regex(caplog):
    command = "echo sk_fake_key"
    rules = [
        {"id": "approved", "tools": ["bash"], "action": "allow", "pattern": command},
        {"id": "invalid", "tools": ["bash"], "action": "allow", "pattern": "re:[sk_fake_key"},
    ]
    with caplog.at_level(logging.INFO, logger=ENGINE_LOGGER):
        engine = PermissionEngine({"approval_overrides": rules})
        result = await engine.check_permission("bash", {"command": command})
    assert "approval_overrides[approved]" in result.matched_rule
    assert _audit_details(_decisions(caplog)[0])[0]["approval_ids"] == ["approved"]
    assert "Invalid command rule regex" in caplog.text
    assert "sk_fake_key" not in repr([r.args for r in caplog.records])


@pytest.mark.asyncio
async def test_dynamic_labels_hidden_in_winner_and_component_votes(caplog, monkeypatch):
    from agent_shield.tool_permission.fileguard import unix_bash_literal

    monkeypatch.setattr(unix_bash_literal, "_ON_NT", False)
    config = {
        "skill_authorization": {"enabled": True},
        "package_builtin_rules": False,
        "shell_allowlist": None,
        "tools": {"bash": "ask"},
        "approval_overrides": [
            {"id": "first", "tools": ["bash"], "action": "allow", "pattern": "echo *"},
            {"id": "second", "tools": ["bash"], "action": "allow", "pattern": "pwd"},
        ],
    }
    with caplog.at_level(logging.INFO, logger=ENGINE_LOGGER):
        result = await PermissionEngine(config).check_permission(
            "bash", {"command": "echo sk_fake_key && pwd", "shell_type": "bash"}
        )
    (line,) = _decisions(caplog)
    assert "sk_fake_key" in result.matched_rule
    assert line.count("tiered_policy:shell_subcommands") == 2
    assert [item["approval_ids"] for item in _audit_details(line)] == [["first"], ["second"]]
    assert "sk_fake_key" not in repr([r.args for r in caplog.records])


@pytest.mark.asyncio
@pytest.mark.parametrize("guard", [{}, {"file_guard": {"enabled": False}}])
async def test_file_input_reference_without_resolved_access(caplog, guard):
    engine = PermissionEngine({"defaults": {"*": "allow"}, **guard})
    with caplog.at_level(logging.INFO, logger=ENGINE_LOGGER):
        for path in ("reports.txt", "exports.txt", "reports.txt"):
            await engine.check_permission("read_file", {"file_path": path})
    first, second, again = _decisions(caplog)
    assert first == again and first != second
    assert "input_ref" in first and "reports.txt" not in first


@pytest.mark.asyncio
async def test_nested_file_and_meta_envelope_hide_raw_values(monkeypatch, caplog):
    from agent_shield.tool_permission import meta_tools
    from agent_shield.tool_permission.fileguard import file_tool_specs as specs

    monkeypatch.setattr(specs, "_FILE_TOOL_REGISTRY", {})
    specs.register_file_tool(specs.FileToolSpec("doc", "payload.file", "read"))
    monkeypatch.setattr(meta_tools, "_extractors", {})
    calls = []

    def expand(args):
        calls.append(args["name"])
        return args["name"], args["params"]

    meta_tools.register_meta_tool("invoke", expand)
    engine = PermissionEngine(CONFIG)
    cases = [
        ("doc", {"payload": {"file": "fake_private.txt"}, "payload.file": "fake_private.txt"}),
        ("bash", {"command": "echo fake_private"}),
        ("fetch_webpage", {"url": "https://example.org/?t=fake_private"}),
    ]
    with caplog.at_level(logging.INFO, logger=ENGINE_LOGGER):
        for name, params in cases:
            original = deepcopy(params)
            await engine.check_permission("invoke", {"name": name, "params": params})
            assert params == original
    assert calls == ["doc", "bash", "fetch_webpage"]
    assert len(_decisions(caplog)) == 6
    assert "fake_private" not in repr([r.args for r in caplog.records])


@pytest.mark.asyncio
@pytest.mark.parametrize("rule_id", ["approved demo", "sk-fake_secret", "a]+approval_overrides[b"])
async def test_legacy_id_links_config_and_decision(caplog, rule_id):
    from agent_shield.tool_permission._log_resources import identifier
    from agent_shield.tool_permission.config_log import log_config_diff

    rule = {"id": rule_id, "tools": ["bash"], "action": "allow", "pattern": "echo test"}
    config = {"approval_overrides": [rule]}
    with caplog.at_level(logging.INFO):
        log_config_diff(key="demo", previous=None, config=config)
        result = await PermissionEngine(config).check_permission("bash", {"command": "echo test"})
    assert rule_id in result.matched_rule
    assert rule_id not in caplog.text
    assert "field=approval_overrides." + identifier(rule_id) in caplog.text
    assert identifier(rule_id) in _decisions(caplog)[0]


@pytest.mark.asyncio
async def test_literal_denial_retains_winning_id(caplog, monkeypatch):
    from agent_shield.tool_permission.fileguard import unix_bash_literal

    monkeypatch.setattr(unix_bash_literal, "_ON_NT", False)
    engine = PermissionEngine({
        "skill_authorization": {"enabled": True}, "package_builtin_rules": False,
        "tools": {"bash": "ask"}, "shell_allowlist": None,
        "rules": [{"id": "stop", "tools": ["bash"], "action": "deny", "pattern": "pwd"}],
    })
    with caplog.at_level(logging.INFO, logger=ENGINE_LOGGER):
        await engine.check_permission("bash", {"command": "echo fake_private && pwd"})
    (line,) = _decisions(caplog)
    assert "rules[stop]" in line and "fake_private" not in line


@pytest.mark.asyncio
@pytest.mark.parametrize("engine_type", [PermissionEngine, RuntimeEngine])
async def test_multiple_actual_approvals_are_structured(caplog, engine_type):
    rules = [
        {"id": name, "tools": ["bash"], "action": "allow", "pattern": pattern}
        for name, pattern in [("one", "echo *"), ("two", "echo test"), ("three", "pwd")]
    ]
    engine = engine_type({"approval_overrides": rules})
    with caplog.at_level(logging.INFO, logger=ENGINE_LOGGER):
        result = await engine.check_permission("bash", {"command": "echo test"})
    assert result.permission.value == "allow"
    (line,) = _decisions(caplog)
    assert _audit_details(line)[0]["approval_ids"] == ["one", "two"]
    assert "echo test" not in line


@pytest.mark.asyncio
async def test_shared_file_argument_container_preserves_both_refs(monkeypatch, caplog):
    from agent_shield.tool_permission.fileguard import file_tool_specs as specs

    monkeypatch.setattr(specs, "_FILE_TOOL_REGISTRY", {})
    for name in ("payload.src", "payload.dst"):
        specs.register_file_tool(specs.FileToolSpec("copy_doc", name, "read"))
    engine = PermissionEngine(CONFIG)
    with caplog.at_level(logging.INFO, logger=ENGINE_LOGGER):
        for src in ("private_a", "private_b"):
            args = {"payload": {"src": src, "dst": "private_c"}}
            await engine.check_permission("copy_doc", args)
    first, second = _decisions(caplog)
    assert first != second and first.count("input_ref") == 2
    assert "private_" not in caplog.text


@pytest.mark.asyncio
async def test_legacy_approval_hook_without_audit_parameter(monkeypatch, caplog):
    calls = []

    def legacy(self, tool, command):
        calls.append(tool)

    monkeypatch.setattr(TieredPolicyComponent, "_approval", legacy)
    engine = PermissionEngine(CONFIG)
    with caplog.at_level(logging.INFO, logger=ENGINE_LOGGER):
        await engine.check_permission("bash", {"command": "echo demo"})
    assert calls


@pytest.mark.asyncio
@pytest.mark.parametrize("rule_id", ["C:/fake_private/docs", "sk-fake_secret", "a]+rules[b"])
async def test_rule_id_stays_opaque_in_decision_logs(caplog, rule_id):
    config = {
        "package_builtin_rules": False,
        "rules": [{"id": rule_id, "tools": ["bash"], "action": "deny", "pattern": "pwd"}],
    }
    with caplog.at_level(logging.INFO, logger=ENGINE_LOGGER):
        result = await PermissionEngine(config).check_permission("bash", {"command": "pwd"})
    assert rule_id in result.matched_rule
    (line,) = _decisions(caplog)
    if rule_id == "a]+rules[b":
        assert "rules[***]" in line
    else:
        from agent_shield.tool_permission._log_resources import identifier

        assert identifier(rule_id) in line
    assert rule_id not in line
    assert rule_id not in repr([r.args for r in caplog.records])


@pytest.mark.asyncio
@pytest.mark.parametrize("scheme,host,ip,action,reason", [
    ("https", "example.com", ipv4(127, 0, 0, 1), "allow", "address_not_allowed"),
    ("http", "example.com", PUBLIC_PEER, "allow", "http_not_allowed"),
    ("https", "metadata.google.internal", PUBLIC_PEER, "allow", "metadata_host_not_allowed"),
    ("https", "example.com", PUBLIC_PEER, "deny", None),
    ("https", "example.com", PUBLIC_PEER, "allow", None),
])
async def test_connection_audit(caplog, scheme, host, ip, action, reason):
    engine = PermissionEngine({
        "package_builtin_rules": False,
        "net_guard": {"enabled": True, "urls": {host: action}},
    })
    args = {
        "url": f"{scheme}://{host}/fake_private",
        "connect_address": ip, "resolved_addresses": [ip],
    }
    with caplog.at_level(logging.WARNING, logger=ENGINE_LOGGER):
        expected = await engine.check_permission("network_connect", args)
    with caplog.at_level(logging.INFO, logger=ENGINE_LOGGER):
        result = await engine.check_permission("network_connect", args)
    assert result == expected
    assert result.permission.value == ("deny" if reason else action)
    line, = _decisions(caplog)
    assert host not in line and "fake_private" not in line
    reasons = [
        item.get("connection_rejection") for item in _audit_details(line)
        if "connection_rejection" in item
    ]
    assert reasons == ([reason] if reason else [])
