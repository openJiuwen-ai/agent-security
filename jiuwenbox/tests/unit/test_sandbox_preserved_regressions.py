# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Verify ACL, soft-delete and HTTP authentication boundaries."""
# pylint: disable=protected-access
# The bounded walker is tested without invoking DACL mutation entrypoints.
import sys
from contextlib import asynccontextmanager
from importlib import import_module
from unittest.mock import Mock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from jiuwenbox.server.auth import BearerTokenAuthMiddleware
from jiuwenbox.supervisor import win_acl, win_setup, win_softdelete


def test_unlistable_acl_child_does_not_abort_sibling_processing(tmp_path, monkeypatch):
    blocked = tmp_path / 'blocked'
    blocked.mkdir()
    sibling = tmp_path / 'sibling'
    sibling.write_text('ordinary file', encoding='utf-8')
    scan = win_acl.os.scandir

    def scandir(path):
        if str(path) == str(blocked):
            raise PermissionError('cannot enumerate sandbox-owned directory')
        return scan(path)

    monkeypatch.setattr(win_acl.os, 'scandir', scandir)
    paths = set(win_acl._walk_acl_objects(str(tmp_path)))
    assert paths == {str(tmp_path), str(blocked), str(sibling)}


def test_acl_walk_does_not_follow_linked_subtrees(tmp_path, monkeypatch):
    linked = tmp_path / 'linked'
    linked.mkdir()
    (linked / 'secret').write_text('not walked', encoding='utf-8')
    monkeypatch.setattr(win_acl.os.path, 'islink', lambda path: str(path) == str(linked))
    assert list(win_acl._walk_acl_objects(str(tmp_path))) == [str(tmp_path)]


@pytest.mark.skipif(sys.platform != 'win32', reason='Windows soft-delete preparation')
def test_readable_program_files_dll_does_not_require_rewriting_its_dacl(tmp_path, monkeypatch):
    dll = tmp_path / 'Program Files' / 'softdelete.dll'
    dll.parent.mkdir()
    dll.write_bytes(b'not loaded by this test')
    x86 = dll.parent / 'x86' / dll.name
    monkeypatch.setattr(win_softdelete, 'dll_path', lambda arch='x64': dll if arch == 'x64' else x86)
    monkeypatch.setattr(win_setup, 'get_sandbox_user_sid', lambda: 'S-test')
    monkeypatch.setattr(win_softdelete, 'sandbox_can_load_dll', lambda *_args: True)
    traverse = Mock()
    monkeypatch.setattr(win_acl, 'grant_parent_traverse', traverse)
    mutate = Mock(side_effect=AssertionError('already readable, do not rewrite DACL'))
    monkeypatch.setattr(win_acl, 'grant_ace', mutate)
    assert win_softdelete.prepare_dll_for_sandbox_user() == dll
    assert [call.args for call in traverse.call_args_list] == [(str(dll), 'S-test'), (str(x86), 'S-test')]
    mutate.assert_not_called()


@pytest.mark.parametrize('expected_token,provided,status', [
    (None, None, 503), ('', None, 503), ('secret', None, 401),
    ('secret', 'Bearer wrong', 401), ('secret', 'Bearer secret', 200),
])
def test_box_tcp_http_auth_fails_closed_on_posix(monkeypatch, expected_token, provided, status):
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setenv('JIUWENBOX_LISTEN', 'http://127.0.0.1:8321')
    if expected_token is None:
        monkeypatch.delenv('JIUWENBOX_API_TOKEN', raising=False)
    else:
        monkeypatch.setenv('JIUWENBOX_API_TOKEN', expected_token)
    app = FastAPI()
    app.add_middleware(BearerTokenAuthMiddleware)

    @app.get('/probe')
    def probe():
        return {'ok': True}

    with TestClient(app) as client:
        response = client.get('/probe', headers={'Authorization': provided} if provided else {})
    assert response.status_code == status
    if status == 503:
        assert response.json() == {'error': 'authentication_not_configured'}


def test_box_uds_listener_does_not_require_token_on_posix(monkeypatch):
    monkeypatch.setattr(sys, 'platform', 'linux')
    monkeypatch.setenv('JIUWENBOX_LISTEN', 'unix:///tmp/jiuwenbox-test.sock')
    monkeypatch.delenv('JIUWENBOX_API_TOKEN', raising=False)
    app = FastAPI()
    app.add_middleware(BearerTokenAuthMiddleware)

    @app.get('/probe')
    def probe():
        return {'ok': True}

    with TestClient(app) as client:
        assert client.get('/probe').status_code == 200


@pytest.mark.skipif(sys.platform != "win32", reason="Windows service requirements")
def test_windows_box_requires_token_before_starting(monkeypatch):
    module = import_module("jiuwenbox.server.app")
    from jiuwenbox.server import launcher

    monkeypatch.delenv("JIUWENBOX_API_TOKEN", raising=False)
    monkeypatch.setenv("JIUWENBOX_LISTEN", "http://127.0.0.1:8321")
    backend = Mock(side_effect=AssertionError("backend started before credential validation"))
    monkeypatch.setattr(module, "_service_lifespan", backend)

    assert launcher.main([]) == 2
    with pytest.raises(ValueError, match="requires JIUWENBOX_API_TOKEN"), TestClient(module.create_app()):
        pytest.fail("service started")
    backend.assert_not_called()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows service requirements")
def test_windows_box_auth_and_origin_apply_to_real_routes(monkeypatch):
    module = import_module("jiuwenbox.server.app")
    monkeypatch.setenv("JIUWENBOX_API_TOKEN", "test-service-credential")
    monkeypatch.setenv("JIUWENBOX_CORS_ORIGINS", "https://trusted.example")

    @asynccontextmanager
    async def backend(_application, _startup):
        assert module.os.environ.get("JIUWENBOX_API_TOKEN") is None
        yield

    monkeypatch.setattr(module, "_service_lifespan", backend)
    app = module.create_app()
    with TestClient(app) as client:
        assert client.get("/health").status_code == 401
        headers = {"Authorization": "Bearer test-service-credential"}
        assert client.get("/health", headers=headers).status_code == 200
        assert client.get("/health", headers={**headers, "Origin": "https://untrusted.example"}).status_code == 403
        allowed = client.get("/health", headers={**headers, "Origin": "https://trusted.example"})
        assert allowed.status_code == 200
        assert allowed.headers["Access-Control-Allow-Origin"] == "https://trusted.example"
        assert client.get("/health", headers={**headers, "Origin": "http://testserver"}).status_code == 200
    assert app.state.api_token is None
