# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Tests for the read-only `sandbox bg-get` CLI."""

import json
import threading
from types import SimpleNamespace

import httpx
import pytest

from jiuwenbox.cli import jiuwenbox as cli


@pytest.fixture
def query(monkeypatch):
    """Use the real CLI and record all requests, without starting a sandbox."""
    monkeypatch.delenv("JIUWENBOX_TIMEOUT", raising=False)
    monkeypatch.delenv("JIUWENBOX_URL", raising=False)
    requests = []
    output = []
    errors = []
    monkeypatch.setattr(cli, "_write_stdout", output.append)
    monkeypatch.setattr(cli, "_write_stderr", errors.append)

    def run(*options, reply):
        def send(client, request, **kwargs):
            requests.append(request)
            response = reply(request)
            response.request = request
            return response

        monkeypatch.setattr(httpx.Client, "send", send)
        code = cli.main(["sandbox", "bg-get", "box", "job", *options])
        assert all(
            req.method == "GET" and req.url.raw_path == b"/api/v1/sandboxes/box/background/job"
            for req in requests
        )
        return code, json.loads("".join(output)) if output else None, "".join(errors), requests

    return run


@pytest.mark.parametrize("exit_code", [None, 0, 7])
def test_default_is_still_one_query(query, exit_code):
    status = {"running": exit_code is None, "exit_code": exit_code}
    code, data, _, requests = query(reply=lambda req: httpx.Response(200, json=status))
    assert code == 0
    assert data == status
    assert len(requests) == 1


@pytest.mark.parametrize("exit_code, expected", [(0, 0), (7, 4), (-9, 4)])
def test_wait_returns_only_final_status(query, exit_code, expected):
    status = {"running": False, "exit_code": exit_code}
    replies = iter([{"running": True}, status])
    code, data, _, requests = query(
        "--wait-seconds", "3", reply=lambda req: httpx.Response(200, json=next(replies)),
    )
    assert (code, data) == (expected, status)
    assert len(requests) == 2
    first, second = [req.extensions["timeout"]["read"] for req in requests]
    assert 0 < second < first <= 3


@pytest.mark.parametrize("value", ["0", "-1", "nan", "inf"])
def test_invalid_wait_does_not_contact_server(query, value):
    code, _, _, requests = query("--wait-seconds", value, reply=pytest.fail)
    assert code == 3
    assert not requests


@pytest.mark.parametrize("duration, budget, max_requests", [
    (0.25, 1, 2),
    (2.5, 5, 11),
    (20, 30, 35),
    (59.7, 60, 45),  # A normal backoff would miss this completion.
    (120, 150, 55),
    (3600, 3660, 410),
    (86400, 86460, 9000),
])
def test_wait_backs_off(query, monkeypatch, duration, budget, max_requests):
    # Advance only the CLI's polling clock. The test runner uses real threads.
    elapsed = 0.0
    gaps = []

    class PollEvent(threading.Event):
        def wait(self, timeout=None):
            nonlocal elapsed
            gaps.append(timeout)
            elapsed += timeout
            assert elapsed < budget and len(gaps) < max_requests
            return self.is_set()

    monkeypatch.setattr(cli, "time", SimpleNamespace(monotonic=lambda: elapsed))
    monkeypatch.setattr(cli, "threading", SimpleNamespace(
        Event=PollEvent, Thread=threading.Thread, TIMEOUT_MAX=threading.TIMEOUT_MAX,
    ))

    def reply(request):
        running = elapsed < duration
        return httpx.Response(200, json={"running": running, "exit_code": None if running else 0})

    code, status, _, requests = query("--wait-seconds", str(budget), reply=reply)
    assert code == 0 and status["running"] is False
    assert len(requests) == len(gaps) + 1 <= max_requests
    assert min(gaps) == 0.25 and max(gaps) <= 10
    if duration >= 120:
        assert max(gaps) == 10


def test_wait_expiry_keeps_last_status(query):
    status = {"running": True, "exit_code": None}
    code, data, error, requests = query(
        "--wait-seconds", "0.15", reply=lambda req: httpx.Response(200, json=status),
    )
    assert (code, data) == (5, status)
    assert "box" in error and "job" in error
    assert len(requests) == 1


def test_wait_deadline_also_limits_an_inflight_query(query):
    # A slow response can keep delivering bytes without an HTTP read timeout.
    release = threading.Event()
    responded = threading.Event()

    def slow_response(request):
        release.wait(3)
        responded.set()
        return httpx.Response(200, json={"running": False, "exit_code": 0})

    try:
        code, data, _, requests = query("--wait-seconds", "0.15", reply=slow_response)
        assert len(requests) == 1 and not responded.is_set()
        assert (code, data) == (5, None)
    finally:
        release.set()
        assert responded.wait(1)


@pytest.mark.parametrize("response, expected", [
    (httpx.Response(404, json={"detail": "missing"}), 3),
    (httpx.Response(500, json={"detail": "failed"}), 1),
    (httpx.Response(200, json={"running": False, "exit_code": None}), 1),
    (httpx.Response(200, json={"exit_code": 0}), 1),
    (httpx.Response(200, json={"running": False, "exit_code": False}), 1),
])
def test_wait_query_failure_is_not_job_completion(query, response, expected):
    code, _, _, requests = query("--wait-seconds", "3", reply=lambda req: response)
    assert code == expected
    assert len(requests) == 1


def test_request_timeout_before_deadline_is_a_query_error(query):
    def timeout(request):
        raise httpx.ReadTimeout("request timed out", request=request)

    code, _, _, requests = query("--wait-seconds", "60", reply=timeout)
    assert code == 2
    assert len(requests) == 1
    assert requests[0].extensions["timeout"]["read"] == 30
