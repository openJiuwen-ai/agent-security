# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Enforce Windows browser origins before requests reach API handlers."""

import ipaddress
import os
import re
from urllib.parse import urlsplit

from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send


def _origin(value: str) -> tuple[str, str, int] | None:
    if not value or any(ord(char) < 33 or ord(char) > 126 or char in "*\\%?#@" for char in value):
        return None
    try:
        parsed = urlsplit(value)
        host, port = parsed.hostname, parsed.port
        has_authority = bool(host) and not parsed.netloc.endswith(":")
        if parsed.scheme not in {"http", "https"} or not has_authority or parsed.path:
            return None
        if ":" in host:
            ipaddress.IPv6Address(host)
        elif not re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?", host):
            return None
        if port == 0:
            return None
    except ValueError:
        return None
    return parsed.scheme, host, port or (443 if parsed.scheme == "https" else 80)


def get_cors_origins() -> list[str]:
    raw = os.environ.get("JIUWENBOX_CORS_ORIGINS", "").strip()
    if not raw:
        return []
    origins = list(dict.fromkeys(item.strip() for item in raw.split(",")))
    if any(_origin(origin) is None for origin in origins):
        raise ValueError("JIUWENBOX_CORS_ORIGINS requires comma-separated exact HTTP(S) origins")
    return origins


class BrowserOriginMiddleware(CORSMiddleware):
    def __init__(self, app: ASGIApp, *, allow_origins: list[str]) -> None:
        super().__init__(
            app,
            allow_origins=allow_origins,
            allow_methods=["*"],
            allow_headers=["*"],
            expose_headers=["Mcp-Session-Id", "WWW-Authenticate"],
        )

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            request = Request(scope)
            origins = request.headers.getlist("origin")
            if origins:
                parsed = _origin(origins[0]) if len(origins) == 1 else None
                hosts = request.headers.getlist("host")
                same_origin = parsed is not None and len(hosts) == 1 and parsed == _origin(
                    f"{scope['scheme']}://{hosts[0]}"
                )
                if parsed is None or not (same_origin or self.is_allowed_origin(origins[0])):
                    response = JSONResponse(
                        {"error": "origin_not_allowed"}, status_code=403, headers={"Vary": "Origin"},
                    )
                    await response(scope, receive, send)
                    return
        await super().__call__(scope, receive, send)
