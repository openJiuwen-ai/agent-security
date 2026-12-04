# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""Bearer token authentication for the jiuwenbox HTTP API."""

from __future__ import annotations

import hmac
import os
import sys

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

_ENV_API_TOKEN_NAME = "JIUWENBOX_API_TOKEN"


def get_configured_token() -> str | None:
    """Read the service credential from the deployment environment."""
    return (os.environ.get(_ENV_API_TOKEN_NAME) or "").strip() or None


def require_service_token(token: str | None) -> None:
    if sys.platform == "win32" and not token:
        raise ValueError(f"Windows JiuwenBox HTTP requires {_ENV_API_TOKEN_NAME} or --api-token")


def consume_service_token() -> str | None:
    """Keep the Windows service credential out of descendant environments."""
    token = get_configured_token()
    require_service_token(token)
    if sys.platform == "win32":
        os.environ.pop(_ENV_API_TOKEN_NAME, None)
    return token


def extract_bearer_token(authorization: str | None) -> str | None:
    if not authorization:
        return None
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token:
        return None
    stripped = token.strip()
    return stripped or None


def token_is_valid(provided: str | None, expected: str) -> bool:
    if provided is None:
        return False
    return hmac.compare_digest(
        provided.encode("utf-8"),
        expected.encode("utf-8"),
    )


class BearerTokenAuthMiddleware(BaseHTTPMiddleware):
    """Require a Bearer token on Windows and on configured POSIX services."""

    async def dispatch(self, request: Request, call_next) -> Response:
        expected = getattr(request.app.state, "api_token", None) or get_configured_token()
        if expected is None:
            if sys.platform == "win32":
                return JSONResponse(status_code=503, content={"error": "authentication_not_configured"})
            return await call_next(request)

        provided = extract_bearer_token(request.headers.get("Authorization"))
        if not token_is_valid(provided, expected):
            return JSONResponse(
                status_code=401,
                content={"error": "unauthorized"},
                headers={"WWW-Authenticate": "Bearer"},
            )
        return await call_next(request)
