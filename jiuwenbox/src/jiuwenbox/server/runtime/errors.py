# Copyright (c) Huawei Technologies Co., Ltd. 2025-2026. All rights reserved.
"""Shared server / runtime exceptions mapped to HTTP responses."""

from __future__ import annotations

import enum
import logging

logger = logging.getLogger(__name__)


class BackgroundJobNotFoundError(Exception):
    """Raised when a background job id is unknown for a sandbox."""


class SandboxNotFoundError(Exception):
    def __init__(self, *args: object) -> None:
        super().__init__(*args)
        logger.warning("%s: %s", self.__class__.__name__, str(self))


class SandboxStateError(Exception):
    def __init__(self, *args: object) -> None:
        super().__init__(*args)
        # Expected client/API conflicts (e.g. Conch stop unsupported, exec while
        # stopped) map to HTTP 4xx; keep them off ERROR to avoid alarm noise.
        logger.warning("%s: %s", self.__class__.__name__, str(self))


class SandboxCreateError(RuntimeError):
    """Startup failure with a public message and optional internal diagnostics."""

    def __init__(self, public_message: str, *, diagnostic: str | None = None) -> None:
        super().__init__(diagnostic or public_message)
        self.public_message = public_message


class SandboxConflictError(Exception):
    """Raised for expected request conflicts such as duplicate sandbox IDs."""


class PolicyValidationError(Exception):
    """Raised when a policy fails validation."""

    def __init__(self, *args: object) -> None:
        super().__init__(*args)
        # Expected request validation failures map to HTTP 400; avoid ERROR noise.
        logger.warning("%s: %s", self.__class__.__name__, str(self))


class InvalidSandboxIdError(Exception):
    """Raised when a user-supplied sandbox_id fails format validation."""


class InvalidJobIdError(Exception):
    """Raised when a user-supplied job_id fails format validation."""


class ErrorCode(str, enum.Enum):
    """Stable, machine-readable error codes.

    Every value here has a one-to-one mapping to a documented HTTP status
    code in :data:`HTTP_STATUS_BY_CODE`. Do not reuse a value for a
    semantically different condition.
    """

    # 4xx
    BAD_REQUEST = "bad_request"
    POLICY_VALIDATION = "policy_validation"
    AUTH_REQUIRED = "auth_required"
    AUTH_FAILED = "auth_failed"
    NOT_FOUND = "not_found"
    CONFLICT = "conflict"
    CAPABILITY_UNSUPPORTED = "capability_unsupported"
    LIMIT_EXCEEDED = "limit_exceeded"
    FORBIDDEN = "forbidden"

    # 5xx
    RUNTIME_UNAVAILABLE = "runtime_unavailable"
    BACKEND_ERROR = "backend_error"
    INTERNAL_ERROR = "internal_error"


#: HTTP status codes each error code maps to at the API boundary.
HTTP_STATUS_BY_CODE: dict[ErrorCode, int] = {
    ErrorCode.BAD_REQUEST: 400,
    ErrorCode.POLICY_VALIDATION: 400,
    ErrorCode.AUTH_REQUIRED: 401,
    ErrorCode.AUTH_FAILED: 401,
    ErrorCode.NOT_FOUND: 404,
    ErrorCode.CONFLICT: 409,
    ErrorCode.CAPABILITY_UNSUPPORTED: 422,
    ErrorCode.LIMIT_EXCEEDED: 413,
    ErrorCode.FORBIDDEN: 403,
    ErrorCode.RUNTIME_UNAVAILABLE: 503,
    ErrorCode.BACKEND_ERROR: 502,
    ErrorCode.INTERNAL_ERROR: 500,
}


class JiuwenboxError(Exception):
    """Base class for all domain errors carrying a stable ``ErrorCode``.

    The ``detail`` field is a human-readable message; ``code`` is the
    machine-readable value clients branch on. ``status_code`` is derived
    from ``code`` so the HTTP mapping lives in exactly one place.
    """

    code: ErrorCode = ErrorCode.INTERNAL_ERROR

    def __init__(self, detail: str, *, code: ErrorCode | None = None) -> None:
        super().__init__(detail)
        self.detail = detail
        if code is not None:
            self.code = code

    @property
    def status_code(self) -> int:
        return HTTP_STATUS_BY_CODE.get(self.code, 500)

    def to_dict(self) -> dict[str, str]:
        return {"error": self.code.value, "detail": self.detail}


class RequestFormatError(JiuwenboxError):
    """Malformed request body, headers, or parameters."""

    code = ErrorCode.BAD_REQUEST


class RuntimeUnavailableError(JiuwenboxError):
    """The requested runtime backend is not configured or cannot load."""

    code = ErrorCode.RUNTIME_UNAVAILABLE


class CapabilityUnsupportedError(JiuwenboxError):
    """A policy requests a security capability the runtime cannot enforce.

    Per the fail-closed rule (design doc section 5.3), this must never be
    silently downgraded: raise it so the caller sees a stable error.
    """

    code = ErrorCode.CAPABILITY_UNSUPPORTED


class LimitExceededError(JiuwenboxError):
    """A request exceeds a control-plane input/output bound."""

    code = ErrorCode.LIMIT_EXCEEDED


class BackendError(JiuwenboxError):
    """A backend SDK / daemon error mapped to a stable code."""

    code = ErrorCode.BACKEND_ERROR


