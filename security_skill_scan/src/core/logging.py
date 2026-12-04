"""Structured logging configuration for security_skill_scan.

Uses structlog for JSON-formatted, context-aware logging.
Integrates with stdlib logging so libraries (fastapi, uvicorn, httpx)
also produce structured output.
"""
from __future__ import annotations

import logging
import sys
from typing import Any

import structlog

# ─── Default level ────────────────────────────────────────────────────────
_DEFAULT_LEVEL = "INFO"


def configure_logging(level: str = _DEFAULT_LEVEL) -> None:
    """Configure structlog + stdlib logging for JSON output.

    Args:
        level: Log level (DEBUG / INFO / WARNING / ERROR). Defaults to INFO.
    """
    log_level = getattr(logging, level.upper(), logging.INFO)

    # Shared processors for both structlog and stdlib
    shared_processors: list[Any] = [
        structlog.contextvars.merge_contextvars,
        structlog.stdlib.add_log_level,
        structlog.stdlib.add_logger_name,
        structlog.processors.TimeStamper(fmt="iso", utc=True),
        structlog.processors.StackInfoRenderer(),
        structlog.processors.format_exc_info,
    ]

    structlog.configure(
        processors=shared_processors
        + [structlog.stdlib.ProcessorFormatter.wrap_for_formatter],
        wrapper_class=structlog.make_filtering_bound_logger(log_level),
        logger_factory=structlog.stdlib.LoggerFactory(),
        cache_logger_on_first_use=True,
    )

    formatter = structlog.stdlib.ProcessorFormatter(
        foreign_pre_chain=shared_processors,
        processors=[
            structlog.stdlib.ProcessorFormatter.remove_processors_meta,
            structlog.processors.JSONRenderer(),
        ],
    )

    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(formatter)

    root_logger = logging.getLogger()
    root_logger.handlers = [handler]
    root_logger.setLevel(log_level)

    # Quiet noisy third-party loggers
    for name in ("httpx", "httpcore"):
        logging.getLogger(name).setLevel(logging.WARNING)


def get_logger(name: str) -> Any:
    """Get a structlog logger by name."""
    return structlog.get_logger(name)
