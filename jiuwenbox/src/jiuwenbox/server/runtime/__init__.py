# Copyright (c) Huawei Technologies Co., Ltd. 2025. All rights reserved.
"""Runtime adapter layer (registry, capabilities, base contract).

Imports are lazy so ``jiuwenbox.server.runtime.errors`` can load without
pulling the sandbox models back through this package.
"""

from __future__ import annotations

from typing import Any

__all__ = [
    "RuntimeAdapter",
    "RuntimeBackgroundExecRequest",
    "RuntimeExecRequest",
    "RuntimeFileOpResult",
    "RuntimeInstance",
    "RuntimeCapabilities",
    "SECURITY_CAPABILITIES",
    "RUNTIME_PROFILE_ENV",
    "RuntimeResolutionError",
    "available_runtime_names",
    "get_runtime",
    "load_runtime_class",
    "platform_default_runtime",
    "reset_registry",
    "resolve_runtime_name",
    "runtime_names",
    "verify_runtime_available",
]

_EXPORTS = {
    "RuntimeAdapter": ("jiuwenbox.server.runtime.base", "RuntimeAdapter"),
    "RuntimeBackgroundExecRequest": ("jiuwenbox.server.runtime.base", "RuntimeBackgroundExecRequest"),
    "RuntimeExecRequest": ("jiuwenbox.server.runtime.base", "RuntimeExecRequest"),
    "RuntimeFileOpResult": ("jiuwenbox.server.runtime.base", "RuntimeFileOpResult"),
    "RuntimeInstance": ("jiuwenbox.server.runtime.base", "RuntimeInstance"),
    "RuntimeCapabilities": ("jiuwenbox.server.runtime.capabilities", "RuntimeCapabilities"),
    "SECURITY_CAPABILITIES": ("jiuwenbox.server.runtime.capabilities", "SECURITY_CAPABILITIES"),
    "RUNTIME_PROFILE_ENV": ("jiuwenbox.server.runtime.registry", "RUNTIME_PROFILE_ENV"),
    "RuntimeResolutionError": ("jiuwenbox.server.runtime.registry", "RuntimeResolutionError"),
    "available_runtime_names": ("jiuwenbox.server.runtime.registry", "available_runtime_names"),
    "get_runtime": ("jiuwenbox.server.runtime.registry", "get_runtime"),
    "load_runtime_class": ("jiuwenbox.server.runtime.registry", "load_runtime_class"),
    "platform_default_runtime": ("jiuwenbox.server.runtime.registry", "platform_default_runtime"),
    "reset_registry": ("jiuwenbox.server.runtime.registry", "reset_registry"),
    "resolve_runtime_name": ("jiuwenbox.server.runtime.registry", "resolve_runtime_name"),
    "runtime_names": ("jiuwenbox.server.runtime.registry", "runtime_names"),
    "verify_runtime_available": ("jiuwenbox.server.runtime.registry", "verify_runtime_available"),
}


def __getattr__(name: str) -> Any:
    target = _EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attr = target
    import importlib
    return getattr(importlib.import_module(module_name), attr)
