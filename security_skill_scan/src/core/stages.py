"""Stage abstraction layer: Protocol definitions and Registry.

Spec §4 — Stage Contract:
- ``SyncStage``: Protocol for CPU-bound stages (regex, semgrep, summary).
- ``AsyncStage``: Protocol for I/O-bound stages (LLM, external API).
- ``StageType``: Enum differentiating sync vs. async.
- ``StageRegistry``: Central registry for default and user-defined stages.
"""

from __future__ import annotations

import enum
import inspect
from typing import Any, ClassVar, Protocol, runtime_checkable

from security_skill_scan.core.types import Finding, SkillContext

# ─── Type alias ────────────────────────────────────────────────────────────

UpstreamFindings = dict[str, list[Finding]]
"""Mapping ``{upstream_stage_name: list[Finding]}`` passed into every stage.

For source stages (no dependencies) this is an empty dict.
"""


# ─── Stage Protocol definitions ────────────────────────────────────────────


@runtime_checkable
class SyncStage(Protocol):
    """Protocol for CPU-bound stages (regex, semgrep, AST, summary).

    A sync stage runs synchronously and should be executed via
    ``ThreadPoolExecutor`` (or ``asyncio.to_thread``) to enable
    concurrency with async stages.
    """

    name: ClassVar[str]
    """Unique stage name matching the entry in ``default_flow.yaml``."""

    def run(
        self,
        ctx: SkillContext,
        upstream: UpstreamFindings,
        **params: Any,
    ) -> list[Finding]:
        """Execute this stage and return findings.

        Args:
            ctx: The shared :class:`SkillContext` (read-only for most stages;
                 ``llm_discovery`` may write compressed content back to chunks).
            upstream: Findings produced by direct upstream stages
                      (``{stage_name: [findings]}``).
            **params: Arbitrary keyword parameters from the flow configuration.

        Returns:
            A list of :class:`Finding` instances discovered by this stage.
        """
        ...


@runtime_checkable
class AsyncStage(Protocol):
    """Protocol for I/O-bound stages (LLM calls, external API requests).

    An async stage runs asynchronously and is executed via
    ``asyncio.gather`` alongside other async stages.
    """

    name: ClassVar[str]
    """Unique stage name matching the entry in ``default_flow.yaml``."""

    async def run(
        self,
        ctx: SkillContext,
        upstream: UpstreamFindings,
        **params: Any,
    ) -> list[Finding]:
        """Execute this stage and return findings.

        Args:
            ctx: The shared :class:`SkillContext` (read-only for most stages;
                 ``llm_discovery`` may write compressed content back to chunks).
            upstream: Findings produced by direct upstream stages
                      (``{stage_name: [findings]}``).
            **params: Arbitrary keyword parameters from the flow configuration.

        Returns:
            A list of :class:`Finding` instances discovered by this stage.
        """
        ...


#: Union type for a stage that is either sync or async.
Stage = SyncStage | AsyncStage


# ─── StageType Enum ────────────────────────────────────────────────────────


class StageType(str, enum.Enum):
    """Distinguishes sync from async stages in flow configuration.

    Used by :class:`~security_skill_scan.core.flow.FlowStageEntry`
    to match the ``type`` field in ``default_flow.yaml``.
    """

    SYNC = "sync"
    """CPU-bound stage, registered as ``SyncStage``."""
    ASYNC = "async"
    """I/O-bound stage, registered as ``AsyncStage``."""


# ─── StageRegistry ─────────────────────────────────────────────────────────


class StageRegistry:
    """Central registry for all available stages.

    Stages are registered by their Python class.  The registry stores
    default stages (built-in) and user-defined stages under the same
    interface.

    Usage::

        registry = StageRegistry()
        registry.register(RegexStage)
        registry.register(LLMDiscoveryStage)
        stage = registry.get("regex")   # returns a *instance*
    """

    def __init__(self) -> None:
        self._sync: dict[str, type[SyncStage]] = {}
        self._async: dict[str, type[AsyncStage]] = {}
        # Shared LLM client injected into every stage instance that declares
        # a ``_llm`` attribute.  ``None`` means no LLM client was attached;
        # ``Ellipsis`` is the sentinel for "no attachment requested" (so that
        # stages without ``_llm`` are not needlessly touched).
        self._shared_llm: Any = Ellipsis

    def attach_llm(self, client: Any) -> None:
        """Attach a shared LLM client to be injected into every stage instance.

        After this call, each ``get()`` invocation that returns a stage
        instance declaring a ``_llm`` attribute will have that attribute
        set to *client*.  This is the bridge between the orchestrator
        (which constructs the ``LLMClient``) and the per-call stage
        instances that ``get()`` produces.

        Args:
            client: The ``LLMClient`` instance (or any object) to inject.
        """
        self._shared_llm = client

    def detach_llm(self) -> None:
        """Clear any attached LLM client (restores the no-LLM default)."""
        self._shared_llm = Ellipsis

    def clone(self) -> StageRegistry:
        """Return a copy that shares stage classes but has its own LLM slot.

        A long-lived registry (for example the one stored on the REST app)
        can be shared by concurrent scans: each scan attaches its own LLM
        client without overwriting another scan's client, and a per-scan
        copy is discarded when the scan finishes.
        """
        clone = StageRegistry()
        setattr(clone, "_sync", dict(self._sync))
        setattr(clone, "_async", dict(self._async))
        # Carry a caller-attached client into the per-scan copy.  A config
        # load inside the scan still overrides it on the clone, and the
        # clone's client is never closed by another scan.
        setattr(clone, "_shared_llm", self._shared_llm)
        return clone

    def register(self, cls: type) -> None:
        """Register a stage class.

        The class must implement **exactly one** of ``SyncStage`` or
        ``AsyncStage`` (XOR).  A class that structurally matches both
        is rejected.

        Args:
            cls: The stage class to register.

        Raises:
            TypeError: If *cls* implements neither ``SyncStage`` nor
                ``AsyncStage``, or implements both.
        """
        # Manual structural check:
        #   Python 3.14+ raises TypeError for issubclass() on Protocols with
        #   non-method members (name: ClassVar[str]), so we inspect manually.
        has_name = hasattr(cls, "name") and isinstance(getattr(cls, "name", None), str)
        has_run = hasattr(cls, "run") and inspect.iscoroutinefunction(
            getattr(cls, "run", None)
        ) is False and callable(getattr(cls, "run"))
        has_async_run = hasattr(cls, "run") and inspect.iscoroutinefunction(
            getattr(cls, "run")
        )

        # Also accept explicit Protocol subclassing (e.g. class Foo(SyncStage))
        # ``SyncStage in cls.__mro__`` already covers that; it also matches
        # anything deriving from both protocols, which is rejected below.
        is_explicit_sync = isinstance(cls, type) and SyncStage in cls.__mro__
        is_explicit_async = isinstance(cls, type) and (
            AsyncStage in cls.__mro__
        )

        is_sync = has_name and has_run or is_explicit_sync
        is_async = has_name and has_async_run or is_explicit_async

        if is_sync and is_async:
            raise TypeError(
                f"{cls.__name__} implements both SyncStage and AsyncStage. "
                "A stage must implement exactly one (XOR)."
            )
        if is_sync:
            self._sync[cls.name] = cls
        elif is_async:
            self._async[cls.name] = cls
        else:
            raise TypeError(
                f"{cls.__name__} does not implement SyncStage or AsyncStage. "
                "Ensure the class has a `name` ClassVar and a `run` / `async def run` method."
            )

    def get(self, name: str) -> Stage:
        """Return an **instance** of the registered stage by *name*.

        Args:
            name: Stage name (matches ``cls.name``).

        Returns:
            A new instance of the stage class.

        Raises:
            KeyError: If *name* is not registered.
        """
        if name in self._sync:
            inst = self._sync[name]()
        elif name in self._async:
            inst = self._async[name]()
        else:
            raise KeyError(f"Unknown stage: {name}")
        # Inject shared LLM client if one was attached and this stage declares _llm.
        if self._shared_llm is not Ellipsis and hasattr(inst, "_llm"):
            setattr(inst, "_llm", self._shared_llm)
        return inst

    def has(self, name: str) -> bool:
        """Check whether a stage named *name* is registered.

        This is used by :class:`~security_skill_scan.core.flow.FlowLoader`
        during flow validation.

        Args:
            name: Stage name to look up.

        Returns:
            ``True`` if the name is registered (sync or async).
        """
        return name in self._sync or name in self._async

    def register_user_stage(self, cls: type) -> None:
        """Register a user-defined stage.

        This is an alias for :meth:`register` that makes the intent
        explicit in user-facing APIs.

        Args:
            cls: The user-defined stage class.
        """
        self.register(cls)

    @property
    def default_stage_names(self) -> list[str]:
        """Names of all built-in default stages in topological order.

        The order matches the DAG levels:
        Level 0 (sources): regex_code, regex_txt, semgrep,
        llm_discovery_code, llm_discovery_text, llm_tp4, file_integrity
        Level 1 (validators): code_validate, llm_validate
        Level 2 (aggregator): summary
        """
        return [
            "regex_code",
            "regex_txt",
            "semgrep",
            "llm_discovery_code",
            "llm_discovery_text",
            "llm_tp4",
            "file_integrity",
            "code_validate",
            "llm_validate",
            "summary",
        ]
