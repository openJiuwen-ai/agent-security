"""Domain-specific exceptions for security_skill_scan.

Defined in spec §5.3. All error classes carry semantic meaning for
the orchestrator, REST API, and FlowLoader validation paths.
"""


class FlowValidationError(ValueError):
    """Flow configuration validation failed.

    Raised when a flow YAML fails schema or semantic checks
    (e.g. missing default stages, invalid dependencies). Scans started through
    the REST API run in the background, so this surfaces as a result with
    ``status="failed"`` rather than as a synchronous HTTP status.
    """


class CycleError(FlowValidationError):
    """Cycle detected in the flow DAG.

    Raised by topological sort when the stage dependency graph
    contains a cycle and cannot be resolved.
    """


class StageExecutionError(RuntimeError):
    """A stage failed during execution.

    Raised when a stage encounters an unrecoverable error
    (e.g. LLM timeout, internal exception). The orchestrator
    catches this, records a ``stage_failed`` audit event,
    and continues with the next stage.
    """


class StageNotFoundError(FlowValidationError):
    """Requested stage is not registered.

    Raised by ``StageRegistry.get()`` or ``FlowLoader`` when a
    stage name in the flow config has no corresponding Python class.
    """


class SkillNotFoundError(FileNotFoundError):
    """The skill directory was not found.

    Raised when the provided ``skill_dir`` path does not exist
    or is not a directory. Maps to HTTP 404 in the REST API.
    """
