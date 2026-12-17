# security-skill-scan

Security scanner for agent skills and tool packages.
Framework-first design: pluggable DAG of detection stages.

## Status

**Framework complete**: all 10 detection stages are implemented and wired
through the bundled DAGs in `src/configs/flow/`: `regex_code`, `regex_txt`,
`semgrep`, `llm_discovery_code`, `llm_discovery_text`,
`llm_tp4`, `file_integrity`,
`code_validate`, `llm_validate`, `summary`. The scan → validate → summarize
pipeline is stable; new stages, datasets and validators continue to be added
as needed.

The scanner covers two kinds of target:

- **agent skills**: directories whose `SKILL.md` gets injected into a
  model's context, where a prompt injection is a real attack
- **tool packages**: ordinary distributable packages (a Node package, a
  wheel, an MCP server) whose `README.md` never enters a model's context

There are two public entrypoints, and the choice between them is the
caller's:

```python
async def scan_skill(skill_dir, *, user_flow=None, subscribers=None, scan_id=None) -> ScanResult
async def scan_package(package_dir, *, user_flow=None, subscribers=None, scan_id=None) -> ScanResult
```

Calling `scan_skill()` says "this is a skill". Calling `scan_package()` says
"this is a tool package". Each entrypoint supplies the declaration document,
the target kind and the bundled flow to the shared engine, so the scanner
never has to guess what it is looking at. Nothing inspects the directory, no
manifest is read, and the scanner knows nothing about any packaging format.

| Entrypoint | Target kind | Declaration document | Flow file | Summary config |
|---|---|---|---|---|
| `scan_skill()` | `skill` | `SKILL.md` | `src/configs/flow/default_flow.yaml` | `src/configs/summary.yaml` |
| `scan_package()` | `package` | `README.md` | `src/configs/flow/package_flow.yaml` | `src/configs/summary_package.yaml` |

The kind constants live in `src/core/types.py`:
`TARGET_KIND_SKILL = "skill"` and `TARGET_KIND_PACKAGE = "package"`. The
result carries the decision back in `ScanResult.target_kind` and
`ScanResult.flow_used` (`"default_flow"` or `"package_flow"`).

Pass `subscribers=[...]` to receive the audit event stream. The Python
entrypoints also accept `user_flow=<path>`; the REST API does not expose it —
the flow is fixed by the service configuration.

## Architecture (DAG)

Skill flow, run by `scan_skill()` (source of truth:
`src/configs/flow/default_flow.yaml`, verified with `FlowLoader`):

```text
Level 0 (sources, no upstream; run in parallel):
    regex_code, regex_txt, semgrep, llm_discovery_code,
    llm_discovery_text, llm_tp4, file_integrity

Level 1: code_validate   ←  regex_code, semgrep, llm_discovery_code
         llm_validate    ←  llm_tp4, regex_txt, llm_discovery_text
Level 2: summary (sink)  ←  code_validate, llm_validate, file_integrity
```

Package flow, run by `scan_package()` (source of truth:
`src/configs/flow/package_flow.yaml`, verified with `FlowLoader`):

```text
Level 0 (sources, no upstream; run in parallel):
    regex_code, regex_txt, semgrep, llm_discovery_code,
    llm_discovery_text, llm_tp4, file_integrity

Level 1: code_validate   ←  regex_code, semgrep, llm_discovery_code
         llm_validate    ←  llm_tp4, regex_txt, llm_discovery_text
Level 2: summary (sink)  ←  code_validate, llm_validate, file_integrity
```

Both flows declare the **same ten stages**; they differ only in the params
the flow passes.

Notes:

- `llm_discovery_code`, `llm_discovery_text` and `llm_tp4` use the LLM only
  for compression (handled by `SkillContextBuilder` during build) or to read
  the declaration document; they have no upstream `depends_on` and therefore
  run in Level 0.
- `file_integrity` is both a Level-0 source **and** a direct dependency of
  `summary`. Its findings bypass the validator chain so coverage gaps reach
  the sink unmodified. It owns coverage-gap rules — the content the other
  stages could not read: symlink escape, unknown extension, nested archive
  too deep to unpack, total scan budget exceeded, and per-file size limit
  exceeded. Both flows run the very same stage with the very same checks.
  A skill whose mandatory `SKILL.md` cannot be scanned (for example, it
  exceeds the per-file limit) also fails the scan; an oversized ordinary
  file or package `README.md` stays a high-severity coverage finding.
- The content-level checks live in the discovery stages' prompts: wheel
  `.pth` startup hooks, tool-schema parameter names and `package.json`
  entry points are named by the *text* prompt (`EXECUTION SURFACE` item),
  outbound hosts no configuration file declares by the *code* prompt
  (`EXFILTRATION` item). The package flow additionally names the MCP
  declaration surface — a plaintext credential, a wildcard scope, an
  unpinned server package, an inline shell command, a plaintext transport,
  a poisoned tool description, two tools sharing a name — in its
  **package-specific prompt copies** (`src/stages/prompts/code_discovery_package.txt`,
  `src/stages/prompts/text_discovery_package.txt`). The skill flow's prompts stay
  untouched, so a skill scan carries no MCP finding.
- The package flow keeps the text-side stages (`regex_txt`,
  `llm_discovery_text`, `llm_validate`) because MCP tool descriptions and
  `mcpServers` configuration live in JSON/YAML, not code.
- Each flow has its own summary config, `src/configs/summary.yaml` and
  `src/configs/summary_package.yaml`. Both declare the same two buckets
  (`validate`, `integrity`); the package one is kept separate so a
  package-specific bucket can be added without touching the skill config.
- The `semgrep` stage accepts `backend: auto | opengrep | ast_grep`;
  the resolved backend is recorded in `ScanResult.stage_backends["semgrep"]`.

## Prerequisites

The **semgrep** stage requires [opengrep](https://github.com/opengrep/opengrep) (open-source semgrep fork) or the official semgrep CLI.

### Install opengrep (recommended)

```bash
# Linux x86_64
mkdir -p .bin
curl -L --fail https://github.com/opengrep/opengrep/releases/latest/download/opengrep_manylinux_x86 \
  -o .bin/opengrep
chmod +x .bin/opengrep
```

### Install semgrep (fallback)

```bash
pip install semgrep
```

The stage looks for either binary on `$PATH` and accepts an explicit
`binary_path`.

### Install ast-grep (optional backup backend)

If neither opengrep nor semgrep is available, the stage falls back to [ast-grep-py](https://ast-grep.github.io/):

```bash
pip install ast-grep-py
```

ast-grep provides AST-level pattern matching using its own rule set at `src/configs/stages/ast_grep.yaml`. The backend is selected automatically (prefer opengrep > ast-grep) or explicitly via `SemgrepStage.run(backend="ast_grep")`.

The used backend is recorded in `ScanResult.stage_backends["semgrep"]`.

```bash
# Install ast-grep backend
pip install "security-skill-scan[ast-grep]"
```

## Install

```bash
# Editable checkout, with test tooling
pip install -e ".[dev]"

# Or install the package itself
pip install .
```

Bundled configs and prompts are package data. LLM credentials are not
bundled; set `SECURITY_SKILL_SCAN_LLM_CONFIG=/path/to/llm_config.yaml`, or
place `src/configs/llm/llm_config.yaml` in a source checkout.

## Quickstart

```bash
# Direct call: one entrypoint per target kind. The call you make is the
# declaration of what you are scanning.
python -c "
import asyncio
from security_skill_scan import scan_skill
result = asyncio.run(scan_skill('./examples/malicious_skill'))
print(result.target_kind, result.flow_used, result.overall_risk_level)
"

python -c "
import asyncio
from security_skill_scan import scan_package
result = asyncio.run(scan_package('./examples/clean_skill'))
print(result.target_kind, result.flow_used, result.overall_risk_level)
"

# CLI: the subcommand states the target kind.
python -m security_skill_scan skill   ./examples/malicious_skill
python -m security_skill_scan package ./examples/clean_skill

# REST API
# The package exports an app factory, not an app instance, so uvicorn needs
# `--factory` pointed at `create_app`. Scan state lives in process memory, so
# run one worker; up to 4 scans run concurrently inside it.
uvicorn security_skill_scan.api:create_app --factory --workers 1

# Build a ZIP for the target. The scanner looks for the shallowest SKILL.md
# (skill) or README.md / manifest.json / mcp.json (package), so an outer
# directory is fine.
(cd examples && zip -r /tmp/skill.zip malicious_skill)
(cd examples && zip -r /tmp/package.zip clean_skill)

# POST /scans scans a skill ZIP.
curl -X POST localhost:8000/scans \
  -F 'file=@/tmp/skill.zip'
# → 202 {"scan_id": "...", "target_kind": "skill", "flow_used": "default_flow"}

# POST /package-scans scans a package ZIP. Same multipart shape.
curl -X POST localhost:8000/package-scans \
  -F 'file=@/tmp/package.zip'
# → 202 {"scan_id": "...", "target_kind": "package", "flow_used": "package_flow"}

#   GET  /health
#   GET  /scans/{scan_id}
#   DELETE /scans/{scan_id}   # cancel + drop in-memory state
#   GET  /scans/{scan_id}/audit
#   GET  /scans/{scan_id}/audit/stream
```

The two REST endpoints take the same multipart body (`file`) and both return
202 as soon as the archive is stored; the flow is fixed by the service
configuration and cannot be selected per request. Uploads are capped at
100 MB compressed and 100 MB extracted, matching the reader's total scan
budget; the cap bounds disk use, though archives nested inside the upload
still expand against the scan budget at scan time. The endpoint a client
posts to is the declaration of the target kind: `POST /scans` runs
`scan_skill()`, `POST /package-scans` runs `scan_package()`. The response
carries `target_kind` and `flow_used` (the configured flow's name) back to
the client. Extraction runs in the background, so a corrupt or unsafe
archive is reported through `GET /scans/{scan_id}` as
`status="failed"`, `error="invalid_archive: ..."`. Only an upload that
cannot even be stored (empty, or over the byte budget) is rejected
synchronously with `400` and `{"error": "invalid_archive"}`. The
service extracts the ZIP into a temporary directory and deletes it when the
scan finishes or is cancelled; `DELETE /scans/{scan_id}` also cancels a
running scan. Finished results are kept for one hour by default, with at most
128 retained; pass `scan_registry_ttl_seconds=` to `create_app()` to change
the window (`None` disables expiry).

`create_app(default_flow_path=...)` takes the directory that holds
`default_flow.yaml` and `package_flow.yaml` (or any flow YAML inside it), so a
single path configures both endpoints. A custom flow should keep the built-in
stage names: the summary stage scores findings by the stage that produced
them, so findings from a renamed stage are not counted. `stage_timeout_seconds=` (default 900)
bounds one stage: when it expires the stage is abandoned, its findings are
treated as empty, and a `stage_timeout` audit event is recorded — the rest of
the scan still runs, but the result is reported as `status="failed"` with
`error="stage_timeout: ..."` so a partial run never looks like a clean one. A
scan is also reported as `status="failed"` when a stage raises or when the
target, a directory, a file, or an archive member cannot be read; in that case
`error` lists the failed stage or unreadable path. The Python entry points
accept the same budget as
`scan_skill(..., stage_timeout_seconds=...)`; `None` disables it.

## License

Apache-2.0
