# Repository and install

The repository root is the install entry for the aggregate distribution `openjiuwen-security`: a single wheel containing the modules of all six components, including the Windows native guard binaries. Each component also has its own `pyproject.toml` and can be installed separately from its own directory. All components require Python 3.11 or newer.

---

## 1. Decide what to install

| What you need | Install | Extra preparation |
| --- | --- | --- |
| allow / ask / deny before a tool call | `agent-shield` | None; tree-sitter is installed with the package |
| Intercept Windows file, process, and network access | `agent-shield` + `agent-security-dll` | Windows x64; the binaries ship inside the aggregate wheel, and only a standalone `agent-shield` install needs the separate binary package |
| Run commands inside a sandbox | `jiuwenbox` | Linux needs bubblewrap; Windows needs an administrator setup for accounts, WFP, and ACLs |
| Observe agent runtime behavior and detect threats | `agent-ssas` | HTTP mode also needs `[http]` |
| Store API keys and tokens encrypted | `security-gateway` | None |
| Mask sensitive spans in streaming output | `security-mask` | None |

## 2. Environment

| Component | Platform | Runtime dependencies |
| --- | --- | --- |
| Agent SSAS | Windows / Linux / macOS | `PyYAML`; HTTP mode also needs `[http]` (fastapi, uvicorn, httpx) |
| JiuwenBox | Linux; Windows x64 | pydantic, fastapi, uvicorn, httpx, mcp; Linux needs bubblewrap, and network isolation also needs iproute2, iptables, nftables |
| agent-shield | Cross-platform; native guards are Windows x64 only | `PyYAML` plus four tree-sitter packages (bash / pwsh / batch parsing); DLL guard also needs `[dll-guard]` and `agent-security-dll` (the `openjiuwen-security` aggregate bundles the binaries and its `[dll-guard]` extra carries the remaining runtime dependency) |
| Security Gateway | Cross-platform | `cryptography`, `PyYAML` |
| Security Mask | Cross-platform | No third-party runtime dependency |

JiuwenBox's Windows runtime needs a one-time administrator setup for accounts, WFP, and ACLs. When the environment is not ready, the service fails to start instead of reporting a successful start that cannot serve traffic. See [JiuwenBox](JiuwenBox.md) and `jiuwenbox/README.md`.

agent-shield's `process_guard.exe` must be built locally or installed from the `agent-security-dll` binary package (the `openjiuwen-security` aggregate wheel already bundles that binary package, so no separate fetch is needed). DLL guard supports x64 and WOW64 root and child processes on a Windows x64 host.

## 3. Local install

### Aggregate package (what the pipeline ships)

The repository root is the aggregate package: one git URL delivers every component, and the Windows native guard binaries (`agent_security_guard.dll` x64/x86, `process_guard.exe`, and the validation manifests) ship inside the wheel, so `agent-security-dll` does not need a separate install:

```bash
pip install "openjiuwen-security @ git+https://gitcode.com/openJiuwen/agent-security.git@<tag>"
# Windows DLL guard adds the remaining runtime dependency via the extra:
pip install "openjiuwen-security[dll-guard] @ git+https://gitcode.com/openJiuwen/agent-security.git@<tag>"
```

Mutual exclusion: the aggregate bundles all six modules. Do not also install the `agent-shield` / `agent-ssas` / `security-mask` / `jiuwenbox` / `security-gateway` / `agent-security-dll` subpackages, or the modules will be duplicated.

The rest of this section installs components individually. From the repository root, enter each component directory.

### Agent SSAS

```bash
cd agent_ssas
uv venv
uv pip install -e .
uv pip install -e ".[http]"
```

If you only need in-process detection, skip `[http]`.

### JiuwenBox

```bash
cd jiuwenbox
uv venv
uv sync
uv pip install -e .
```

Wheel build, server startup, and Windows setup live in [jiuwenbox/README.md](../../../jiuwenbox/README.md). Sample policies are in `jiuwenbox/src/jiuwenbox/configs/`.

### agent-shield

```bash
cd agent_shield
pip install -e ".[dev]"
pytest
```

For the Windows DLL guard, install the binary package as well:

```bash
pip install -e ".[dll-guard]"
pip install agent-security-dll
# From a source checkout you can also install locally:
# pip install agent-security-dll==0.2.0 --find-links ../foundation/agent-security-dll/build/wheels
```

### Security Gateway

```bash
cd security_gateway
pip install -e ".[dev]"
pytest tests -q
```

### Security Mask

```bash
cd foundation/security-mask
pip install -e ".[dev]"
pytest
```

## 4. Verify the install

| Component | How to check | Expected |
| --- | --- | --- |
| Agent SSAS | `python -c "import agent_ssas"`; for HTTP mode, start the service and call `/health` | Import succeeds; the service reports healthy |
| JiuwenBox | Start `jiuwenbox-server`, then `curl http://127.0.0.1:8321/health` | `status: ok` and the active runtime |
| agent-shield | `pytest` | Tests pass; DLL guard cases are skipped when binaries are missing |
| Security Gateway | `pytest tests -q` | All tests under `tests/unit` pass |
| Security Mask | `pytest` | `test_stream_mask.py` passes |

JiuwenBox's `/api/v1/capabilities` also reports which runtimes are available on the host. On Windows, probe it before deciding whether to create a sandbox.

## 5. Where to go next

| Component | In-repo document |
| --- | --- |
| Agent SSAS | [Agent SSAS](Agent%20SSAS.md); the full tutorial set is `agent_ssas/docs/README.md` |
| JiuwenBox | [JiuwenBox](JiuwenBox.md); API and deployment notes are in `jiuwenbox/README.md` and `jiuwenbox/docs/jiuwenbox_server_api.md` |
| agent-shield | [Agent Shield](Agent%20Shield.md); the design document is `agent_shield/docs/agent_shield-design.md` |
| Security Gateway | [Security Gateway](Security%20Gateway.md) |
| Security Mask | [Security Mask](Security%20Mask.md) |

Note: the leftover `agent-ssas/` and `jiuwen_security/` directories contain only historical build artifacts, no source, and no installable component. The live directories are `agent_ssas/` and `agent_shield/`.
