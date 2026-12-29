# Configuration Reference

AgentSSAS configuration is carried by `AgentSSASConfig` (defined in `src/agent_ssas/core/framework/config/settings.py`). It is loaded from the `ssas` section of JiuwenSwarm's `config.yaml` and can be overridden by `SSAS_`-prefixed environment variables. The configuration is injected into each module (access adaptation, data preprocessing, pipeline, data modeling, threat analysis, storage, presentation, and the detection module manager).

Related documentation:

- [Switch Decision Policy](../how-to/switch-decision-policy.md): how to use `decision_policy`
- [HTTP API Reference](./http-api.md): runtime effects of the HTTP mode configuration
- [Detection Modules Reference](./detection-modules.md): relationship between the `modules` section and module.yaml

## Loading Order and Precedence

The loading order is:

1. **Defaults**: the dataclass defaults of the `AgentSSASConfig` fields.
2. **The `ssas` section of config.yaml**: `AgentSSASConfig.from_dict(data)` reads the `ssas` section and recognizes known fields only (unknown fields are ignored); `from_dict(None)` uses the field defaults but still applies the `SSAS_` environment variable overrides. `AgentSSASConfig.from_yaml(path)` reads the whole config.yaml and extracts the `ssas` section; a file without an `ssas` section is equivalent to the default configuration and likewise still applies the `SSAS_` environment variable overrides. AgentSSAS itself ships and auto-loads no configuration file: `from_yaml` is for embedders reading their own config.yaml (for JiuwenSwarm, its `config.yaml`, whose `ssas` section templates live under `jiuwenswarm/resources/config*.yaml` in the JiuwenSwarm repository); the JiuwenSwarm integration actually loads through `from_dict(ssas_cfg)`.
3. **`SSAS_`-prefixed environment variables**: applied on top of the above, with the highest precedence.

That is: `SSAS_` environment variables > the config.yaml `ssas` section > field defaults.

Environment variable parsing rules:

- Boolean fields: values are case-insensitive; `true` is truthy, everything else is falsy.
- Integer/float fields: if parsing fails, the environment variable is ignored (the original value is kept).
- `SSAS_MODE`: converted to the `AgentSSASMode` enum (`inprocess` / `http`); invalid values are ignored.
- `SSAS_HOME`: maps to the `ssas_home` field and also participates in storage root resolution (see below).

## Full AgentSSASConfig Field Reference

| Field | Type | Default | Environment variable | Description |
|-------|------|---------|----------------------|-------------|
| `enabled` | bool | `true` | `SSAS_ENABLED` | Global switch |
| `mode` | str (`inprocess` / `http`) | `inprocess` | `SSAS_MODE` | Operating mode |
| `http_endpoint` | str | `http://localhost:8443` | `SSAS_HTTP_ENDPOINT` | HTTP mode server address (used by the client) |
| `http_timeout` | float | `5.0` | `SSAS_HTTP_TIMEOUT` | HTTP client timeout in seconds |
| `http_token` | str / None | `None` | `SSAS_HTTP_TOKEN` | Bearer token authentication; enabled when not None and non-empty, an empty string is a configuration error |
| `http_host` | str | `localhost` | `SSAS_HTTP_HOST` | HTTP server listen address; a non-loopback address requires `http_token` |
| `http_port` | int | `8443` | `SSAS_HTTP_PORT` | HTTP server port |
| `ssas_home` | str / None | `None` | `SSAS_HOME` | Storage root; when None, resolved via the environment variable chain |
| `storage_backend` | str | `sqlite` | — | Storage backend (Reserved; only `sqlite` is currently supported, other values are ineffective and log a warning) |
| `event_ttl_days` | int | `30` | `SSAS_EVENT_TTL_DAYS` | Event retention in days (cleanup semantics below) |
| `alert_ttl_days` | int | `90` | `SSAS_ALERT_TTL_DAYS` | Alert retention in days (cleanup semantics below) |
| `report_file_ttl_days` | int | `90` | `SSAS_REPORT_FILE_TTL_DAYS` | OCSF threat report JSON file retention in days (`reports/threat_log/`, cleanup semantics below) |
| `cleanup_interval_hours` | int | `24` | `SSAS_CLEANUP_INTERVAL_HOURS` | Interval in hours for the periodic TTL background cleanup (`<= 0` disables the periodic cleanup) |
| `rail_priority` | int | `80` | `SSAS_RAIL_PRIORITY` | Rail execution priority (Reserved, not effective in current version) |
| `enable_exception_hooks` | bool | `true` | `SSAS_ENABLE_EXCEPTION_HOOKS` | Exception hooks switch (Reserved, not effective in current version) |
| `risk_report_threshold` | str | `low` | `SSAS_RISK_REPORT_THRESHOLD` | Risk reporting threshold (reserved field, not effective in the current version; does not affect what is reported) |
| `auth_timeout` | float | `2.0` | `SSAS_AUTH_TIMEOUT` | Timeout in seconds for auth-mode subscribers (auth analysis runs on the module worker thread; the event loop stays schedulable while waiting, so the timeout takes real effect) |
| `max_pending` | int | `256` | `SSAS_MAX_PENDING` | Per-module cap on pending analyses (queued + in flight); notify and auth are counted separately and share this cap: once notify reaches it, new notify analyses are skipped with a warning; once auth reaches it, the analysis is not enqueued and the default report per `auth_timeout_policy` is returned immediately |
| `decision_policy` | str | `observe_only` | `SSAS_DECISION_POLICY` | Decision policy name |
| `modules` | dict | `{}` | — | Per detection module configuration |

Notes:

- `mode` corresponds to the `AgentSSASMode` enum: `inprocess` (in-process library mode, zero network latency) and `http` (standalone HTTP service mode, shared by multiple agents).
- `risk_report_threshold` takes one of the five risk levels (`safe` / `low` / `medium` / `high` / `critical`). The field is currently only read and stored by settings and **does not filter what is actually reported**; it is a reserved field.
- `auth_timeout`: when an auth-mode subscriber does not return within this time, the module default policy applies. Auth analysis always runs on the module-dedicated worker thread and the event loop stays schedulable while waiting, so the timeout takes real effect for every auth module (the upper bound on waiting is "the analysis currently executing + the module's own analysis"); after a timeout the worker thread finishes running but the result is discarded. In `active_protection` deployments, if analysis takes longer than `auth_timeout`, the timeout-allow path is taken more often, so adjust the value accordingly.
- `max_pending`: counts queued plus in-flight pending analyses per module; notify and auth are counted separately and share the same cap (the counts are not merged, so notify saturating the cap never starves auth, which has queue priority). Once the notify count reaches the cap, new notify analyses of that module are skipped with a warning (the raw event has already been persisted); once the auth count reaches the cap, the analysis is not enqueued and the module's `auth_timeout_policy` default report is returned immediately with a warning, without waiting for the worker thread. It only has a practical effect for modules with `detection_execution: worker_thread` (auth analysis always runs on the worker thread). Values below 1 are treated as 1 with a warning (also when constructing `AgentSSASConfig` directly or via `dataclasses.replace`).
- `modules` has no corresponding environment variable and can only be configured via config.yaml.
- `storage_backend`, `rail_priority`, `enable_exception_hooks`, and `risk_report_threshold` are reserved fields, not effective in the current version. `storage_backend` currently supports `sqlite` only; when any other value is passed, `from_dict` logs a warning (without raising) and the actual backend remains SQLiteStore.

## TTL Data Cleanup

`event_ttl_days`, `alert_ttl_days`, and `report_file_ttl_days` control the automatic cleanup of expired data. The cleanup mapping is:

- **Core database ssas_core.db**: the `events` and `raw_events` tables are cleaned per `event_ttl_days`; the `alerts` table is cleaned per `alert_ttl_days`;
- **Module databases**: each module's `process.db` is cleaned per `event_ttl_days`; `result.db` is cleaned per `alert_ttl_days` (`process.db` is lazily created: the database file is created on the first access of `process_store`, and its cleanup is skipped while not instantiated);
- **Threat report files**: OCSF threat report JSON files under `reports/threat_log/` are cleaned per `report_file_ttl_days` (judged by the render timestamp embedded in the file name, falling back to file mtime when parsing fails).

There are three trigger points:

1. once at startup, in `AgentSSASBackend.initialize()` (a cleanup failure does not affect initialization);
2. during operation, once every cumulative 100 event reports, triggered asynchronously in the background (never blocking the reporting path);
3. a periodic timer fallback: after a successful initialization a background task runs the cleanup once every `cleanup_interval_hours` hours (default 24), guaranteeing an upper bound on data retention even for low-traffic processes; a single cleanup failure is only logged and does not stop subsequent rounds. The task is cancelled on `close()`.

Setting `event_ttl_days` / `alert_ttl_days` / `report_file_ttl_days` to `<= 0` disables the cleanup of the corresponding targets (data is retained forever). Setting `cleanup_interval_hours` to `<= 0` disables the periodic cleanup (the startup cleanup and the report-count-triggered cleanup remain).

## Complete config.yaml `ssas` Section Example

```yaml
ssas:
  # Global switch
  enabled: true
  # Operating mode: inprocess (default) / http
  mode: inprocess

  # Storage configuration
  ssas_home:                  # When empty, resolved via SSAS_HOME > JIUWENSWARM_DATA_DIR > JIUWENSWARM_HOME > ~/.jiuwenswarm
  storage_backend: sqlite     # Reserved; only sqlite is currently supported, other values are ineffective and log a warning
  event_ttl_days: 30
  alert_ttl_days: 90
  report_file_ttl_days: 90    # Retention in days for threat report JSON files under reports/threat_log/
  cleanup_interval_hours: 24  # Interval in hours for the periodic TTL background cleanup (<= 0 disables)

  # Rail configuration (the following three are reserved and not effective in the current version)
  rail_priority: 80              # Reserved; not effective in the current version
  enable_exception_hooks: true   # Reserved; not effective in the current version
  risk_report_threshold: low     # Reserved; not effective in the current version and does not affect what is reported

  # Decision policy: observe_only (default) / active_protection / custom policy name
  decision_policy: observe_only

  # Timeout in seconds for auth-mode subscribers
  auth_timeout: 2.0
  # Per-module cap on pending analyses (queued + in flight); notify and auth are counted separately and share it;
  # notify reaching the cap skips new analyses with a warning, auth reaching the cap returns the auth_timeout_policy default report immediately
  max_pending: 256

  # HTTP mode only (effective when mode=http)
  http_endpoint: "http://localhost:8443"
  http_timeout: 5.0
  http_token:                  # Unset (Null) disables authentication; a configured value must be non-empty
  http_host: "localhost"       # A non-loopback address (e.g. 0.0.0.0) requires http_token
  http_port: 8443

  # Per detection module configuration
  modules:
    test_detection:
      enabled: true
```

Note: the JiuwenSwarm user config.yaml does not include an `ssas` section by default; you must add it explicitly and set `enabled: true` to enable SSAS.

## Storage Path Resolution

The storage root (`ssas_home`) is resolved with the following precedence:

```text
SSAS_HOME > JIUWENSWARM_DATA_DIR > JIUWENSWARM_HOME > ~/.jiuwenswarm
```

- If the `AgentSSASConfig.ssas_home` field (settable via config.yaml or the `SSAS_HOME` environment variable) is non-empty, it is used directly.
- If the field is None, the first non-empty value from the environment variable chain above is used.
- If none is set, it falls back to `~/.jiuwenswarm` under the user's home directory.

The final storage path rule is `storage_path = <ssas_home>/ssas`, that is:

```text
<ssas_home>/
└── ssas/                        # storage_path
    ├── ssas_core.db             # Core database (raw_events and other tables)
    ├── modules/<module_name>/   # Independent storage per detection module
    │   ├── process.db
    │   ├── result.db
    │   └── config/
    └── reports/threat_log/      # OCSF threat logs
```

## modules Section Structure

`modules` is a dictionary keyed by detection module name that provides per-module configuration. The current version supports overriding a module's enable switch:

```yaml
ssas:
  modules:
    agent_moss:
      enabled: true        # Overrides the enabled default from module.yaml
    security_rail_detection:
      enabled: true
    test_detection:
      enabled: false
```

Rules:

- Keys must exactly match the `name` field of the detection module's `module.yaml`; a typo does not raise an error, but the startup log emits a warning (`config.yaml 中配置的模块名 '<name>' 未找到对应的检测模块`).
- The value for each module is a dictionary; the `enabled` field is currently recognized. Modules with `enabled: false` are skipped during the startup scan (no plugin loading, no storage creation, no subscription registration).
- This section is a reserved extension point for runtime module configuration; future versions may carry more module-level parameters.

The module's own declaration (subscribed events, plugins, analysis parameters, etc.) is defined in module.yaml; see the [Detection Modules Reference](./detection-modules.md). For the steps to enable and disable modules, see [Enable and Disable Detection Modules](../how-to/enable-disable-detection-modules.md).

## Environment Variable Quick Reference

```bash
SSAS_ENABLED=true
SSAS_MODE=inprocess
SSAS_HTTP_ENDPOINT=http://localhost:8443
SSAS_HTTP_TIMEOUT=5.0
SSAS_HTTP_TOKEN=<token>
SSAS_HTTP_HOST=0.0.0.0
SSAS_HTTP_PORT=8443
SSAS_HOME=/path/to/home
SSAS_EVENT_TTL_DAYS=30
SSAS_ALERT_TTL_DAYS=90
SSAS_REPORT_FILE_TTL_DAYS=90
SSAS_CLEANUP_INTERVAL_HOURS=24
SSAS_RAIL_PRIORITY=80
SSAS_ENABLE_EXCEPTION_HOOKS=true
SSAS_RISK_REPORT_THRESHOLD=low
SSAS_AUTH_TIMEOUT=2.0
SSAS_MAX_PENDING=256
SSAS_DECISION_POLICY=observe_only
```

In addition, three environment variables participate only in the storage root resolution chain: `JIUWENSWARM_DATA_DIR` and `JIUWENSWARM_HOME` (neither carries the `SSAS_` prefix), plus `SSAS_HOME` at the head of the chain, which also maps to the `ssas_home` field.

## Related Documentation

- [Event Format Reference](./event-format.md)
- [Detection Modules Reference](./detection-modules.md)
- [HTTP API Reference](./http-api.md)
- Repository root [README.md](../../../README.md)
