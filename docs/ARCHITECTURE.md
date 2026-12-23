# fsecurity Architecture

```text
                       +----------------------------------------+
                       |            fcode (host)                |
                       |  /hack  /bounty  /sec-audit            |
                       |  panels: Scope Guard, Findings,        |
                       |          Attack Surface, Reports       |
                       +-----------------+----------------------+
                                         | MCP stdio (rmcp 3.14)
                                         v
+----------------------------------------+---------------------------------------+
| fsecurity-mcp  (10 locked tools)                                               |
|  scope_status  scope_validate  audit_workspace  scan_secrets                   |
|  probe_http_surface  check_cors_headers  record_finding  list_findings         |
|  export_report  panel_snapshot                                                 |
+----------------------------------------+---------------------------------------+
                                         | in-process calls
                                         v
+--------------------------------------------------------------------------------+
| fsecurity-core                                                                 |
|  scope.rs     fail-closed Scope Guard, DNS pinning, rate limiter, budget       |
|  whitebox.rs  secrets, sinks, IaC, dependency adapters (osv, cargo-audit, npm) |
|  blackbox.rs  headers, cookies, CORS, exposures, redirect, methods, baseline,  |
|               TLS certificate inspection (rustls + custom verifier)            |
|  tools.rs     typed external CLI adapters (no shell, scope validated)          |
|  findings.rs  deterministic dedup key + proof hash, SQLite + JSONL ledger      |
|  report.rs    deterministic Markdown, SARIF 2.1.0, HackerOne-style drafts      |
|  panel.rs     shared panel wire contract v1 (5 kinds, 256 KiB cap)             |
+----------------+------------------------------------+--------------------------+
                 |                                    |
                 v                                    v
        .fsecurity/ledger.sqlite              target workspace (read-only)
        .fsecurity/evidence.jsonl             authorized HTTP targets (scoped)
```

## Request lifecycle

1. `fsecurity-mcp` loads `ServerContext` at startup. A configured `scope.toml`
   that fails to parse aborts startup. Without a scope the server starts in a
   fail-closed state: `scope_status` reports `configured: false` and every
   scope/network tool returns `scope_not_configured`.
2. `tools/call` resolves the tool spec and runs the handler on a blocking
   thread (`spawn_blocking`) so SQLite, filesystem and rate-limited HTTP work
   never stalls the MCP control plane.
3. Result payloads are `structuredContent` JSON. Failures return
   `CallToolResult::structured_error` with `{ok:false, tool, error:{code,
   message, details?}}`, so denials are visible and machine-readable.
4. Tool arguments are additionalProperties:false objects validated by the
   handler; paths for audit/scan/export are canonicalized and confined to the
   configured workspace root.
5. `probe_http_surface` calls `Scope::authorize` before each request. The
   returned decision carries pinned resolved addresses and effective RPS; the
   shared `RateLimiter` spaces requests and enforces `max_requests`.
6. Findings and surface items are persisted to the SQLite ledger; the JSONL
   mirror appends one event per upsert. Dedup keys keep ids and `first_seen`
   stable while incrementing `occurrences`.
7. Reports are pure functions over the ordered ledger rows. Same ledger state
   yields byte-identical Markdown, SARIF and HackerOne drafts.

## Module boundaries

- `fsecurity-core` has no MCP or CLI dependency and can be embedded in other
  Rust tools. It is synchronous; async callers wrap it in `spawn_blocking`.
- `fsecurity-mcp` owns transport, tool schemas, schema lock and path
  confinement for model-facing inputs.
- `fsecurity-cli` (binary `fsecurity`) reuses `ServerContext` and tool
  handlers for `panel`, and core functions for every other subcommand.
- `plugin/fcode-plugin.toml` is the v2 Vertical Pack manifest validated against
  fcode v1.0.6 host rules: three modes, four panels (declared per-panel
  commands, one source each, host refresh triggers), commands, static tools,
  middleware hints and one MCP bridge. Top-level keys remain compatible with
  fcode's v1 plugin parser.

## Determinism

- `dedup_key = sha256(module | asset | location | title)` over normalized text.
- `proof_hash = sha256(description | evidence | reproduction)`.
- Report exporters sort findings by severity rank then id and never embed
  wall-clock timestamps.
- Schema lock hashes canonical JSON (sorted object keys) of every tool schema.

## Failure policy

| Failure | Behavior |
| :--- | :--- |
| Invalid or missing scope for active tool | `scope_not_configured` or startup failure |
| Out-of-scope URL, method, path, CIDR, metadata host | Typed `ScopeError` before any socket |
| DNS rebinding | Client pinned to validated addresses; proxies disabled |
| Redirect to another host | Never followed; reported as a surface note |
| Missing external binary | `tool_unavailable`; no fabricated output |
| Missing dependency auditor | Adapter entry with `available: false`, honest note |
| Ledger or report I/O error | Structured tool error; CLI exit non-zero |
| Schema drift | `validate_registry()` fails; MCP server refuses to start |
