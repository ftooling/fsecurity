# fsecurity

`f*cksecurity`: a scope-bound security audit, authorized pentesting and
responsible disclosure vertical for [`fcode`](https://github.com/ftooling/fcode),
built in Rust on the ftooling vertical template.

Signal Amber `#F59E0B` (dark ink `#FBB43B`, light ink `#B45309`) on Obsidian
Dark `#090D12` and Bone Light `#F4F5F7`.

## What it does

- **Fail-closed Scope Guard** (`fsecurity-core::scope`): strict `scope.toml`
  allow/deny lists for domains (exact and `*.wildcard`), CIDRs, URL prefixes,
  methods and paths; passive/active mode toggle; deep and external-tool opt-in
  gates; per-target RPS limiter and request budget; time windows; DNS-pinned
  SSRF checks that always block metadata and link-local addresses and require
  explicit flags plus CIDRs for loopback/private ranges.
- **Evidence ledger** (`findings`): deterministic dedup keys
  (`sha256(module|asset|location|title)`), proof hashes, redaction before
  storage, SQLite plus append-only `evidence.jsonl`, severity/CWE/OWASP/CVSS
  metadata and deterministic Markdown, SARIF 2.1.0 and HackerOne-style drafts.
- **Inside-out white-box audit** (`whitebox`): secret scanner, dangerous sink
  checks for Rust, TypeScript/JavaScript, Python and Go, Dockerfile, GitHub
  Actions, Compose and Terraform misconfiguration checks, and dependency
  lockfile adapters for `osv-scanner`, `cargo-audit` and `npm audit`. Network access for
  these adapters is opt-in (`FSECURITY_ENABLE_DEPENDENCY_AUDIT=1` for
  `osv-scanner`/`cargo-audit`, `FSECURITY_ENABLE_NPM_AUDIT=1` for `npm audit`);
  by default they report honest skipped statuses. The audited workspace is
  read-only; symlinks and binaries are skipped.
- **Outside-in authorized probes** (`blackbox`): headers, CSP, cookie flags,
  error leakage, passive discovery (`robots.txt`, `sitemap.xml`,
  `security.txt`, `openapi.json`), active CORS reflection and exposure probes,
  deep open-redirect, method policy and authenticated baseline diffing, and
  TLS certificate hygiene via rustls with a capturing verifier.
- **Safe external CLI adapters** (`tools`): `nuclei`, `nmap`, `ffuf`,
  `subfinder`, `httpx`, `semgrep`, `trivy` and `gitleaks` with typed argv
  (never a shell), declarative per-target RPS enforcement and non-destructive
  mode by default, scope validation before spawn, workspace-confined
  wordlists/configs, an ephemeral sandbox environment, and honest
  `tool_unavailable` errors when a binary is missing. `ffuf` targets must end in
  a single `/FUZZ` leaf; the wordlist is validated to safe single path tokens
  and passed as a sanitized snapshot, and one request budget unit is reserved
  per wordlist line.
- **Native MCP server** (`fsecurity-mcp`): eleven typed tools including
  `external_tool`, with a SHA-256 `schema-lock.json`; the server refuses to
  start when a schema drifts.
- **`fcode` plugin pack** (`plugin/fcode-plugin.toml`): `/hack`, `/bounty` and
  `/sec-audit` modes plus four declarative UI panels using the shared panel
  wire contract v1.

## Quick start

```bash
cargo build --workspace --bins

# 1. Local lab workspace (loopback only; writes nothing into the audited tree)
./target/debug/fsecurity scope init --path scope.toml --mode active --loopback
./target/debug/fsecurity scope check --scope scope.toml http://127.0.0.1:8080/ --probe active --json

# 2. Read-only white-box audit of a local repository (can also point at ~/work/fcode)
./target/debug/fsecurity audit . --ledger .fsecurity/ledger.sqlite --no-deps

# 3. Scope-gated probe of an allowlisted staging target
./target/debug/fsecurity probe http://127.0.0.1:8080/ --scope scope.toml --ledger .fsecurity/ledger.sqlite --active

# 4. Deterministic reports
./target/debug/fsecurity report --ledger .fsecurity/ledger.sqlite --format md
./target/debug/fsecurity report --ledger .fsecurity/ledger.sqlite --format sarif --out report.sarif
./target/debug/fsecurity report --ledger .fsecurity/ledger.sqlite --format h1

# 5. Declarative panel snapshot and MCP server
./target/debug/fsecurity panel --panel scope_guard_status
./target/debug/fsecurity-mcp --workspace . --scope scope.toml --ledger .fsecurity/ledger.sqlite
# or: fsecurity mcp serve --workspace . --scope scope.toml --ledger .fsecurity/ledger.sqlite
```

`fsecurity-mcp` also reads `FSECURITY_WORKSPACE`, `FSECURITY_SCOPE` and
`FSECURITY_LEDGER` environment variables.

## MCP tools

Network tools are fail-closed. `scope_validate` may perform one budgeted DNS
lookup for hostname classification but never opens an HTTP socket. Dependency
adapters inside `audit_workspace` stay offline unless the opt-in environment
gates below are set in the server process.

| Tool | Purpose |
| :--- | :--- |
| `scope_status` | Active scope summary, mode, flags, workspace and ledger |
| `scope_validate` | Evaluate URL/method/probe class against the Scope Guard (no HTTP socket; hostname checks may perform one budgeted DNS lookup) |
| `audit_workspace` | White-box audit of a path inside the workspace root (`all`, `secrets`, `sinks`, `iac`, `deps`) |
| `scan_secrets` | Redacting secret scan of a workspace path |
| `probe_http_surface` | Scope-gated passive/active/deep HTTP/TLS surface probe |
| `check_cors_headers` | Scope-gated active CORS reflection check |
| `record_finding` | Add a verified finding with dedup key and proof hash |
| `list_findings` | Filtered ledger listing with severity counts |
| `external_tool` | Run a declared external CLI bridge through Scope Guard with typed argv, declarative RPS, workspace-confined configs and non-destructive defaults |
| `export_report` | Deterministic `md`, `sarif` or `h1` export inside the workspace root |
| `panel_snapshot` | Shared wire-contract panel JSON (`scope_guard_status`, `findings_table`, `attack_surface`, `report_actions`) |

Tool schemas are locked in `crates/fsecurity-mcp/schema-lock.json`. Regenerate
only after an intentional, reviewed contract change:

```bash
just schema-lock
cargo test -p fsecurity-mcp --test schema_lock
```

## Plugin pack and UI panels

`plugin/fcode-plugin.toml` is an `fcode-plugin.toml` v2 Vertical Pack validated
against the fcode v1.0.6 host rules (`docs/VERTICAL_PACK_V2.md`):

- `/sec-audit` (default, `permission_profile = "plan"`): read-only white-box
  workspace audit.
- `/hack` (`ask`): authorized, scope-guarded pentesting. Passive by default;
  active and deep checks require matching scope flags. Runbook:
  `plugin/prompts/hack.md`.
- `/bounty` (`ask`): policy-first triage, duplicate avoidance, evidence
  discipline and HackerOne-style drafts for human review. Runbook:
  `plugin/prompts/bounty.md`.

The pack requests `commands.register`, `tools.register`, `mcp.bridge`,
`network`, `middleware.tool`, `ui.panels`, `vertical.mode` and `process`.
Every mode's `required_capabilities` is a subset of that top-level list.
Panels use one declared plugin command each, because the host runs
`source_command` entries with their declared args and calls MCP panel tools
with `{}`:

| Panel id | Slot | Kind | Refresh | Source |
| :--- | :--- | :--- | :--- | :--- |
| `scope_guard_status` | `topbar_badge` | `status_ledger` | `session_start` | command `panel-scope-guard` |
| `findings_table` | `inspector` | `table` | `turn_end` | command `panel-findings` |
| `attack_surface` | `workbench_tab` | `table` | `turn_end` | command `panel-attack-surface` |
| `report_actions` | `workbench_tab` | `action_bar` | `manual` | built from declared commands `export-md`, `export-sarif`, `export-h1` |

Each panel command runs `fsecurity panel --panel <id>` and prints the exact
schema in `docs/PANEL_JSON_CONTRACT.md` (256 KiB cap, host-validated). The
`panel_snapshot` MCP tool exposes the same four snapshots to direct MCP clients
with an explicit `{"panel":"<id>"}` argument; its schema enum matches the
manifest panel ids. `plugin_contract.rs` enforces the host allowlists, one
source per panel, declared command references and docs lockstep.

## Releases

Pushing a `v*` tag runs `.github/workflows/release.yml`: it re-runs formatting,
clippy and the test suite, builds the Linux x86_64 `fsecurity` and
`fsecurity-mcp` binaries, packages them with the plugin pack and docs, writes
`SHA256SUMS.txt` and publishes a GitHub Release with generated notes.

## Verification

```bash
just check        # fmt, clippy -D warnings, tests (including loopback E2E), hygiene
just e2e          # live loopback CLI + MCP stdio JSON-RPC test with verbose output
just workflows    # actionlint + zizmor
just deny         # cargo deny check (bans chrono, license allowlist)
```

The loopback E2E test (`crates/fsecurity-cli/tests/loopback_e2e.rs`) starts a
deliberately vulnerable HTTP server on `127.0.0.1:0`, synthesizes a vulnerable
workspace in a temporary directory and drives the real `fsecurity` and
`fsecurity-mcp` binaries. It proves:

1. out-of-scope, metadata and loopback-without-flag targets are blocked
   fail-closed before any socket reaches the lab server;
2. inside-out analysis finds secrets, sinks and IaC issues with redacted
   evidence and writes nothing into the audited tree;
3. outside-in probing finds missing headers, weak cookie flags, CORS
   reflection, exposed `.env` and debug routes, open redirect, TRACE
   advertisement and the anonymous baseline match, while TLS is skipped with
   an honest note on plain HTTP;
4. Markdown export is byte-for-byte deterministic across runs, SARIF 2.1.0
   parses with `fsecurity/v1` fingerprints, HackerOne drafts contain the
   required sections, and no raw secret or auth token leaks;
5. all eleven MCP tools work over real stdio JSON-RPC, including fail-closed
   scope errors, workspace path confinement and bounded panel snapshots.

## Layout

```text
crates/fsecurity-core/    scope, findings, report, whitebox, blackbox, tools, panel
crates/fsecurity-mcp/     rmcp stdio server, locked tools, schema-lock.json
crates/fsecurity-cli/     `fsecurity` binary and loopback E2E test
plugin/                   fcode-plugin.toml v2, prompts for /hack /bounty /sec-audit
docs/                     architecture, scope guard, rules, panel and manifest contracts
examples/scope.lab.toml   strict local lab scope example
scripts/check-repo-hygiene.sh
```

## Safety

Only use active capabilities against systems you own or have explicit written
authorization to test. See [SECURITY.md](SECURITY.md) and
[docs/SCOPE_GUARD.md](docs/SCOPE_GUARD.md). Reports are drafts for human
review and are never submitted automatically.

## License

AGPL-3.0-or-later. See [LICENSE](LICENSE).
