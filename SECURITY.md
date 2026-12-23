# Security Policy

## Supported versions

Security fixes land on the `main` branch.

## Reporting a vulnerability

Do not open a public issue for a suspected vulnerability in `fsecurity`.
Use the repository's private GitHub security advisory form and include:

- affected component (core, MCP server, CLI, plugin pack) and commit,
- reproduction steps or a proof of concept,
- scope/authorization precondition at the time of testing,
- impact assessment and whether you need coordinated disclosure timing.

Never include real credentials, private scope files, customer data or
third-party target details in a report. Use synthetic values.

## Threat model

`fsecurity` is an offensive-capable workbench for authorized testing. The
assets it protects are the operator's workstation, the audited workspace and
any third party that could be reached if a scope restriction failed.

### Trust boundaries

| Component | Trust | Controls |
| :--- | :--- | :--- |
| `scope.toml` | Operator trusted, strictly parsed | Unknown keys rejected, schema version pinned, target allowlists required, metadata/link-local always blocked, loopback and private ranges require explicit flags and CIDRs |
| Target URLs and HTTP responses | Untrusted | Fail-closed `Scope::authorize` before every socket, DNS pinned to validated addresses, redirects disabled, bounded bodies, sanitized evidence, secrets redacted |
| Audited repository | Untrusted | Read-only walk, symlinks skipped, binaries and oversized files skipped, code never executed, findings redacted, paths confined to workspace root in MCP tools |
| MCP tool arguments | Untrusted model input | Locked JSON schemas with `additionalProperties: false`, path confinement, argument validation, no shell execution |
| External CLI adapters | Installed local tools | Typed argv only (no shell), scope validation before binary lookup/spawn, workspace-confined wordlists/configs, honest `tool_unavailable` errors |
| Evidence ledger and reports | Operator trusted output | Dedup keys, proof hashes, append-only JSONL mirror, exports confined to workspace root, deterministic rendering |

### Non-goals

- `fsecurity` does not sandbox the target; it only refuses to touch targets
  outside the declared scope.
- Node names inside external tools (`nuclei`, `nmap`, `ffuf`, `subfinder`,
  `httpx`, `semgrep`) are trusted to do what those tools do; adapters only
  constrain arguments and targets.
- The evidence ledger is not encrypted at rest. Store it on disk with
  appropriate filesystem permissions and keep secrets out of evidence.

## Safe harbor

Only test systems you own or have explicit written authorization to test.
Reports of vulnerabilities in `fsecurity` itself are welcome under this
policy; reports about third-party systems are out of scope.
