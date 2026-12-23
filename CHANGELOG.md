# Changelog

## 0.1.0 - 2026-12-23

- Initial Rust vertical pack `fsecurity` (`f*cksecurity`) for `fcode`.
- `fsecurity-core`:
  - fail-closed Scope Guard with strict `scope.toml`, DNS pinning,
    private/loopback/metadata blocking, deny lists, methods, paths, time
    windows, rate limiter and request budget;
  - deterministic finding model with dedup keys, proof hashes, redaction and
    SQLite plus JSONL evidence ledger;
  - white-box analyzers for secrets, dangerous sinks (Rust, TS/JS, Python, Go),
    Dockerfile, GitHub Actions, Compose and Terraform misconfigurations, plus
    dependency adapters (`osv-scanner`, `cargo-audit`, opt-in `npm audit`);
  - black-box probe engine for headers, CSP, cookies, CORS reflection, error
    leakage, passive surface discovery, exposure probes, open redirect, method
    policy, authenticated baseline diffing and TLS certificate hygiene;
  - safe typed external CLI adapters (`nuclei`, `nmap`, `ffuf`, `subfinder`,
    `httpx`, `semgrep`) with NO shell and honest missing-binary errors;
  - deterministic Markdown, SARIF 2.1.0 and HackerOne-style report exporters.
- `fsecurity-mcp`: ten typed MCP tools with SHA-256 locked schemas.
- `fsecurity` CLI: `doctor`, `scope init/check/status`, `audit`, `probe`,
  `findings list`, `report`, `panel`, `external`, `mcp serve`.
- `plugin/fcode-plugin.toml` v2 Vertical Pack with `/hack`, `/bounty` and
  `/sec-audit` modes and four declarative UI panels.
- Live loopback E2E test covering scope denial, inside-out audit, outside-in
  probe, SARIF/Markdown/HackerOne exports and MCP stdio JSON-RPC calls.
- Pinned `release.yml` workflow that builds Linux x64 binaries, packages the
  plugin pack and `SHA256SUMS.txt`, and publishes a GitHub Release on `v*` tags.
