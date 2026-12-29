# Contributing

Thanks for improving `fsecurity`.

The shared way of working (issues, `/assign` and `/unassign`, pull requests,
review and merge) is defined once in the organization
[CONTRIBUTING.md](https://github.com/ftooling/.github/blob/main/CONTRIBUTING.md).
This file holds only the technical rules for `fsecurity`.

## Development checks

```bash
just check
just workflows
just deny
```

`just check` runs `cargo fmt --all -- --check`,
`cargo clippy --workspace --all-targets -- -D warnings`, builds the binaries,
runs `cargo test --workspace` (including the live loopback E2E test), and runs
`scripts/check-repo-hygiene.sh` (zero em-dash characters, zero committed
secrets).

All Cargo commands respect `CARGO_BUILD_JOBS=2` in the justfile to keep
parallel memory pressure low. You can override it in the environment.

## Rules

- Edition 2024, `unsafe_code = "forbid"` in every crate.
- No `chrono`; time handling uses `jiff`. `cargo deny check` enforces the ban.
- Do not weaken the Scope Guard. Security-relevant changes need negative tests:
  out-of-scope URL, metadata endpoint, loopback without flag, wrong port,
  method not allowlisted, path traversal, active gate, deep gate, budget
  exhaustion.
- Every MCP tool schema change regenerates `crates/fsecurity-mcp/schema-lock.json`
  with `just schema-lock`; review and commit the diff together.
- No shell execution in adapters or panel actions. Argument vectors only.
- Never commit real credentials or target data. Test fixtures generate fake
  secrets at runtime and must stay redacted in evidence.
- No em-dash characters (U+2014) in source, docs, comments or commits.
- Add tests for every behavior change and run the loopback E2E before opening a
  pull request.

## License

By contributing you agree that your contributions are licensed under
AGPL-3.0-or-later.
