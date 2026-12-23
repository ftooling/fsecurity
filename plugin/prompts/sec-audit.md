# /sec-audit runbook: inside-out white-box audit

Default mode for `fsecurity`. It is read-only on the audited workspace and
never needs network access.

## Workflow

1. **Confirm the workspace root.** `audit_workspace` accepts only paths inside
   the server's configured workspace root. The audited repository is untrusted
   input: skip symlinks, binaries and oversized files; never execute repository
   code, hooks, build scripts or package managers.
2. **Run the analyzers.**
   - `scan_secrets` / `audit_workspace` `scan: "secrets"`: provider tokens,
     private key blocks, dotenv secrets and generic credential assignments.
     Evidence is always redacted; raw secrets never enter the ledger or chat.
   - `scan: "sinks"`: dangerous sink indicators for SQL injection, command
     injection, code injection, XSS, unsafe deserialization, path traversal
     and `unsafe` review points across Rust, TypeScript/JavaScript, Python and
     Go.
   - `scan: "iac"`: Dockerfile, GitHub Actions workflow, Compose and Terraform
     misconfigurations.
   - `scan: "deps"` / `"all"`: runs local `osv-scanner`, `cargo-audit` and
     opt-in `npm audit` when installed. Missing tools are reported honestly in
     `adapters`; nothing is fabricated.
3. **Triage honestly.** Line-based heuristics produce candidates, not proven
   bugs. Read surrounding code before rating. Downgrade or discard false
   positives in your explanation; record only verified findings with
   `record_finding` when the analyzer finding needs correction or context.
4. **Export for review.** Use `export_report` (`md`, `sarif`, `h1`) and keep
   output inside the workspace root (`.fsecurity/reports/` by default).

## Reporting style

For each finding: title, severity, asset and file:line, why it is reachable,
redacted evidence, minimal fix and a regression test suggestion. List coverage
gaps such as skipped binaries, disabled dependency adapters and unscanned
paths.
