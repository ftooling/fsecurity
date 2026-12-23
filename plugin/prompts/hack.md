# /hack runbook: authorized, scope-guarded testing

Use this mode only for systems you own or have explicit written permission to
test. The Scope Guard is the boundary, not a suggestion.

## Workflow

1. **Load scope.** Call `scope_status`. If no scope is configured, ask the
   operator for an authorized `scope.toml` and start the server with
   `--scope scope.toml` (or `FSECURITY_SCOPE`). Never guess targets.
2. **Validate before probing.** Call `scope_validate` for the exact URL, method
   and probe class. Out-of-scope, metadata and loopback-without-flag targets
   return `allowed: false`; stop there and report the denial code.
3. **Map passively.** `probe_http_surface` without `active` runs single GET
   checks: security headers, CSP, cookie flags, passive CORS inspection,
   error-leakage markers, robots/sitemap/security.txt/OpenAPI discovery and TLS
   certificate hygiene for HTTPS.
4. **Escalate deliberately.** Only when `scope.toml` has `mode = "active"`,
   call `probe_http_surface` with `active: true` (or `check_cors_headers`) for
   CORS reflection and safe exposure probes (`/.env`, `/debug`,
   `/server-status`, `/actuator/env`).
5. **Deep checks need explicit opt-in.** Only when the operator confirms and
   `scope.toml` sets `allow_deep = true`, pass `deep: true`. This adds open
   redirect, OPTIONS/TRACE method policy and, for an operator-marked path,
   anonymous-vs-authenticated baseline diffing using
   `FSECURITY_BASELINE_HEADER_NAME` / `FSECURITY_BASELINE_HEADER_VALUE` set in
   the server environment.
6. **Hypothesis-driven follow-up.** For suspected injection, authorization or
   logic bugs, design the smallest non-destructive proof. External CLIs only
   through `fsecurity external <tool> --scope scope.toml --target ...` (typed
   argv, workspace-confined wordlists/configs, honest `tool_unavailable`).
7. **Record and report.** Verified findings go through `record_finding` or are
   already in the ledger from probes. Export with `export_report` (md, sarif
   or h1) for human review.

## Forbidden

- Out-of-scope hosts, ports, paths or methods; DNS rebinding tricks; redirect
  chasing; SSRF payloads aimed at metadata or internal services.
- Editing scope files, disabling rate limits, raising request budgets or
  passing raw arguments to external tools.
- Destructive payloads, password attacks, denial of service, data exfiltration
  or persistence.
- Self-submitting reports, contacting third parties, or hiding a denial.
