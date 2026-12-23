# Detection Rules and Probe Modules

SARIF `helpUri` values for findings without a CWE point here. Findings with a
CWE link to `https://cwe.mitre.org/data/definitions/<n>.html`.

## White-box modules

| Module | Finding | Severity | CWE | OWASP |
| :--- | :--- | :--- | :--- | :--- |
| `secret-aws-access-key` | Hardcoded AWS access key id | high | CWE-798 | A07:2021 |
| `secret-github-token` | Hardcoded GitHub token | high | CWE-798 | A07:2021 |
| `secret-github-fine-grained-pat` | Hardcoded GitHub fine-grained PAT | high | CWE-798 | A07:2021 |
| `secret-gitlab-token` | Hardcoded GitLab personal access token | high | CWE-798 | A07:2021 |
| `secret-stripe-live-key` | Hardcoded Stripe live secret key | high | CWE-798 | A07:2021 |
| `secret-slack-token` | Hardcoded Slack token | high | CWE-798 | A07:2021 |
| `secret-private-key-block` | Embedded private key material | critical | CWE-798 | A07:2021 |
| `secret-generic-assignment` | Possible hardcoded credential in assignment | medium | CWE-798 | A07:2021 |
| `secret-dotenv` | Secret value committed in a dotenv file | high | CWE-798 | A07:2021 |
| `sink-sql-injection` | Formatted SQL query (Python, JS/TS template literal, Go `fmt.Sprintf`, Rust `format!`) | high | CWE-89 | A03:2021 |
| `sink-command-injection` | Shell command execution (Python `shell=True`/`os.system`, JS `child_process.exec`, Go `sh -c`, Rust `sh -c`) | high | CWE-78 | A03:2021 |
| `sink-code-injection` | Dynamic code evaluation (`eval`/`exec`, `new Function`) | high | CWE-95 | A03:2021 |
| `sink-unsafe-deserialization` | Pickle/marshal/dill/YAML load (Python) | medium | CWE-502 | A08:2021 |
| `sink-xss` | Unescaped DOM/template sink | high/medium | CWE-79 | A03:2021 |
| `sink-path-traversal` | Request-derived filesystem path (JS/TS) | medium | CWE-22 | A01:2021 |
| `sink-unsafe-rust` | `unsafe` block review point | low | CWE-119 | A04:2021 |
| `iac-docker-base-image` | Unpinned container base image | low | CWE-1357 | A06:2021 |
| `iac-docker-root-user` | Container runs as root | medium | CWE-250 | A05:2021 |
| `iac-docker-secret` | Secret-like ENV/ARG baked into image | high | CWE-798 | A07:2021 |
| `iac-docker-remote-script` | Remote script piped to shell | medium | CWE-494 | A08:2021 |
| `iac-docker-remote-add` | Remote `ADD` instruction | low | CWE-494 | A08:2021 |
| `iac-actions-unpinned` | GitHub Action not pinned to a commit SHA | medium | CWE-1357 | A06:2021 |
| `iac-actions-write-all` | Workflow requests write-all permissions | medium | CWE-250 | A05:2021 |
| `iac-actions-pull-request-target` | `pull_request_target` trigger | medium | CWE-1357 | A05:2021 |
| `iac-actions-script-injection` | Event expression interpolated into `run:` | high | CWE-78 | A03:2021 |
| `iac-compose-privileged` | Privileged container in compose file | high | CWE-250 | A05:2021 |
| `iac-compose-docker-socket` | Docker socket mounted | high | CWE-250 | A05:2021 |
| `iac-compose-host-network` | Host network mode | medium | CWE-250 | A04:2021 |
| `iac-terraform-public-acl` | Public cloud storage ACL | high | CWE-284 | A01:2021 |
| `iac-terraform-public-database` | Publicly accessible database | high | CWE-284 | A01:2021 |
| `iac-terraform-open-ingress` | Ingress open to the internet | medium | CWE-284 | A01:2021 |
| `dependency-osv` | Vulnerable dependency reported by `osv-scanner` | mapped | CWE (or CWE-1104) | A06:2021 |
| `dependency-cargo-audit` | Vulnerable dependency reported by `cargo audit` | mapped from CVSS | CWE-1104 | A06:2021 |
| `dependency-npm-audit` | Vulnerable npm dependency | mapped | CWE-1104 | A06:2021 |

Line-based sink and IaC checks are candidates for review, not proof. Static
evidence always includes `file:line` and the redacted source line.

## Black-box modules

| Module | Finding | Severity | CWE | OWASP | Class |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `http-headers` | Missing CSP, nosniff, clickjacking protection, HSTS, Referrer-Policy | medium/low | CWE-693 / CWE-1021 / CWE-319 | A05/A02 | passive |
| `http-csp` | CSP allows `unsafe-inline` or `unsafe-eval` | low | CWE-693 | A05:2021 | passive |
| `http-hsts` | HSTS max-age below 180 days | low | CWE-319 | A02:2021 | passive |
| `http-info-disclosure` | `Server` or `X-Powered-By` banner | low | CWE-200 | A05:2021 | passive |
| `cookie-flags` | Cookie missing HttpOnly / SameSite / Secure | medium/low | CWE-1004 / CWE-1275 / CWE-614 | A05:2021 | passive |
| `cors-misconfig` | Wildcard CORS, wildcard with credentials | low/high | CWE-942 | A05:2021 | passive/active |
| `error-leakage` | Stack trace or database error in body | medium | CWE-209 | A05:2021 | passive |
| `cors-reflection` | Reflected Origin (with or without credentials) | high/medium | CWE-942 | A05:2021 | active |
| `exposure-dotenv` | Exposed `.env` file (values redacted) | high | CWE-538 | A05:2021 | active |
| `exposure-debug` | Debug endpoint exposes error details | high | CWE-215 | A05:2021 | active |
| `exposure-server-status` | Server status endpoint exposed | medium | CWE-200 | A05:2021 | active |
| `exposure-actuator` | Spring Actuator env endpoint exposed | high | CWE-200 | A05:2021 | active |
| `open-redirect` | Open redirect via `next` parameter | high | CWE-601 | A01:2021 | deep |
| `method-tampering` | TRACE advertised / TRACE enabled | low/high | CWE-693 | A05:2021 | deep |
| `auth-baseline` | Protected path returns identical content anonymously | high | CWE-306 | A07:2021 | deep |
| `tls-hygiene` | Chain/hostname validation failure, self-signed, expired, expiring soon, not yet valid, handshake failure | high/medium/low | CWE-295 | A02:2021 | passive (HTTPS) |
