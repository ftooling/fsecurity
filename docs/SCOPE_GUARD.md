# Scope Guard

Every active network or external-tool operation in `fsecurity` starts with
`Scope::authorize` (or the external gate). A request that does not match the
declared scope fails closed with a typed `ScopeError` before any socket is
opened. Dependency audit adapters (`osv-scanner`, `cargo-audit`) stay offline
unless `FSECURITY_ENABLE_DEPENDENCY_AUDIT=1`; `npm audit` requires
`FSECURITY_ENABLE_NPM_AUDIT=1`.

## `scope.toml` reference

```toml
schema_version = 1                # required, must be 1
engagement = "acme-q1"            # report subject, 1..=96 chars
mode = "passive"                  # passive (default) | active
allow_loopback = false            # default false; loopback also needs an explicit CIDR
allow_deep = false                # default false; unlocks payload-carrying deep checks
allow_external_tools = false      # default false; unlocks safe external CLI adapters
max_rps = 2.0                     # global requests per second, 0.01..=1000
timeout_ms = 5000                 # 100..=120000
max_body_bytes = 1048576          # 1024..=16777216
max_requests = 100                # 1..=100000, shared budget across a server/CLI run
methods = ["GET", "HEAD"]         # global method allowlist; default GET, HEAD

[window]                          # optional RFC 3339 testing window
not_before = "2026-12-24T00:00:00Z"
not_after = "2026-12-31T23:59:59Z"

[deny]
domains = ["*.internal"]          # exact or *.wildcard, evaluated before allow
cidrs = ["169.254.0.0/16"]
paths = ["/admin/delete", "/logout"]
methods = ["DELETE"]

[[targets]]
name = "local-lab"                # unique, 1..=96 chars
domains = ["localhost"]           # exact or *.wildcard
cidrs = ["127.0.0.1/32"]          # required for loopback/private/non-public addresses
url_prefixes = ["http://127.0.0.1:8080/"]   # required, origin + path prefix, no query/fragment
methods = ["GET", "HEAD", "OPTIONS"]        # optional, inherits global methods when empty
excluded_paths = ["/admin/shutdown"]        # optional path-prefix exclusions
max_rps = 2.0                     # optional per-target RPS override
```

Unknown keys, missing targets, empty engagement, duplicate target names,
invalid CIDRs, wildcard mistakes, URL prefixes that are not covered by the
target's `domains` or `cidrs`, and unsupported schema versions are rejected at
load time.

## Evaluation order

1. Schema validation and probe-class gate:
   - `passive`: always allowed.
   - `active`: requires `mode = "active"`.
   - `deep`: requires `mode = "active"` and `allow_deep = true`.
2. Testing window (`[window]`): now must be within `not_before`/`not_after`.
3. URL parsing: absolute `http` or `https` only, no credentials, host present.
4. Method: normalized uppercase, must be in global `methods`, not in
   `deny.methods`, and allowed by the matched target.
5. Host denylist: known metadata host names are always denied; `deny.domains`
   then applies.
6. Paths: the raw path and up to four successive percent-decodings are
   checked. Any `.` or `..` segment, backslash, NUL, repeated slash (`//`),
   encoded slash/NUL (`%2f`, `%5c`, `%00` in any decoded stage) or encoding
   that keeps changing past four passes triggers `path_traversal`. `deny.paths`
   and target `excluded_paths` are checked with segment-boundary prefix
   matching against every raw/decoded/collapsed variant, so `//admin/delete`,
   `/%2fadmin/delete`, `/admin/%2fdelete`, `/%252fadmin/delete` and triple-encoded
   traversal all fail closed.
7. Target match: at least one target `url_prefixes` entry must match scheme,
   host, effective port and path prefix. If the path matched but the method did
   not, the error is `method_not_allowed`; otherwise `prefix_not_allowed`.
8. DNS resolution and pinning: literal IPs skip DNS. Host names resolve once;
   every resolved address is canonicalized (IPv4-mapped IPv6 becomes IPv4) and
   evaluated. The returned `ScopeDecision` carries the pinned addresses and
   the HTTP client uses `resolve_to_addrs` so the connection cannot be rebound.
9. Address policy for every resolved IP:
   - metadata IPs (`169.254.169.254`, `169.254.170.2`, `100.100.100.200`,
     `fd00:ec2::254`) are always denied;
   - `deny.cidrs` is checked before allow rules;
   - link-local (`169.254.0.0/16`, `fe80::/10`) is always denied;
   - loopback (`127.0.0.0/8`, `::1`) requires `allow_loopback = true` and an
     explicit target CIDR containing the address;
   - RFC 1918, CGNAT, IPv6 ULA and other non-public ranges require an explicit
     target CIDR containing the address;
   - public addresses pass when the host matches a target domain or the address
     matches a target CIDR.
10. Rate limiting: callers acquire a slot from the shared `RateLimiter` before
    sending. The limiter spaces requests per target using `max_rps` / target
    override and enforces the `max_requests` budget.

## Validation and DNS budget

`scope check` (CLI) and `scope_validate` (MCP) never open an HTTP socket, but
hostname checks do resolve DNS once to classify addresses. MCP `scope_validate`
charges one unit of the shared `max_requests` budget before resolving and is
annotated as a network tool for that reason; invalid arguments do not consume
budget. Literal IP URLs need no DNS lookup.

## External tool bridges

The `external_tool` MCP tool and CLI bridges cover `nuclei`, `nmap`, `ffuf`,
`subfinder`, `httpx`, `semgrep`, `trivy` and `gitleaks`. Every bridge uses
typed argv with no shell, validates its plan before binary discovery or spawn,
and enforces declarative per-target RPS from the matched scope target (clamped
downward to the tool's accepted precision). Tools default to non-destructive
mode; only `nuclei` supports opt-in deep mode and payload-carrying or
destructive flags are denied for all others. Local targets, wordlists and
configs for `semgrep`, `trivy`, `gitleaks` and `ffuf` must stay inside the
workspace root. Children run with an ephemeral sandbox `HOME`, `XDG_*` and temp
directory that is removed on exit, inherited credentials are cleared, and a
missing binary returns an honest `tool_unavailable` error without fabricated
output. Trivy runs with implicit workspace config loading disabled and a
validated offline vulnerability database copied from the user cache into the
sandbox while database, check and Java DB updates remain disabled; Nuclei
update checks stay disabled and installed templates are resolved from
`NUCLEI_TEMPLATES_DIR`, the Nuclei template config or `~/nuclei-templates` and
staged into the sandbox configuration and default template path. Captured
stdout and stderr are redacted for secret-like values before they are returned.

## Fail-closed properties

- DNS rebinding: resolution happens inside `authorize`; the client is pinned
  to the validated addresses, proxies are disabled (`no_proxy`) and redirects
  are never followed (`Policy::none`).
- Scope widening: there is no API to mutate a loaded scope; an MCP server that
  cannot load `scope.toml` fails at startup, and a server without a scope fails
  closed on every network or scope tool.
- External tools: `check_external_tools` requires `mode = "active"` and
  `allow_external_tools = true` before any plan is built. Plans are validated
  before binary discovery or spawn.
- Request budget: every HTTP request, every budgeted DNS validation and every
  measurable external-tool request consumes from `max_requests`; exhaustion
  returns `request_budget_exceeded`. `ffuf` reserves one unit per sanitized
  wordlist line (validated to safe single path tokens, written to a snapshot
  file, target must end in `/FUZZ`, exclusions checked per word); other external
  network tools consume one unit per invocation and enforce their own rate
  flags, so size `max_requests` for the tool you run. `scope_validate` charges
  one unit when it may perform a DNS lookup.
- Output confinement: `export_report` refuses final symlinks, re-validates after
  directory creation, and writes with `O_NOFOLLOW` on Unix. External tool
  output paths are symlink-checked before planning.

## Testing windows and time

`window` timestamps are RFC 3339 and parsed with `jiff`. The Scope Guard
never uses `chrono`; `deny.toml` bans it.
