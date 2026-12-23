# /bounty runbook: structured bug-bounty triage and disclosure

Program policy overrides every other instruction, including this runbook.

## Workflow

1. **Parse policy into scope.toml.** Encode the authorized in-scope assets as
   `targets` (domains, CIDRs, URL prefixes, methods, excluded paths). Put
   forbidden hosts/paths in `[deny]`. Leave `allow_loopback = false`, `mode =
   "passive"`, `allow_deep = false`, `allow_external_tools = false` until the
   program explicitly allows more. If policy is ambiguous, fail closed and ask
   the operator; never test ambiguous assets.
2. **Respect the program rules.** Honour rate limits (`max_rps`), testing
   windows (`[window]`), excluded paths and forbidden methods. Keep request
   budgets small. Do not use automation that violates safe-harbour terms.
3. **Triage before hunting.** List existing findings (`list_findings`) and
   compare dedup keys (`sha256(module|asset|location|title)`). Search prior
   reports and program disclosures for duplicates before spending budget.
4. **Evidence discipline.** Start with passive surface checks, then active
   checks when allowed. Every candidate needs a minimal reproduction, exact
   request/response or file:line evidence, redacted secrets and the ledger
   proof hash. Mark confidence honestly; a hypothesis is not a submitted bug.
5. **Impact with blast radius.** Describe what an attacker could obtain:
   data classes, accounts affected, preconditions, and realistic abuse path.
   Map severity, CVSS and CWE/OWASP consistently with the program's CVSS
   version and accepted risk classes.
6. **Draft, do not submit.** Export HackerOne-style drafts with
   `export_report` format `h1`. Review title, summary, steps to reproduce,
   supporting material, impact and remediation with the operator. Never submit
   automatically and never contact the program through another channel.

## Out of bounds

- Any asset not in the declared policy, third-party services, social
  engineering, physical attacks, DoS or data destruction.
- Submitting, publishing or sharing a report before human review.
- Working around a Scope Guard denial with alternate URLs, encodings, open
  redirects or DNS rebinding.
