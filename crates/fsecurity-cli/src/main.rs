// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Furkan Köykıran

//! `fsecurity` command line interface.
//!
//! Subcommands: `doctor`, `scope init|check|status`, `audit`, `probe`,
//! `findings list`, `report`, `panel`, `external`, `mcp serve`.

use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;

use fsecurity_core::blackbox::{ProbeOptions, probe_http_surface};
use fsecurity_core::findings::{
    Finding, FindingFilter, FindingSource, Ledger, Severity, sort_findings,
};
use fsecurity_core::report::{ReportFormat, export_report};
use fsecurity_core::scope::{ProbeClass, Scope};
use fsecurity_core::tools::{ExternalOptions, ExternalTool, run_external};
use fsecurity_core::whitebox::{AuditOptions, audit_workspace};
use fsecurity_core::{VERSION, find_binary, sha256_hex};

const HELP: &str = "\
fsecurity: scope-bound security audit, authorized pentesting and disclosure vertical

USAGE:
    fsecurity <COMMAND> [OPTIONS]

COMMANDS:
    doctor                     Show version and external tool availability
    scope init                 Write a strict starter scope.toml
    scope check <url>          Evaluate a URL against the Scope Guard (policy + DNS only)
    scope status               Print the active scope summary
    audit <path>               Read-only white-box audit of a local workspace
    probe <url>                Scope-gated HTTP/TLS surface probe
    findings list              List findings from the evidence ledger
    report                     Export Markdown, SARIF 2.1.0 or HackerOne drafts
    panel --panel <id>         Print a declarative fcode UI panel snapshot
    external <tool>            Run an installed security CLI through the safe adapter
    mcp serve                  Run the native stdio MCP server

Run `fsecurity <COMMAND> --help`-style flags on each command for details.
All network operations require a scope.toml allowlist and fail closed.
";

const DIAGNOSTIC_BINARIES: &[&str] = &["cargo-audit", "osv-scanner", "npm"];

fn all_external_binaries() -> Vec<&'static str> {
    DIAGNOSTIC_BINARIES
        .iter()
        .copied()
        .chain(ExternalTool::ALL.iter().map(|tool| tool.binary()))
        .collect()
}

fn external_tool_list() -> String {
    ExternalTool::ALL
        .iter()
        .map(|tool| tool.as_str())
        .collect::<Vec<_>>()
        .join("|")
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
        print!("{HELP}");
        return ExitCode::SUCCESS;
    }
    if args[0] == "--version" || args[0] == "-V" {
        println!("fsecurity {VERSION}");
        return ExitCode::SUCCESS;
    }
    let rest = &args[1..];
    let result = match args[0].as_str() {
        "doctor" => cmd_doctor(rest),
        "scope" => cmd_scope(rest),
        "audit" => cmd_audit(rest),
        "probe" => cmd_probe(rest),
        "findings" => cmd_findings(rest),
        "report" => cmd_report(rest),
        "panel" => cmd_panel(rest),
        "external" => cmd_external(rest),
        "mcp" => return cmd_mcp(rest),
        other => Err(format!("unknown command `{other}`; try --help")),
    };
    match result {
        Ok(code) => code,
        Err(message) => {
            eprintln!("fsecurity: {message}");
            ExitCode::from(1)
        }
    }
}

fn usage_error(message: &str) -> ExitCode {
    eprintln!("fsecurity: {message}");
    ExitCode::from(1)
}

fn discover_scope(explicit: Option<PathBuf>) -> Option<PathBuf> {
    if let Some(path) = explicit {
        return Some(path);
    }
    if let Some(path) = std::env::var_os("FSECURITY_SCOPE") {
        return Some(PathBuf::from(path));
    }
    for candidate in [".fsecurity/scope.toml", "scope.toml"] {
        let path = PathBuf::from(candidate);
        if path.is_file() {
            return Some(path);
        }
    }
    None
}

fn default_ledger(explicit: Option<PathBuf>) -> PathBuf {
    if let Some(path) = explicit {
        return path;
    }
    if let Some(path) = std::env::var_os("FSECURITY_LEDGER") {
        return PathBuf::from(path);
    }
    PathBuf::from(".fsecurity/ledger.sqlite")
}

fn print_json(value: &serde_json::Value) {
    match serde_json::to_string_pretty(value) {
        Ok(text) => println!("{text}"),
        Err(error) => eprintln!("fsecurity: failed to encode JSON: {error}"),
    }
}

// ---------------------------------------------------------------------------
// doctor
// ---------------------------------------------------------------------------

fn cmd_doctor(args: &[String]) -> Result<ExitCode, String> {
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        println!(
            "USAGE: fsecurity doctor\n\nShows version, workspace, default scope/ledger presence and external tool availability."
        );
        return Ok(ExitCode::SUCCESS);
    }
    let cwd = std::env::current_dir().map_err(|error| error.to_string())?;
    println!("fsecurity {VERSION}");
    println!("workspace: {}", cwd.display());
    let scope = discover_scope(None);
    match &scope {
        Some(path) => println!("scope: {}", path.display()),
        None => {
            println!("scope: not configured (run `fsecurity scope init --loopback --mode active`)")
        }
    }
    let ledger = default_ledger(None);
    println!(
        "ledger: {} ({})",
        ledger.display(),
        if ledger.exists() {
            "present"
        } else {
            "not created yet"
        }
    );
    println!("external tools:");
    for binary in all_external_binaries() {
        match find_binary(binary) {
            Some(path) => println!("  {binary:<14} available  {}", path.display()),
            None => {
                println!("  {binary:<14} missing    adapters report honestly and fabricate nothing")
            }
        }
    }
    println!(
        "database adapters note: npm audit requires FSECURITY_ENABLE_NPM_AUDIT=1 (network access)."
    );
    Ok(ExitCode::SUCCESS)
}

// ---------------------------------------------------------------------------
// scope init | check | status
// ---------------------------------------------------------------------------

fn render_starter_scope(
    engagement: &str,
    mode: &str,
    allow_loopback: bool,
) -> Result<String, String> {
    if !engagement
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | ' '))
        || engagement.trim().is_empty()
    {
        return Err(
            "engagement must contain only ASCII letters, digits, spaces, - or _".to_string(),
        );
    }
    let active = mode == "active";
    if !matches!(mode, "passive" | "active") {
        return Err("mode must be passive or active".to_string());
    }
    let methods = if active {
        "[\"GET\", \"HEAD\", \"OPTIONS\", \"TRACE\"]"
    } else {
        "[\"GET\", \"HEAD\"]"
    };
    let target_methods = if active {
        "[\"GET\", \"HEAD\", \"OPTIONS\"]"
    } else {
        "[\"GET\", \"HEAD\"]"
    };
    let text = format!(
        "# SPDX-License-Identifier: AGPL-3.0-or-later\n\
         # fsecurity scope.toml (strict allowlist, fail-closed)\n\
         schema_version = 1\n\
         engagement = \"{engagement}\"\n\
         mode = \"{mode}\"\n\
         allow_loopback = {allow_loopback}\n\
         allow_deep = false\n\
         allow_external_tools = false\n\
         max_rps = 2.0\n\
         timeout_ms = 5000\n\
         max_body_bytes = 1048576\n\
         max_requests = 100\n\
         methods = {methods}\n\
         \n\
         [deny]\n\
         domains = [\"*.internal\"]\n\
         paths = [\"/admin/delete\", \"/logout\"]\n\
         methods = [\"DELETE\"]\n\
         \n\
         [[targets]]\n\
         name = \"example-placeholder\"\n\
         domains = [\"example.invalid\"]\n\
         url_prefixes = [\"https://example.invalid/\"]\n\
         methods = {target_methods}\n\
         excluded_paths = [\"/admin/shutdown\"]\n\
         # For an authorized local lab, pass --allow-loopback or add 127.0.0.1/32\n\
         # with allow_loopback = true explicitly.\n"
    );
    // Fail closed on our own template: it must parse before we write it.
    Scope::parse(&text).map_err(|error| format!("internal starter scope is invalid: {error}"))?;
    Ok(text)
}

fn cmd_scope(args: &[String]) -> Result<ExitCode, String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Ok(usage_error(
            "usage: fsecurity scope init|check|status [OPTIONS]",
        ));
    };
    let rest = &args[1..];
    match sub {
        "init" => {
            let mut path = PathBuf::from("scope.toml");
            let mut engagement = "local-lab".to_string();
            let mut mode = "passive".to_string();
            let mut loopback = false;
            let mut force = false;
            let mut iter = rest.iter();
            while let Some(arg) = iter.next() {
                match arg.as_str() {
                    "--path" => path = PathBuf::from(iter.next().ok_or("--path requires a value")?),
                    "--engagement" => {
                        engagement = iter.next().ok_or("--engagement requires a value")?.clone()
                    }
                    "--mode" => mode = iter.next().ok_or("--mode requires passive|active")?.clone(),
                    "--loopback" => loopback = true,
                    "--force" => force = true,
                    "-h" | "--help" => {
                        println!(
                            "USAGE: fsecurity scope init [--path scope.toml] [--engagement NAME] [--mode passive|active] [--loopback] [--force]"
                        );
                        return Ok(ExitCode::SUCCESS);
                    }
                    other => return Ok(usage_error(&format!("unknown argument `{other}`"))),
                }
            }
            if path.exists() && !force {
                return Ok(usage_error(&format!(
                    "{} already exists; refusing to overwrite without --force",
                    path.display()
                )));
            }
            let text = render_starter_scope(&engagement, &mode, loopback)?;
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
            }
            std::fs::write(&path, text).map_err(|error| error.to_string())?;
            println!("wrote {}", path.display());
            println!(
                "next: edit url_prefixes/cidrs for your authorized targets, then run `fsecurity scope check <url> --scope {}`",
                path.display()
            );
            Ok(ExitCode::SUCCESS)
        }
        "check" => scope_check(rest),
        "status" => scope_status(rest),
        other => Ok(usage_error(&format!("unknown scope subcommand `{other}`"))),
    }
}

fn scope_check(args: &[String]) -> Result<ExitCode, String> {
    let mut scope_path: Option<PathBuf> = None;
    let mut method = "GET".to_string();
    let mut probe = "passive".to_string();
    let mut json_output = false;
    let mut url: Option<String> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--scope" => {
                scope_path = Some(PathBuf::from(iter.next().ok_or("--scope requires a path")?))
            }
            "--method" => method = iter.next().ok_or("--method requires a value")?.clone(),
            "--probe" => {
                probe = iter
                    .next()
                    .ok_or("--probe requires passive|active|deep")?
                    .clone()
            }
            "--json" => json_output = true,
            "-h" | "--help" => {
                println!(
                    "USAGE: fsecurity scope check --scope scope.toml <url> [--method GET] [--probe passive|active|deep] [--json]"
                );
                return Ok(ExitCode::SUCCESS);
            }
            other if other.starts_with("--") => {
                return Ok(usage_error(&format!("unknown argument `{other}`")));
            }
            other => {
                if url.is_some() {
                    return Ok(usage_error("scope check accepts exactly one URL"));
                }
                url = Some(other.to_string());
            }
        }
    }
    let Some(url) = url else {
        return Ok(usage_error("scope check requires a URL"));
    };
    let Some(scope_path) = discover_scope(scope_path) else {
        return Ok(usage_error(
            "scope check requires --scope <path> (or FSECURITY_SCOPE)",
        ));
    };
    let scope = match Scope::load(&scope_path) {
        Ok(scope) => scope,
        Err(error) => {
            let payload = serde_json::json!({ "allowed": false, "error": error.to_json() });
            if json_output {
                print_json(&payload);
            } else {
                eprintln!("DENY [{}] {error}", error.code());
            }
            return Ok(ExitCode::from(2));
        }
    };
    let class = match probe.as_str() {
        "passive" => ProbeClass::Passive,
        "active" => ProbeClass::Active,
        "deep" => ProbeClass::Deep,
        other => {
            return Ok(usage_error(&format!(
                "--probe must be passive|active|deep, got `{other}`"
            )));
        }
    };
    match scope.authorize(&url, &method, class) {
        Ok(decision) => {
            let payload = serde_json::json!({
                "ok": true,
                "allowed": true,
                "decision": {
                    "url": decision.url,
                    "method": decision.method,
                    "host": decision.host,
                    "port": decision.port,
                    "resolved": decision.resolved,
                    "target": decision.target,
                    "max_rps": decision.max_rps(),
                    "probe": decision.probe,
                    "mode": decision.mode,
                }
            });
            if json_output {
                print_json(&payload);
            } else {
                println!(
                    "ALLOW {} {} -> target `{}` pinned {:?} (rps {})",
                    decision.method,
                    decision.url,
                    decision.target,
                    decision.pinned_sockets(),
                    decision.max_rps()
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Err(error) => {
            let payload =
                serde_json::json!({ "ok": true, "allowed": false, "error": error.to_json() });
            if json_output {
                print_json(&payload);
            } else {
                println!("DENY [{}] {error}", error.code());
            }
            Ok(ExitCode::from(2))
        }
    }
}

fn scope_status(args: &[String]) -> Result<ExitCode, String> {
    let mut scope_path: Option<PathBuf> = None;
    let mut json_output = false;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--scope" => {
                scope_path = Some(PathBuf::from(iter.next().ok_or("--scope requires a path")?))
            }
            "--json" => json_output = true,
            "-h" | "--help" => {
                println!("USAGE: fsecurity scope status [--scope scope.toml] [--json]");
                return Ok(ExitCode::SUCCESS);
            }
            other => return Ok(usage_error(&format!("unknown argument `{other}`"))),
        }
    }
    let Some(scope_path) = discover_scope(scope_path) else {
        return Ok(usage_error(
            "no scope configured; run `fsecurity scope init` or pass --scope",
        ));
    };
    let scope =
        Scope::load(&scope_path).map_err(|error| format!("{}: {error}", scope_path.display()))?;
    let summary = scope.summary_json();
    if json_output {
        print_json(&serde_json::json!({ "ok": true, "configured": true, "summary": summary }));
    } else {
        println!("engagement: {}", scope.engagement);
        println!("mode: {}", scope.mode.as_str());
        println!("allow_loopback: {}", scope.allow_loopback);
        println!("allow_deep: {}", scope.allow_deep);
        println!("allow_external_tools: {}", scope.allow_external_tools);
        println!("max_rps: {}", scope.max_rps);
        for target in &scope.targets {
            println!(
                "target `{}`: {} url_prefix(es)",
                target.name,
                target.url_prefixes.len()
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

// ---------------------------------------------------------------------------
// audit
// ---------------------------------------------------------------------------

fn print_findings_human(findings: &[Finding]) {
    for finding in findings {
        let location = finding.location.as_deref().unwrap_or("-");
        println!(
            "  [{:<8}] {:<14} {} {} ({})",
            finding.severity.as_str().to_ascii_uppercase(),
            finding.id,
            finding.module,
            finding.title,
            location
        );
    }
}

fn cmd_audit(args: &[String]) -> Result<ExitCode, String> {
    let mut path: Option<PathBuf> = None;
    let mut ledger_path: Option<PathBuf> = None;
    let mut json_output = false;
    let mut options = AuditOptions::default();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--ledger" => {
                ledger_path = Some(PathBuf::from(
                    iter.next().ok_or("--ledger requires a path")?,
                ))
            }
            "--json" => json_output = true,
            "--no-deps" => options.deps = false,
            "--secrets-only" => {
                options = AuditOptions {
                    secrets: true,
                    sinks: false,
                    iac: false,
                    deps: false,
                };
            }
            "--scan" => {
                let scan = iter
                    .next()
                    .ok_or("--scan requires all|secrets|sinks|iac|deps")?;
                options = match scan.as_str() {
                    "all" => AuditOptions::default(),
                    "secrets" => AuditOptions {
                        secrets: true,
                        sinks: false,
                        iac: false,
                        deps: false,
                    },
                    "sinks" => AuditOptions {
                        secrets: false,
                        sinks: true,
                        iac: false,
                        deps: false,
                    },
                    "iac" => AuditOptions {
                        secrets: false,
                        sinks: false,
                        iac: true,
                        deps: false,
                    },
                    "deps" => AuditOptions {
                        secrets: false,
                        sinks: false,
                        iac: false,
                        deps: true,
                    },
                    other => {
                        return Ok(usage_error(&format!(
                            "--scan must be all|secrets|sinks|iac|deps, got `{other}`"
                        )));
                    }
                };
            }
            "-h" | "--help" => {
                println!(
                    "USAGE: fsecurity audit [path] [--ledger ledger.sqlite] [--no-deps] [--secrets-only] [--scan all|secrets|sinks|iac|deps] [--json]\n\nThe audited workspace is read-only; findings are recorded in the ledger path (never inside the audited tree unless you point --ledger there)."
                );
                return Ok(ExitCode::SUCCESS);
            }
            other if other.starts_with("--") => {
                return Ok(usage_error(&format!("unknown argument `{other}`")));
            }
            other => {
                if path.is_some() {
                    return Ok(usage_error("audit accepts exactly one path"));
                }
                path = Some(PathBuf::from(other));
            }
        }
    }
    let target = path.unwrap_or_else(|| PathBuf::from("."));
    let report = audit_workspace(&target, &options).map_err(|error| error.to_string())?;
    let ledger_file = default_ledger(ledger_path);
    let mut created = 0usize;
    let mut updated = 0usize;
    if !report.findings.is_empty() {
        let mut ledger = Ledger::open(&ledger_file).map_err(|error| error.to_string())?;
        for finding in &report.findings {
            let outcome = ledger.upsert(finding).map_err(|error| error.to_string())?;
            if outcome.created {
                created += 1;
            } else {
                updated += 1;
            }
        }
    }
    let counts = |severity: Severity| {
        report
            .findings
            .iter()
            .filter(|f| f.severity == severity)
            .count()
    };
    if json_output {
        let payload = serde_json::json!({
            "ok": true,
            "report": report,
            "ledger": {
                "path": ledger_file.display().to_string(),
                "recorded": report.findings.len(),
                "created": created,
                "updated": updated,
            }
        });
        print_json(&payload);
    } else {
        println!("fsecurity audit {}", report.root);
        println!(
            "files: {} scanned, {} skipped, {} bytes, {} ms",
            report.files_scanned, report.skipped_files, report.bytes_scanned, report.duration_ms
        );
        println!(
            "findings: {} total (critical {}, high {}, medium {}, low {}, info {})",
            report.findings.len(),
            counts(Severity::Critical),
            counts(Severity::High),
            counts(Severity::Medium),
            counts(Severity::Low),
            counts(Severity::Info)
        );
        print_findings_human(&report.findings);
        if !report.adapters.is_empty() {
            println!("dependency adapters:");
            for adapter in &report.adapters {
                println!(
                    "  {:<12} available={} ran={} {}",
                    adapter.name, adapter.available, adapter.ran, adapter.note
                );
            }
        }
        println!(
            "ledger: {} (recorded {}, new {}, updated {})",
            ledger_file.display(),
            report.findings.len(),
            created,
            updated
        );
    }
    Ok(ExitCode::SUCCESS)
}

// ---------------------------------------------------------------------------
// probe
// ---------------------------------------------------------------------------

fn cmd_probe(args: &[String]) -> Result<ExitCode, String> {
    let mut scope_path: Option<PathBuf> = None;
    let mut ledger_path: Option<PathBuf> = None;
    let mut json_output = false;
    let mut active = false;
    let mut deep = false;
    let mut baseline_path: Option<String> = None;
    let mut url: Option<String> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--scope" => {
                scope_path = Some(PathBuf::from(iter.next().ok_or("--scope requires a path")?))
            }
            "--ledger" => {
                ledger_path = Some(PathBuf::from(
                    iter.next().ok_or("--ledger requires a path")?,
                ))
            }
            "--json" => json_output = true,
            "--active" => active = true,
            "--deep" => deep = true,
            "--baseline-path" => {
                baseline_path = Some(
                    iter.next()
                        .ok_or("--baseline-path requires a value")?
                        .clone(),
                )
            }
            "-h" | "--help" => {
                println!(
                    "USAGE: fsecurity probe <url> --scope scope.toml [--ledger ledger.sqlite] [--active] [--deep] [--baseline-path /private] [--json]\n\nPassive checks run by default. --active requires mode = \"active\". --deep requires mode = \"active\" and allow_deep = true."
                );
                return Ok(ExitCode::SUCCESS);
            }
            other if other.starts_with("--") => {
                return Ok(usage_error(&format!("unknown argument `{other}`")));
            }
            other => {
                if url.is_some() {
                    return Ok(usage_error("probe accepts exactly one URL"));
                }
                url = Some(other.to_string());
            }
        }
    }
    let Some(url) = url else {
        return Ok(usage_error("probe requires a URL"));
    };
    let Some(scope_path) = discover_scope(scope_path) else {
        return Ok(usage_error(
            "probe requires --scope <scope.toml> (or FSECURITY_SCOPE)",
        ));
    };
    let scope = match Scope::load(&scope_path) {
        Ok(scope) => scope,
        Err(error) => {
            if json_output {
                print_json(&serde_json::json!({ "ok": false, "error": error.to_json() }));
            } else {
                eprintln!("fsecurity: {}: {error}", scope_path.display());
            }
            return Ok(ExitCode::from(2));
        }
    };
    let limiter = scope.limiter();
    let options = ProbeOptions {
        active: active || deep,
        deep,
        baseline_path,
    };
    let report = match probe_http_surface(&scope, &limiter, &url, &options) {
        Ok(report) => report,
        Err(error) => {
            if json_output {
                print_json(&serde_json::json!({ "ok": false, "error": error.to_json() }));
            } else {
                eprintln!("fsecurity probe DENIED [{}] {error}", error.code());
            }
            return Ok(ExitCode::from(2));
        }
    };
    let ledger_file = default_ledger(ledger_path);
    let mut ledger = Ledger::open(&ledger_file).map_err(|error| error.to_string())?;
    let mut created = 0usize;
    let mut updated = 0usize;
    for finding in &report.findings {
        let outcome = ledger.upsert(finding).map_err(|error| error.to_string())?;
        if outcome.created {
            created += 1;
        } else {
            updated += 1;
        }
    }
    for item in &report.surface {
        ledger
            .record_surface(item)
            .map_err(|error| error.to_string())?;
    }
    if json_output {
        let payload = serde_json::json!({
            "ok": true,
            "report": report,
            "ledger": {
                "path": ledger_file.display().to_string(),
                "recorded": report.findings.len(),
                "created": created,
                "updated": updated,
                "surface_recorded": report.surface.len(),
            }
        });
        print_json(&payload);
    } else {
        println!(
            "fsecurity probe {} (target {}, class {:?}, {} ms)",
            report.url, report.target, report.probe_class, report.duration_ms
        );
        println!("checks: {}", report.checks_run.join(", "));
        println!("findings: {}", report.findings.len());
        print_findings_human(&report.findings);
        for note in &report.notes {
            println!("note: {note}");
        }
        println!(
            "ledger: {} (recorded {}, new {}, updated {}, surface {})",
            ledger_file.display(),
            report.findings.len(),
            created,
            updated,
            report.surface.len()
        );
    }
    Ok(ExitCode::SUCCESS)
}

// ---------------------------------------------------------------------------
// findings list
// ---------------------------------------------------------------------------

fn cmd_findings(args: &[String]) -> Result<ExitCode, String> {
    if args.first().map(String::as_str) != Some("list") {
        return Ok(usage_error(
            "usage: fsecurity findings list [--ledger ledger.sqlite] [--severity LEVEL] [--source SOURCE] [--module NAME] [--limit N] [--json]",
        ));
    }
    let mut ledger_path: Option<PathBuf> = None;
    let mut severity: Option<Severity> = None;
    let mut source: Option<FindingSource> = None;
    let mut module: Option<String> = None;
    let mut limit: Option<usize> = None;
    let mut json_output = false;
    let mut iter = args[1..].iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--ledger" => {
                ledger_path = Some(PathBuf::from(
                    iter.next().ok_or("--ledger requires a path")?,
                ))
            }
            "--severity" => {
                severity = Some(Severity::parse(
                    iter.next().ok_or("--severity requires a level")?,
                )?)
            }
            "--source" => {
                source = Some(FindingSource::parse(
                    iter.next().ok_or("--source requires a value")?,
                )?)
            }
            "--module" => module = Some(iter.next().ok_or("--module requires a value")?.clone()),
            "--limit" => {
                let raw = iter.next().ok_or("--limit requires a number")?;
                let value: usize = raw
                    .parse()
                    .map_err(|_| "--limit must be a positive integer".to_string())?;
                if value == 0 {
                    return Ok(usage_error("--limit must be greater than zero"));
                }
                limit = Some(value);
            }
            "--json" => json_output = true,
            "-h" | "--help" => {
                println!(
                    "USAGE: fsecurity findings list [--ledger ledger.sqlite] [--severity LEVEL] [--source SOURCE] [--module NAME] [--limit N] [--json]"
                );
                return Ok(ExitCode::SUCCESS);
            }
            other => return Ok(usage_error(&format!("unknown argument `{other}`"))),
        }
    }
    let ledger_file = default_ledger(ledger_path);
    let findings = if ledger_file.exists() {
        let ledger = Ledger::open(&ledger_file).map_err(|error| error.to_string())?;
        ledger
            .list(&FindingFilter {
                severity,
                source,
                module,
                limit,
            })
            .map_err(|error| error.to_string())?
    } else {
        Vec::new()
    };
    if json_output {
        let payload = serde_json::json!({
            "ok": true,
            "ledger": ledger_file.display().to_string(),
            "count": findings.len(),
            "findings": findings,
        });
        print_json(&payload);
    } else if findings.is_empty() {
        println!("no findings in {}", ledger_file.display());
    } else {
        println!("{} finding(s) in {}", findings.len(), ledger_file.display());
        for finding in &findings {
            print_findings_human(std::slice::from_ref(finding));
        }
    }
    Ok(ExitCode::SUCCESS)
}

// ---------------------------------------------------------------------------
// report
// ---------------------------------------------------------------------------

fn cmd_report(args: &[String]) -> Result<ExitCode, String> {
    let mut ledger_path: Option<PathBuf> = None;
    let mut scope_path: Option<PathBuf> = None;
    let mut format: Option<ReportFormat> = None;
    let mut out: Option<PathBuf> = None;
    let mut engagement: Option<String> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--ledger" => {
                ledger_path = Some(PathBuf::from(
                    iter.next().ok_or("--ledger requires a path")?,
                ))
            }
            "--scope" => {
                scope_path = Some(PathBuf::from(iter.next().ok_or("--scope requires a path")?))
            }
            "--format" => {
                format = Some(ReportFormat::parse(
                    iter.next().ok_or("--format requires md|sarif|h1")?,
                )?)
            }
            "--out" => out = Some(PathBuf::from(iter.next().ok_or("--out requires a path")?)),
            "--engagement" => {
                engagement = Some(iter.next().ok_or("--engagement requires a value")?.clone())
            }
            "-h" | "--help" => {
                println!(
                    "USAGE: fsecurity report --format md|sarif|h1 [--ledger ledger.sqlite] [--out report.md] [--engagement NAME] [--scope scope.toml]"
                );
                return Ok(ExitCode::SUCCESS);
            }
            other => return Ok(usage_error(&format!("unknown argument `{other}`"))),
        }
    }
    let Some(format) = format else {
        return Ok(usage_error("report requires --format md|sarif|h1"));
    };
    let ledger_file = default_ledger(ledger_path);
    let (mut findings, surface) = if ledger_file.exists() {
        let ledger = Ledger::open(&ledger_file).map_err(|error| error.to_string())?;
        (
            ledger
                .list(&FindingFilter::default())
                .map_err(|error| error.to_string())?,
            ledger.list_surface().map_err(|error| error.to_string())?,
        )
    } else {
        (Vec::new(), Vec::new())
    };
    sort_findings(&mut findings);
    let engagement = match engagement {
        Some(name) => name,
        None => match discover_scope(scope_path) {
            Some(path) => Scope::load(&path)
                .map(|scope| scope.engagement)
                .unwrap_or_else(|_| "fsecurity".to_string()),
            None => "fsecurity".to_string(),
        },
    };
    let rendered = export_report(&engagement, format, &findings, &surface);
    if let Some(out) = out {
        if let Some(parent) = out.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
        }
        std::fs::write(&out, rendered.as_bytes()).map_err(|error| error.to_string())?;
        println!(
            "wrote {} ({} bytes, sha256 {}, {} findings)",
            out.display(),
            rendered.len(),
            sha256_hex(rendered.as_bytes()),
            findings.len()
        );
    } else {
        let mut stdout = std::io::stdout().lock();
        stdout
            .write_all(rendered.as_bytes())
            .map_err(|error| error.to_string())?;
    }
    Ok(ExitCode::SUCCESS)
}

// ---------------------------------------------------------------------------
// panel
// ---------------------------------------------------------------------------

fn cmd_panel(args: &[String]) -> Result<ExitCode, String> {
    let mut panel: Option<String> = None;
    let mut scope_path: Option<PathBuf> = None;
    let mut ledger_path: Option<PathBuf> = None;
    let mut workspace: Option<PathBuf> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--panel" => panel = Some(iter.next().ok_or("--panel requires an id")?.clone()),
            "--scope" => {
                scope_path = Some(PathBuf::from(iter.next().ok_or("--scope requires a path")?))
            }
            "--ledger" => {
                ledger_path = Some(PathBuf::from(
                    iter.next().ok_or("--ledger requires a path")?,
                ))
            }
            "--workspace" => {
                workspace = Some(PathBuf::from(
                    iter.next().ok_or("--workspace requires a path")?,
                ))
            }
            "-h" | "--help" => {
                println!(
                    "USAGE: fsecurity panel --panel scope_guard_status|findings_table|attack_surface|report_actions [--workspace PATH] [--scope scope.toml] [--ledger ledger.sqlite]"
                );
                return Ok(ExitCode::SUCCESS);
            }
            other => return Ok(usage_error(&format!("unknown argument `{other}`"))),
        }
    }
    let Some(panel) = panel else {
        return Ok(usage_error("panel requires --panel <id>"));
    };
    let workspace_path = match workspace {
        Some(path) => Some(path),
        None => Some(std::env::current_dir().map_err(|error| error.to_string())?),
    };
    let context =
        fsecurity_mcp::ServerContext::new(workspace_path, discover_scope(scope_path), ledger_path)?;
    let Some(spec) = fsecurity_mcp::tool_specs()
        .into_iter()
        .find(|spec| spec.name == "panel_snapshot")
    else {
        return Err("panel_snapshot tool is missing".to_string());
    };
    match spec.call(&context, serde_json::json!({ "panel": panel })) {
        Ok(value) => {
            print_json(&value);
            Ok(ExitCode::SUCCESS)
        }
        Err(error) => {
            print_json(&error.to_json("panel_snapshot"));
            Ok(ExitCode::from(2))
        }
    }
}

// ---------------------------------------------------------------------------
// external
// ---------------------------------------------------------------------------

fn cmd_external(args: &[String]) -> Result<ExitCode, String> {
    let Some(tool_name) = args.first() else {
        return Ok(usage_error(&format!(
            "usage: fsecurity external <{}> --scope scope.toml --target <value> [OPTIONS]",
            external_tool_list()
        )));
    };
    if tool_name == "-h" || tool_name == "--help" {
        println!(
            "USAGE: fsecurity external <{}> --scope scope.toml --target <value> [--workspace PATH] [--wordlist PATH] [--output PATH] [--config PATH] [--severity LIST] [--deep] [--json]\n\nRequires mode = \"active\" and allow_external_tools = true. Targets, RPS flags, non-destructive defaults and ephemeral sandbox env are validated declaratively via Scope Guard. Missing binaries return a structured tool_unavailable error; nothing is fabricated.",
            external_tool_list()
        );
        return Ok(ExitCode::SUCCESS);
    }
    let tool = ExternalTool::parse(tool_name).map_err(|error| error.to_string())?;
    let mut scope_path: Option<PathBuf> = None;
    let mut target: Option<String> = None;
    let mut workspace: Option<PathBuf> = None;
    let mut options = ExternalOptions::default();
    let mut json_output = false;
    let mut iter = args[1..].iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--scope" => {
                scope_path = Some(PathBuf::from(iter.next().ok_or("--scope requires a path")?))
            }
            "--target" => target = Some(iter.next().ok_or("--target requires a value")?.clone()),
            "--workspace" => {
                workspace = Some(PathBuf::from(
                    iter.next().ok_or("--workspace requires a path")?,
                ))
            }
            "--wordlist" => {
                options.wordlist = Some(PathBuf::from(
                    iter.next().ok_or("--wordlist requires a path")?,
                ))
            }
            "--output" => {
                options.output = Some(PathBuf::from(
                    iter.next().ok_or("--output requires a path")?,
                ))
            }
            "--config" => {
                options.config = Some(PathBuf::from(
                    iter.next().ok_or("--config requires a path")?,
                ))
            }
            "--severity" => {
                options.severity = Some(iter.next().ok_or("--severity requires a value")?.clone())
            }
            "--deep" => options.deep = true,
            "--json" => json_output = true,
            "-h" | "--help" => {
                println!(
                    "USAGE: fsecurity external <{}> --scope scope.toml --target <value> [--workspace PATH] [--wordlist PATH] [--output PATH] [--config PATH] [--severity LIST] [--deep] [--json]",
                    external_tool_list()
                );
                return Ok(ExitCode::SUCCESS);
            }
            other => return Ok(usage_error(&format!("unknown argument `{other}`"))),
        }
    }
    let Some(scope_path) = discover_scope(scope_path) else {
        return Ok(usage_error("external requires --scope <scope.toml>"));
    };
    let scope =
        Scope::load(&scope_path).map_err(|error| format!("{}: {error}", scope_path.display()))?;
    let workspace = match workspace {
        Some(path) => Some(path),
        None => Some(std::env::current_dir().map_err(|error| error.to_string())?),
    };
    options.workspace_root = workspace;
    let limiter = scope.limiter();
    match run_external(&scope, &limiter, tool, target.as_deref(), &options, None) {
        Ok(run) => {
            if json_output {
                print_json(&serde_json::json!({ "ok": true, "run": run }));
            } else {
                println!(
                    "{} ({}) exit {:?}; argv: {}",
                    run.tool,
                    run.binary,
                    run.exit_code,
                    run.argv.join(" ")
                );
                if !run.stdout.is_empty() {
                    println!("--- stdout ---\n{}", run.stdout);
                }
                if !run.stderr.is_empty() {
                    println!("--- stderr ---\n{}", run.stderr);
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Err(error) => {
            if json_output {
                print_json(&serde_json::json!({ "ok": false, "error": error.to_json() }));
            } else {
                eprintln!("fsecurity external DENIED [{}] {error}", error.code());
            }
            Ok(ExitCode::from(2))
        }
    }
}

// ---------------------------------------------------------------------------
// mcp serve
// ---------------------------------------------------------------------------

fn cmd_mcp(args: &[String]) -> ExitCode {
    if args.first().map(String::as_str) != Some("serve") {
        return usage_error(
            "usage: fsecurity mcp serve [--workspace PATH] [--scope scope.toml] [--ledger ledger.sqlite]",
        );
    }
    let mut scope_path: Option<PathBuf> = None;
    let mut ledger_path: Option<PathBuf> = None;
    let mut workspace: Option<PathBuf> = None;
    let mut iter = args[1..].iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--scope" => {
                scope_path = Some(PathBuf::from(match iter.next() {
                    Some(v) => v,
                    None => return usage_error("--scope requires a path"),
                }))
            }
            "--ledger" => {
                ledger_path = Some(PathBuf::from(match iter.next() {
                    Some(v) => v,
                    None => return usage_error("--ledger requires a path"),
                }))
            }
            "--workspace" => {
                workspace = Some(PathBuf::from(match iter.next() {
                    Some(v) => v,
                    None => return usage_error("--workspace requires a path"),
                }))
            }
            "-h" | "--help" => {
                println!(
                    "USAGE: fsecurity mcp serve [--workspace PATH] [--scope scope.toml] [--ledger ledger.sqlite]"
                );
                return ExitCode::SUCCESS;
            }
            other => return usage_error(&format!("unknown argument `{other}`")),
        }
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => return usage_error(&format!("failed to start runtime: {error}")),
    };
    runtime.block_on(async move {
        let server = match fsecurity_mcp::FsecurityMcpServer::from_paths(
            workspace,
            discover_scope(scope_path),
            ledger_path,
        ) {
            Ok(server) => server,
            Err(message) => {
                eprintln!("fsecurity: {message}");
                return ExitCode::FAILURE;
            }
        };
        match fsecurity_mcp::serve_stdio(server).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(message) => {
                eprintln!("fsecurity: {message}");
                ExitCode::FAILURE
            }
        }
    })
}
