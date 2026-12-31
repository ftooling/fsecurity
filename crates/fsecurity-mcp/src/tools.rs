// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Furkan Köykıran

//! Typed MCP tool registry and handlers for `fsecurity`.

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use fsecurity_core::blackbox::{ProbeOptions, check_cors_headers, probe_http_surface};
use fsecurity_core::findings::{
    Finding, FindingDraft, FindingFilter, FindingSource, Ledger, Severity, SurfaceItem,
};
use fsecurity_core::panel::{Badge, PanelAction, PanelSnapshot, StatusItem, Tone};
use fsecurity_core::report::{ReportFormat, export_report};
use fsecurity_core::scope::{ProbeClass, RateLimiter, Scope, ScopeError};
use fsecurity_core::tools::{ExternalError, ExternalOptions, ExternalTool, run_external};
use fsecurity_core::whitebox::{
    AuditOptions, WhiteboxError, audit_workspace, scan_workspace_secrets,
};
use serde_json::{Map, Value, json};

use crate::schema_lock::SchemaLockFile;
use crate::schema_lock::validate_schema_lock;

/// Server implementation name advertised during MCP `initialize`.
pub const SERVER_NAME: &str = "fsecurity-mcp";
/// Server version advertised during MCP `initialize`.
pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Shared server state for all tool handlers.
#[derive(Debug, Clone)]
pub struct ServerContext {
    /// Canonical workspace root used to confine local paths.
    pub workspace: Arc<PathBuf>,
    /// Evidence ledger SQLite path.
    pub ledger_path: Arc<PathBuf>,
    /// Optional configured scope path.
    pub scope_path: Option<Arc<PathBuf>>,
    /// Loaded scope; `None` means active tools fail closed.
    pub scope: Option<Arc<Scope>>,
    /// Shared rate limiter and request budget.
    pub limiter: Arc<RateLimiter>,
}

impl ServerContext {
    /// Build a context from optional CLI values.
    ///
    /// Relative paths resolve against the workspace root. A configured scope
    /// that fails to parse aborts construction: the server never starts with a
    /// broken or partial scope.
    ///
    /// # Errors
    ///
    /// Returns an error string when the workspace is invalid or the scope
    /// cannot be loaded.
    pub fn new(
        workspace: Option<PathBuf>,
        scope_path: Option<PathBuf>,
        ledger_path: Option<PathBuf>,
    ) -> Result<Self, String> {
        let cwd = std::env::current_dir().map_err(|error| error.to_string())?;
        let workspace_raw = workspace.unwrap_or(cwd);
        let workspace = std::fs::canonicalize(&workspace_raw).map_err(|error| {
            format!(
                "cannot open workspace `{}`: {error}",
                workspace_raw.display()
            )
        })?;
        if !workspace.is_dir() {
            return Err(format!(
                "workspace `{}` is not a directory",
                workspace.display()
            ));
        }
        let ledger = match ledger_path {
            Some(path) if path.is_absolute() => path,
            Some(path) => workspace.join(path),
            None => workspace.join(".fsecurity").join("ledger.sqlite"),
        };
        let (resolved_scope_path, scope) = match scope_path {
            Some(path) => {
                let resolved = if path.is_absolute() {
                    path
                } else {
                    workspace.join(path)
                };
                let scope = Scope::load(&resolved).map_err(|error| {
                    format!("cannot load scope `{}`: {error}", resolved.display())
                })?;
                (Some(Arc::new(resolved)), Some(Arc::new(scope)))
            }
            None => (None, None),
        };
        let limiter = Arc::new(
            scope
                .as_ref()
                .map(|scope| scope.limiter())
                .unwrap_or_else(|| RateLimiter::new(0)),
        );
        Ok(Self {
            workspace: Arc::new(workspace),
            ledger_path: Arc::new(ledger),
            scope_path: resolved_scope_path,
            scope,
            limiter,
        })
    }
}

/// Model-visible tool error with a stable machine code.
#[derive(Debug, Clone)]
pub struct ToolError {
    /// Stable error code.
    pub code: String,
    /// Human readable message.
    pub message: String,
    /// Optional structured details.
    pub details: Option<Value>,
}

impl ToolError {
    /// Create a tool error.
    #[must_use]
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            details: None,
        }
    }

    /// Create an invalid-arguments error.
    #[must_use]
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new("invalid_arguments", message)
    }

    /// Create an error from a Scope Guard denial.
    #[must_use]
    pub fn scope(error: &ScopeError) -> Self {
        Self {
            code: error.code().to_string(),
            message: error.to_string(),
            details: Some(error.to_json()),
        }
    }

    /// Serialize as the structured MCP error payload.
    #[must_use]
    pub fn to_json(&self, tool: &str) -> Value {
        let mut error = serde_json::Map::new();
        error.insert("code".to_string(), Value::String(self.code.clone()));
        error.insert("message".to_string(), Value::String(self.message.clone()));
        if let Some(details) = &self.details {
            error.insert("details".to_string(), details.clone());
        }
        json!({
            "ok": false,
            "tool": tool,
            "error": Value::Object(error),
        })
    }
}

/// Static description, schema and handler of one MCP tool.
#[derive(Clone)]
pub struct ToolSpec {
    /// Unique tool name.
    pub name: &'static str,
    /// Model-facing description.
    pub description: &'static str,
    /// Whether the tool only reads state (network-free, no target mutation).
    pub read_only: bool,
    /// Whether the tool reaches an external target.
    pub network: bool,
    schema: fn() -> Map<String, Value>,
    handler: fn(&ServerContext, Value) -> Result<Value, ToolError>,
}

impl std::fmt::Debug for ToolSpec {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ToolSpec")
            .field("name", &self.name)
            .field("read_only", &self.read_only)
            .field("network", &self.network)
            .finish()
    }
}

impl ToolSpec {
    /// Build the JSON Schema object for this tool.
    #[must_use]
    pub fn schema(&self) -> Map<String, Value> {
        (self.schema)()
    }

    /// Convert this spec into an `rmcp` tool definition.
    #[must_use]
    pub fn definition(&self) -> crate::Tool {
        use rmcp::model::ToolAnnotations;
        let annotations = ToolAnnotations::with_title(self.name)
            .read_only(self.read_only)
            .destructive(false)
            .idempotent(false)
            .open_world(self.network);
        let mut tool = crate::Tool::new(self.name, self.description, Arc::new(self.schema()));
        tool.title = Some(self.name.to_string());
        tool.annotations = Some(annotations);
        tool
    }

    /// Invoke the tool handler.
    ///
    /// # Errors
    ///
    /// Returns [`ToolError`] for invalid arguments, denials or runtime errors.
    pub fn call(&self, context: &ServerContext, arguments: Value) -> Result<Value, ToolError> {
        (self.handler)(context, arguments)
    }
}

// ---------------------------------------------------------------------------
// Argument and path helpers
// ---------------------------------------------------------------------------

fn required_str(args: &Value, key: &str) -> Result<String, ToolError> {
    args.get(key)
        .and_then(Value::as_str)
        .map(ToString::to_string)
        .ok_or_else(|| ToolError::invalid(format!("missing or invalid string argument `{key}`")))
}

fn optional_str(args: &Value, key: &str) -> Result<Option<String>, ToolError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err(ToolError::invalid(format!(
            "argument `{key}` must be a string when present"
        ))),
    }
}

fn optional_bool(args: &Value, key: &str, default: bool) -> Result<bool, ToolError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => Err(ToolError::invalid(format!(
            "argument `{key}` must be a boolean when present"
        ))),
    }
}

fn optional_u64(args: &Value, key: &str) -> Result<Option<u64>, ToolError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(number)) => number.as_u64().map(Some).ok_or_else(|| {
            ToolError::invalid(format!("argument `{key}` must be a non-negative integer"))
        }),
        Some(_) => Err(ToolError::invalid(format!(
            "argument `{key}` must be a non-negative integer when present"
        ))),
    }
}

fn optional_f64(args: &Value, key: &str) -> Result<Option<f64>, ToolError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(number)) => number
            .as_f64()
            .map(Some)
            .ok_or_else(|| ToolError::invalid(format!("argument `{key}` must be a number"))),
        Some(_) => Err(ToolError::invalid(format!(
            "argument `{key}` must be a number when present"
        ))),
    }
}

fn lexical_normalize(path: &Path) -> Result<PathBuf, ToolError> {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => normalized.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    return Err(ToolError::invalid(format!(
                        "path `{}` escapes the workspace root",
                        path.display()
                    )));
                }
            }
            Component::Normal(part) => normalized.push(part),
        }
    }
    Ok(normalized)
}

fn confine_existing(context: &ServerContext, raw: &str) -> Result<PathBuf, ToolError> {
    let candidate = Path::new(raw);
    let joined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        context.workspace.join(candidate)
    };
    let resolved = std::fs::canonicalize(&joined)
        .map_err(|error| ToolError::invalid(format!("cannot resolve `{raw}`: {error}")))?;
    if !resolved.starts_with(context.workspace.as_ref()) {
        return Err(ToolError::new(
            "path_outside_workspace",
            format!(
                "path `{}` is outside workspace root `{}`",
                resolved.display(),
                context.workspace.display()
            ),
        ));
    }
    Ok(resolved)
}

fn confine_output(context: &ServerContext, raw: &str) -> Result<PathBuf, ToolError> {
    let candidate = Path::new(raw);
    let joined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        context.workspace.join(candidate)
    };
    let normalized = lexical_normalize(&joined)?;
    if !normalized.starts_with(context.workspace.as_ref()) {
        return Err(ToolError::new(
            "path_outside_workspace",
            format!(
                "output path `{}` must stay inside workspace root `{}`",
                normalized.display(),
                context.workspace.display()
            ),
        ));
    }
    if normalized.exists() {
        let metadata = std::fs::symlink_metadata(&normalized)
            .map_err(|error| ToolError::invalid(format!("cannot inspect output path: {error}")))?;
        if metadata.file_type().is_symlink() {
            return Err(ToolError::new(
                "path_outside_workspace",
                format!(
                    "output path `{}` must not be a symbolic link",
                    normalized.display()
                ),
            ));
        }
        if metadata.is_dir() {
            return Err(ToolError::invalid(format!(
                "output path `{}` is a directory",
                normalized.display()
            )));
        }
        let canonical = std::fs::canonicalize(&normalized)
            .map_err(|error| ToolError::invalid(format!("cannot resolve output path: {error}")))?;
        if !canonical.starts_with(context.workspace.as_ref()) {
            return Err(ToolError::new(
                "path_outside_workspace",
                format!(
                    "output path `{}` resolves outside workspace root `{}`",
                    normalized.display(),
                    context.workspace.display()
                ),
            ));
        }
    }
    let mut ancestor = normalized.parent();
    while let Some(dir) = ancestor {
        if dir.exists() {
            let canonical = std::fs::canonicalize(dir).map_err(|error| {
                ToolError::invalid(format!("cannot resolve output directory: {error}"))
            })?;
            if !canonical.starts_with(context.workspace.as_ref()) {
                return Err(ToolError::new(
                    "path_outside_workspace",
                    format!(
                        "output path `{}` resolves outside workspace root `{}`",
                        normalized.display(),
                        context.workspace.display()
                    ),
                ));
            }
            break;
        }
        ancestor = dir.parent();
    }
    Ok(normalized)
}

fn slugify(input: &str) -> String {
    let mut output = String::new();
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() {
            output.push(ch.to_ascii_lowercase());
        } else if !output.ends_with('-') && !output.is_empty() {
            output.push('-');
        }
    }
    let trimmed = output.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "fsecurity".to_string()
    } else {
        trimmed
    }
}

fn truncate_cell(value: &str, max: usize) -> String {
    if value.chars().count() <= max {
        return value.replace(['\n', '\r'], " ");
    }
    let mut output: String = value.chars().take(max.saturating_sub(3)).collect();
    output.push_str("...");
    output.replace(['\n', '\r'], " ")
}

fn scope_required(context: &ServerContext) -> Result<Arc<Scope>, ToolError> {
    context.scope.clone().ok_or_else(|| {
        ToolError::new(
            "scope_not_configured",
            "no scope is configured; start the server with --scope <scope.toml> or FSECURITY_SCOPE",
        )
    })
}

fn open_ledger(context: &ServerContext) -> Result<Ledger, ToolError> {
    Ledger::open(context.ledger_path.as_ref())
        .map_err(|error| ToolError::new("ledger_error", error.to_string()))
}

fn record_findings(context: &ServerContext, findings: &[Finding]) -> Result<Value, ToolError> {
    let mut ledger = open_ledger(context)?;
    let mut created = 0usize;
    let mut updated = 0usize;
    for finding in findings {
        let outcome = ledger
            .upsert(finding)
            .map_err(|error| ToolError::new("ledger_error", error.to_string()))?;
        if outcome.created {
            created += 1;
        } else {
            updated += 1;
        }
    }
    Ok(json!({
        "recorded": findings.len(),
        "created": created,
        "updated": updated,
    }))
}

fn record_surface(context: &ServerContext, surface: &[SurfaceItem]) -> Result<usize, ToolError> {
    if surface.is_empty() {
        return Ok(0);
    }
    let mut ledger = open_ledger(context)?;
    for item in surface {
        ledger
            .record_surface(item)
            .map_err(|error| ToolError::new("ledger_error", error.to_string()))?;
    }
    Ok(surface.len())
}

fn load_findings(
    context: &ServerContext,
    filter: &FindingFilter,
) -> Result<Vec<Finding>, ToolError> {
    if !context.ledger_path.exists() {
        return Ok(Vec::new());
    }
    let ledger = open_ledger(context)?;
    ledger
        .list(filter)
        .map_err(|error| ToolError::new("ledger_error", error.to_string()))
}

fn load_surface(context: &ServerContext) -> Result<Vec<SurfaceItem>, ToolError> {
    if !context.ledger_path.exists() {
        return Ok(Vec::new());
    }
    let ledger = open_ledger(context)?;
    ledger
        .list_surface()
        .map_err(|error| ToolError::new("ledger_error", error.to_string()))
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

fn handle_scope_status(context: &ServerContext, _args: Value) -> Result<Value, ToolError> {
    let base = json!({
        "ok": true,
        "workspace": context.workspace.display().to_string(),
        "ledger": context.ledger_path.display().to_string(),
        "scope_path": context.scope_path.as_ref().map(|path| path.display().to_string()),
    });
    let Some(scope) = &context.scope else {
        return Ok(json!({
            "ok": true,
            "configured": false,
            "engagement": null,
            "mode": null,
            "targets": [],
            "workspace": base["workspace"],
            "ledger": base["ledger"],
            "scope_path": null,
            "message": "no scope configured; active tools fail closed",
        }));
    };
    let summary = scope.summary_json();
    let mut result = summary;
    if let Some(object) = result.as_object_mut() {
        object.insert("ok".to_string(), Value::Bool(true));
        object.insert("configured".to_string(), Value::Bool(true));
        object.insert("workspace".to_string(), base["workspace"].clone());
        object.insert("ledger".to_string(), base["ledger"].clone());
        object.insert("scope_path".to_string(), base["scope_path"].clone());
    }
    Ok(result)
}

fn handle_scope_validate(context: &ServerContext, args: Value) -> Result<Value, ToolError> {
    let scope = scope_required(context)?;
    let url = required_str(&args, "url")?;
    let method = optional_str(&args, "method")?.unwrap_or_else(|| "GET".to_string());
    let probe = optional_str(&args, "probe")?.unwrap_or_else(|| "passive".to_string());
    let class = match probe.to_ascii_lowercase().as_str() {
        "passive" => ProbeClass::Passive,
        "active" => ProbeClass::Active,
        "deep" => ProbeClass::Deep,
        other => {
            return Err(ToolError::invalid(format!(
                "argument `probe` must be passive|active|deep, got `{other}`"
            )));
        }
    };
    // Hostname checks may perform one DNS lookup; charge it to the shared
    // request budget so validation cannot bypass max_requests.
    context
        .limiter
        .consume(1)
        .map_err(|error| ToolError::scope(&error))?;
    match scope.authorize(&url, &method, class) {
        Ok(decision) => Ok(json!({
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
        })),
        Err(error) => Ok(json!({
            "ok": true,
            "allowed": false,
            "error": error.to_json(),
        })),
    }
}

fn handle_audit_workspace(context: &ServerContext, args: Value) -> Result<Value, ToolError> {
    let raw_path = optional_str(&args, "path")?.unwrap_or_else(|| ".".to_string());
    let scan = optional_str(&args, "scan")?.unwrap_or_else(|| "all".to_string());
    let options = match scan.to_ascii_lowercase().as_str() {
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
            return Err(ToolError::invalid(format!(
                "argument `scan` must be all|secrets|sinks|iac|deps, got `{other}`"
            )));
        }
    };
    let target = confine_existing(context, &raw_path)?;
    if !target.is_dir() {
        return Err(ToolError::invalid(format!(
            "audit path `{}` is not a directory",
            target.display()
        )));
    }
    let report = audit_workspace(&target, &options)
        .map_err(|error: WhiteboxError| ToolError::new("audit_failed", error.to_string()))?;
    let recorded = record_findings(context, &report.findings)?;
    Ok(json!({
        "ok": true,
        "report": report,
        "ledger": recorded,
    }))
}

fn handle_scan_secrets(context: &ServerContext, args: Value) -> Result<Value, ToolError> {
    let raw_path = optional_str(&args, "path")?.unwrap_or_else(|| ".".to_string());
    let target = confine_existing(context, &raw_path)?;
    if !target.is_dir() {
        return Err(ToolError::invalid(format!(
            "scan path `{}` is not a directory",
            target.display()
        )));
    }
    let report = scan_workspace_secrets(&target)
        .map_err(|error| ToolError::new("audit_failed", error.to_string()))?;
    let recorded = record_findings(context, &report.findings)?;
    Ok(json!({
        "ok": true,
        "files_scanned": report.files_scanned,
        "skipped_files": report.skipped_files,
        "findings": report.findings,
        "ledger": recorded,
    }))
}

fn handle_probe_http_surface(context: &ServerContext, args: Value) -> Result<Value, ToolError> {
    let scope = scope_required(context)?;
    let url = required_str(&args, "url")?;
    let active = optional_bool(&args, "active", false)?;
    let deep = optional_bool(&args, "deep", false)?;
    let baseline_path = optional_str(&args, "baseline_path")?;
    let options = ProbeOptions {
        active,
        deep,
        baseline_path,
    };
    let report = probe_http_surface(&scope, &context.limiter, &url, &options)
        .map_err(|error| ToolError::new(error.code(), error.to_string()))?;
    let ledger = record_findings(context, &report.findings)?;
    let surface_recorded = record_surface(context, &report.surface)?;
    Ok(json!({
        "ok": true,
        "report": report,
        "ledger": ledger,
        "surface_recorded": surface_recorded,
    }))
}

fn handle_check_cors_headers(context: &ServerContext, args: Value) -> Result<Value, ToolError> {
    let scope = scope_required(context)?;
    let url = required_str(&args, "url")?;
    let report = check_cors_headers(&scope, &context.limiter, &url)
        .map_err(|error| ToolError::new(error.code(), error.to_string()))?;
    let ledger = record_findings(context, &report.findings)?;
    Ok(json!({
        "ok": true,
        "report": report,
        "ledger": ledger,
    }))
}

fn handle_external_tool(context: &ServerContext, args: Value) -> Result<Value, ToolError> {
    let scope = scope_required(context)?;
    let raw_tool = required_str(&args, "tool")?;
    let tool =
        ExternalTool::parse(&raw_tool).map_err(|error| ToolError::invalid(error.to_string()))?;
    let target = required_str(&args, "target")?;
    let options = ExternalOptions {
        deep: optional_bool(&args, "deep", false)?,
        severity: optional_str(&args, "severity")?,
        wordlist: optional_str(&args, "wordlist")?.map(PathBuf::from),
        config: optional_str(&args, "config")?.map(PathBuf::from),
        workspace_root: Some(context.workspace.as_ref().clone()),
        ..ExternalOptions::default()
    };
    let run = run_external(
        &scope,
        &context.limiter,
        tool,
        Some(&target),
        &options,
        None,
    )
    .map_err(|error: ExternalError| ToolError {
        code: error.code().to_string(),
        message: error.to_string(),
        details: Some(error.to_json()),
    })?;
    Ok(json!({ "ok": true, "run": run }))
}

fn handle_record_finding(context: &ServerContext, args: Value) -> Result<Value, ToolError> {
    let severity_raw = required_str(&args, "severity")?;
    let severity = Severity::parse(&severity_raw).map_err(ToolError::invalid)?;
    let source_raw = optional_str(&args, "source")?.unwrap_or_else(|| "manual".to_string());
    let source = FindingSource::parse(&source_raw).map_err(ToolError::invalid)?;
    let cvss = optional_f64(&args, "cvss")?;
    let module = optional_str(&args, "module")?.unwrap_or_else(|| "manual".to_string());
    let draft = FindingDraft {
        title: required_str(&args, "title")?,
        severity,
        cvss,
        cvss_vector: optional_str(&args, "cvss_vector")?,
        cwe: optional_str(&args, "cwe")?,
        owasp: optional_str(&args, "owasp")?,
        asset: required_str(&args, "asset")?,
        location: optional_str(&args, "location")?,
        module,
        source,
        description: required_str(&args, "description")?,
        evidence: required_str(&args, "evidence")?,
        reproduction: optional_str(&args, "reproduction")?,
        remediation: required_str(&args, "remediation")?,
    };
    let now = jiff::Timestamp::now().to_string();
    let finding = Finding::build(draft, &now).map_err(ToolError::invalid)?;
    let mut ledger = open_ledger(context)?;
    let outcome = ledger
        .upsert(&finding)
        .map_err(|error| ToolError::new("ledger_error", error.to_string()))?;
    Ok(json!({
        "ok": true,
        "id": outcome.id,
        "dedup_key": outcome.dedup_key,
        "created": outcome.created,
        "occurrences": outcome.occurrences,
        "proof_hash": outcome.proof_hash,
        "severity": finding.severity,
        "ledger": context.ledger_path.display().to_string(),
    }))
}

fn handle_list_findings(context: &ServerContext, args: Value) -> Result<Value, ToolError> {
    let severity = match optional_str(&args, "severity")? {
        Some(raw) => Some(Severity::parse(&raw).map_err(ToolError::invalid)?),
        None => None,
    };
    let source = match optional_str(&args, "source")? {
        Some(raw) => Some(FindingSource::parse(&raw).map_err(ToolError::invalid)?),
        None => None,
    };
    let module = optional_str(&args, "module")?;
    let limit = match optional_u64(&args, "limit")? {
        Some(value) => {
            if !(1..=500).contains(&value) {
                return Err(ToolError::invalid(
                    "argument `limit` must be between 1 and 500",
                ));
            }
            Some(value as usize)
        }
        None => None,
    };
    let filter = FindingFilter {
        severity,
        source,
        module,
        limit,
    };
    let findings = load_findings(context, &filter)?;
    let mut counts = serde_json::Map::new();
    let all = load_findings(context, &FindingFilter::default())?;
    for level in Severity::all() {
        let count = all
            .iter()
            .filter(|finding| finding.severity == level)
            .count();
        counts.insert(level.as_str().to_string(), Value::from(count));
    }
    Ok(json!({
        "ok": true,
        "count": findings.len(),
        "total": all.len(),
        "severity_counts": Value::Object(counts),
        "findings": findings,
    }))
}

fn handle_export_report(context: &ServerContext, args: Value) -> Result<Value, ToolError> {
    let format_raw = required_str(&args, "format")?;
    let format = ReportFormat::parse(&format_raw).map_err(ToolError::invalid)?;
    let engagement = context
        .scope
        .as_ref()
        .map(|scope| scope.engagement.clone())
        .unwrap_or_else(|| "fsecurity".to_string());
    let findings = load_findings(context, &FindingFilter::default())?;
    let surface = load_surface(context)?;
    let rendered = export_report(&engagement, format, &findings, &surface);
    let output_path = match optional_str(&args, "out")? {
        Some(raw) => confine_output(context, &raw)?,
        None => context
            .workspace
            .join(".fsecurity")
            .join("reports")
            .join(format!(
                "{}-{}.{}",
                slugify(&engagement),
                format.as_str(),
                format.extension()
            )),
    };
    if let Some(parent) = output_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|error| ToolError::new("report_io_error", error.to_string()))?;
    }
    // Re-validate after directory creation and refuse to follow a final symlink.
    let output_path = confine_output(context, &output_path.display().to_string())?;
    fsecurity_core::write_file_nofollow(&output_path, rendered.as_bytes())
        .map_err(|error| ToolError::new("report_io_error", error.to_string()))?;
    let digest = fsecurity_core::sha256_hex(rendered.as_bytes());
    // Report the relative path with forward slashes on every platform so the
    // wire output is identical on Windows, macOS and Linux.
    let relative = output_path
        .strip_prefix(context.workspace.as_ref())
        .unwrap_or(output_path.as_ref());
    let displayed_path = relative
        .components()
        .map(|component| component.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/");
    Ok(json!({
        "ok": true,
        "format": format.as_str(),
        "engagement": engagement,
        "path": displayed_path,
        "bytes": rendered.len(),
        "sha256": digest,
        "findings": findings.len(),
        "surface_items": surface.len(),
    }))
}

fn table_snapshot(
    columns: Vec<String>,
    mut rows: Vec<Vec<String>>,
    empty_text: &str,
) -> Result<PanelSnapshot, ToolError> {
    loop {
        let snapshot = PanelSnapshot::table(columns.clone(), rows.clone(), empty_text);
        match snapshot.to_json_string_bounded() {
            Ok(_) => return Ok(snapshot),
            Err(fsecurity_core::panel::PanelError::TooLarge { .. }) if rows.len() > 1 => {
                rows.truncate(rows.len() / 2);
            }
            Err(fsecurity_core::panel::PanelError::TooLarge { .. }) if rows.len() == 1 => {
                // Shrink the single row's cells progressively; fail only when
                // even minimal cells cannot fit the 256 KiB limit.
                let row = &mut rows[0];
                if row.iter().all(|cell| cell.chars().count() <= 16) {
                    return Err(ToolError::new(
                        "panel_error",
                        "single table row exceeds the 256 KiB panel limit",
                    ));
                }
                for cell in row.iter_mut() {
                    let length = cell.chars().count();
                    *cell = truncate_cell(cell, (length / 2).max(8));
                }
            }
            Err(error) => return Err(ToolError::new("panel_error", error.to_string())),
        }
    }
}

fn handle_panel_snapshot(context: &ServerContext, args: Value) -> Result<Value, ToolError> {
    let panel = required_str(&args, "panel")?;
    let snapshot = match panel.as_str() {
        "scope_guard_status" => {
            let all = load_findings(context, &FindingFilter::default())?;
            let severity_counts = |level: Severity| {
                all.iter()
                    .filter(|finding| finding.severity == level)
                    .count()
            };
            match &context.scope {
                None => PanelSnapshot::status_ledger(
                    Badge {
                        label: "Scope: not configured".to_string(),
                        tone: Tone::Warn,
                    },
                    vec![
                        StatusItem {
                            label: "Mode".to_string(),
                            value: "fail-closed (no scope)".to_string(),
                            tone: Tone::Warn,
                        },
                        StatusItem {
                            label: "Ledger findings".to_string(),
                            value: all.len().to_string(),
                            tone: if all.is_empty() { Tone::Ok } else { Tone::Warn },
                        },
                        StatusItem {
                            label: "Workspace".to_string(),
                            value: truncate_cell(&context.workspace.display().to_string(), 80),
                            tone: Tone::Neutral,
                        },
                    ],
                ),
                Some(scope) => {
                    let finding_tone = if severity_counts(Severity::Critical) > 0
                        || severity_counts(Severity::High) > 0
                    {
                        Tone::Danger
                    } else if all.is_empty() {
                        Tone::Ok
                    } else {
                        Tone::Warn
                    };
                    PanelSnapshot::status_ledger(
                        Badge {
                            label: format!("Scope: {} ({})", scope.engagement, scope.mode.as_str()),
                            tone: if scope.mode.is_active() {
                                Tone::Ok
                            } else {
                                Tone::Accent
                            },
                        },
                        vec![
                            StatusItem {
                                label: "Mode".to_string(),
                                value: scope.mode.as_str().to_string(),
                                tone: if scope.mode.is_active() {
                                    Tone::Accent
                                } else {
                                    Tone::Neutral
                                },
                            },
                            StatusItem {
                                label: "Targets".to_string(),
                                value: scope.targets.len().to_string(),
                                tone: Tone::Neutral,
                            },
                            StatusItem {
                                label: "Loopback".to_string(),
                                value: if scope.allow_loopback {
                                    "allowed (CIDR-gated)"
                                } else {
                                    "blocked"
                                }
                                .to_string(),
                                tone: if scope.allow_loopback {
                                    Tone::Warn
                                } else {
                                    Tone::Ok
                                },
                            },
                            StatusItem {
                                label: "Deep probes".to_string(),
                                value: if scope.allow_deep {
                                    "enabled"
                                } else {
                                    "disabled"
                                }
                                .to_string(),
                                tone: if scope.allow_deep {
                                    Tone::Accent
                                } else {
                                    Tone::Neutral
                                },
                            },
                            StatusItem {
                                label: "External tools".to_string(),
                                value: if scope.allow_external_tools {
                                    "enabled"
                                } else {
                                    "disabled"
                                }
                                .to_string(),
                                tone: if scope.allow_external_tools {
                                    Tone::Accent
                                } else {
                                    Tone::Neutral
                                },
                            },
                            StatusItem {
                                label: "Ledger findings".to_string(),
                                value: format!(
                                    "{} ({} high, {} critical)",
                                    all.len(),
                                    severity_counts(Severity::High),
                                    severity_counts(Severity::Critical)
                                ),
                                tone: finding_tone,
                            },
                        ],
                    )
                }
            }
        }
        "findings_table" => {
            let findings = load_findings(
                context,
                &FindingFilter {
                    limit: Some(200),
                    ..FindingFilter::default()
                },
            )?;
            let rows: Vec<Vec<String>> = findings
                .iter()
                .map(|finding| {
                    vec![
                        finding.severity.as_str().to_string(),
                        finding.id.clone(),
                        truncate_cell(&finding.title, 90),
                        truncate_cell(&finding.asset, 80),
                        truncate_cell(&finding.module, 64),
                    ]
                })
                .collect();
            table_snapshot(
                vec![
                    "Severity".to_string(),
                    "ID".to_string(),
                    "Title".to_string(),
                    "Asset".to_string(),
                    "Module".to_string(),
                ],
                rows,
                "No findings recorded yet. Run audit_workspace or probe_http_surface.",
            )?
        }
        "attack_surface" => {
            let surface = load_surface(context)?;
            let rows: Vec<Vec<String>> = surface
                .iter()
                .take(200)
                .map(|item| {
                    vec![
                        truncate_cell(&item.url, 100),
                        item.method.clone(),
                        item.status
                            .map(|status| status.to_string())
                            .unwrap_or_else(|| "-".to_string()),
                        item.kind.clone(),
                        truncate_cell(&item.notes, 90),
                    ]
                })
                .collect();
            table_snapshot(
                vec![
                    "URL".to_string(),
                    "Method".to_string(),
                    "Status".to_string(),
                    "Kind".to_string(),
                    "Notes".to_string(),
                ],
                rows,
                "No surface observations yet. Run probe_http_surface.",
            )?
        }
        "report_actions" => PanelSnapshot::action_bar(vec![
            PanelAction {
                id: "export_md".to_string(),
                label: "Export Markdown".to_string(),
                command: "export-md".to_string(),
                args: Vec::new(),
            },
            PanelAction {
                id: "export_sarif".to_string(),
                label: "Export SARIF".to_string(),
                command: "export-sarif".to_string(),
                args: Vec::new(),
            },
            PanelAction {
                id: "export_h1".to_string(),
                label: "Export HackerOne Draft".to_string(),
                command: "export-h1".to_string(),
                args: Vec::new(),
            },
        ]),
        other => {
            return Err(ToolError::invalid(format!(
                "unknown panel `{other}` (expected scope_guard_status|findings_table|attack_surface|report_actions)"
            )));
        }
    };
    let encoded = snapshot
        .to_json_string_bounded()
        .map_err(|error| ToolError::new("panel_error", error.to_string()))?;
    serde_json::from_str(&encoded).map_err(|error| ToolError::new("panel_error", error.to_string()))
}

// ---------------------------------------------------------------------------
// Schemas and registry
// ---------------------------------------------------------------------------

fn schema_of(value: Value) -> Map<String, Value> {
    value.as_object().cloned().unwrap_or_default()
}

fn scope_status_schema() -> Map<String, Value> {
    schema_of(json!({
        "type": "object",
        "properties": {},
        "additionalProperties": false
    }))
}

fn scope_validate_schema() -> Map<String, Value> {
    schema_of(json!({
        "type": "object",
        "properties": {
            "url": { "type": "string", "description": "Absolute http(s) URL to evaluate" },
            "method": { "type": "string", "description": "HTTP method (default GET)" },
            "probe": { "type": "string", "enum": ["passive", "active", "deep"], "description": "Probe class to authorize" }
        },
        "required": ["url"],
        "additionalProperties": false
    }))
}

fn audit_workspace_schema() -> Map<String, Value> {
    schema_of(json!({
        "type": "object",
        "properties": {
            "path": { "type": "string", "description": "Path inside the workspace root (default .)" },
            "scan": { "type": "string", "enum": ["all", "secrets", "sinks", "iac", "deps"], "description": "Analyzer subset" }
        },
        "additionalProperties": false
    }))
}

fn scan_secrets_schema() -> Map<String, Value> {
    schema_of(json!({
        "type": "object",
        "properties": {
            "path": { "type": "string", "description": "Path inside the workspace root (default .)" }
        },
        "additionalProperties": false
    }))
}

fn probe_http_surface_schema() -> Map<String, Value> {
    schema_of(json!({
        "type": "object",
        "properties": {
            "url": { "type": "string", "description": "Allowlisted http(s) URL to probe" },
            "active": { "type": "boolean", "description": "Enable safe active checks (requires active mode)" },
            "deep": { "type": "boolean", "description": "Enable deep checks (requires active mode and allow_deep)" },
            "baseline_path": { "type": "string", "description": "Operator-marked protected path for authenticated baseline diffing" }
        },
        "required": ["url"],
        "additionalProperties": false
    }))
}

fn check_cors_headers_schema() -> Map<String, Value> {
    schema_of(json!({
        "type": "object",
        "properties": {
            "url": { "type": "string", "description": "Allowlisted http(s) URL for active CORS reflection check" }
        },
        "required": ["url"],
        "additionalProperties": false
    }))
}

fn external_tool_schema() -> Map<String, Value> {
    let tools: Vec<Value> = ExternalTool::ALL
        .iter()
        .map(|tool| Value::String(tool.as_str().to_string()))
        .collect();
    schema_of(json!({
        "type": "object",
        "properties": {
            "tool": {
                "type": "string",
                "enum": tools,
                "description": "Declared external bridge to run through Scope Guard"
            },
            "target": {
                "type": "string",
                "description": "Allowlisted URL/domain for network tools or workspace-contained path for local scanners"
            },
            "wordlist": {
                "type": "string",
                "description": "Optional wordlist file inside the workspace root (ffuf only)"
            },
            "config": {
                "type": "string",
                "description": "Optional local rule/config file inside the workspace root (semgrep, trivy, gitleaks only)"
            },
            "severity": {
                "type": "string",
                "description": "Optional comma-separated severity filter (nuclei, trivy only)"
            },
            "deep": {
                "type": "boolean",
                "description": "Enable deep probes (nuclei only, requires allow_deep)"
            }
        },
        "required": ["tool", "target"],
        "additionalProperties": false
    }))
}

fn record_finding_schema() -> Map<String, Value> {
    schema_of(json!({
        "type": "object",
        "properties": {
            "title": { "type": "string" },
            "severity": { "type": "string", "enum": ["critical", "high", "medium", "low", "info"] },
            "asset": { "type": "string" },
            "description": { "type": "string" },
            "evidence": { "type": "string" },
            "remediation": { "type": "string" },
            "module": { "type": "string" },
            "source": { "type": "string", "enum": ["whitebox", "blackbox", "manual"] },
            "location": { "type": "string" },
            "cwe": { "type": "string" },
            "owasp": { "type": "string" },
            "cvss": { "type": "number", "minimum": 0.0, "maximum": 10.0 },
            "cvss_vector": { "type": "string" },
            "reproduction": { "type": "string" }
        },
        "required": ["title", "severity", "asset", "description", "evidence", "remediation"],
        "additionalProperties": false
    }))
}

fn list_findings_schema() -> Map<String, Value> {
    schema_of(json!({
        "type": "object",
        "properties": {
            "severity": { "type": "string", "enum": ["critical", "high", "medium", "low", "info"] },
            "source": { "type": "string", "enum": ["whitebox", "blackbox", "manual"] },
            "module": { "type": "string" },
            "limit": { "type": "integer", "minimum": 1, "maximum": 500 }
        },
        "additionalProperties": false
    }))
}

fn export_report_schema() -> Map<String, Value> {
    schema_of(json!({
        "type": "object",
        "properties": {
            "format": { "type": "string", "enum": ["md", "sarif", "h1"] },
            "out": { "type": "string", "description": "Output file inside the workspace root" }
        },
        "required": ["format"],
        "additionalProperties": false
    }))
}

fn panel_snapshot_schema() -> Map<String, Value> {
    schema_of(json!({
        "type": "object",
        "properties": {
            "panel": {
                "type": "string",
                "enum": ["scope_guard_status", "findings_table", "attack_surface", "report_actions"],
                "description": "Panel id from plugin/fcode-plugin.toml"
            }
        },
        "required": ["panel"],
        "additionalProperties": false
    }))
}

/// Full registry in stable registration order.
#[must_use]
pub fn tool_specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            name: "scope_status",
            description: "Return the active Scope Guard configuration, workspace, ledger and fail-closed state.",
            read_only: true,
            network: false,
            schema: scope_status_schema,
            handler: handle_scope_status,
        },
        ToolSpec {
            name: "scope_validate",
            description: "Evaluate one URL, method and probe class against the Scope Guard without opening an HTTP socket. Hostname validation may perform one budgeted DNS lookup and returns DNS-pinned addresses.",
            read_only: true,
            network: true,
            schema: scope_validate_schema,
            handler: handle_scope_validate,
        },
        ToolSpec {
            name: "audit_workspace",
            description: "Run read-only white-box analyzers (secrets, dangerous sinks, IaC, dependency adapters) over a path inside the workspace root and record findings in the evidence ledger. Dependency adapters stay offline unless FSECURITY_ENABLE_DEPENDENCY_AUDIT=1 (or FSECURITY_ENABLE_NPM_AUDIT=1 for npm) is set in the server environment.",
            read_only: true,
            network: false,
            schema: audit_workspace_schema,
            handler: handle_audit_workspace,
        },
        ToolSpec {
            name: "scan_secrets",
            description: "Run the redacting secret scanner over a path inside the workspace root and record findings in the evidence ledger.",
            read_only: true,
            network: false,
            schema: scan_secrets_schema,
            handler: handle_scan_secrets,
        },
        ToolSpec {
            name: "probe_http_surface",
            description: "Scope-gated HTTP/TLS surface probe. Passive headers/cookies/surface checks run by default; active and deep checks require explicit flags and matching scope mode.",
            read_only: false,
            network: true,
            schema: probe_http_surface_schema,
            handler: handle_probe_http_surface,
        },
        ToolSpec {
            name: "check_cors_headers",
            description: "Scope-gated active CORS reflection check for one allowlisted URL (requires mode = active).",
            read_only: false,
            network: true,
            schema: check_cors_headers_schema,
            handler: handle_check_cors_headers,
        },
        ToolSpec {
            name: "external_tool",
            description: "Run a declared external security CLI (semgrep, nuclei, trivy, gitleaks and the other registered bridges) through Scope Guard with typed argv, declarative RPS and non-destructive flags, workspace-confined paths/configs and an ephemeral sandboxed environment.",
            read_only: false,
            network: true,
            schema: external_tool_schema,
            handler: handle_external_tool,
        },
        ToolSpec {
            name: "record_finding",
            description: "Record a manually verified finding in the deduplicating evidence ledger with a deterministic proof hash.",
            read_only: false,
            network: false,
            schema: record_finding_schema,
            handler: handle_record_finding,
        },
        ToolSpec {
            name: "list_findings",
            description: "List findings from the evidence ledger ordered by severity, with optional filters and severity counts.",
            read_only: true,
            network: false,
            schema: list_findings_schema,
            handler: handle_list_findings,
        },
        ToolSpec {
            name: "export_report",
            description: "Export deterministic Markdown, SARIF 2.1.0 or HackerOne-style disclosure drafts from the ledger into the workspace root.",
            read_only: false,
            network: false,
            schema: export_report_schema,
            handler: handle_export_report,
        },
        ToolSpec {
            name: "panel_snapshot",
            description: "Return one declarative fcode UI panel snapshot (status_ledger, table or action_bar) using the shared schema v1 wire contract.",
            read_only: true,
            network: false,
            schema: panel_snapshot_schema,
            handler: handle_panel_snapshot,
        },
    ]
}

/// Validate the registry against the checked-in SHA-256 schema lock.
///
/// # Errors
///
/// Returns an error string when the lock is invalid or any schema drifted.
pub fn validate_registry() -> Result<(), String> {
    let lock = SchemaLockFile::embedded()?;
    validate_schema_lock(&tool_specs(), &lock)
}
