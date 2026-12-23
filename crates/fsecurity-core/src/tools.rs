// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Furkan Köykıran

//! Safe adapters for installed external security CLIs.
//!
//! No adapter ever builds a shell command. Each tool receives a typed plan
//! whose argument vector is derived from scope-validated values, and the
//! runner reports [`ExternalError::ToolUnavailable`] when the binary is not
//! installed instead of fabricating output. Network tools require active mode
//! plus `allow_external_tools = true`; `ffuf` and `semgrep` paths are confined
//! to the configured workspace root.

use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use url::Url;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::process::run_bounded;
use crate::scope::{
    ProbeClass, RateLimiter, Scope, ScopeError, domain_matches, is_metadata_host,
    is_valid_domain_pattern, path_matches_prefix,
};
use crate::sha256_hex;
use crate::whitebox::find_binary;

/// Maximum captured stdout or stderr bytes from an external tool.
pub const MAX_TOOL_OUTPUT_BYTES: usize = 64 * 1024;
const MAX_WORDLIST_BYTES: u64 = 512 * 1024;
const MAX_WORDLIST_LINES: usize = 10_000;

/// Supported external security CLIs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalTool {
    /// ProjectDiscovery nuclei template scanner.
    Nuclei,
    /// Nmap connect scan of one allowlisted host and port.
    Nmap,
    /// ffuf content discovery with an explicit FUZZ marker.
    Ffuf,
    /// Passive subdomain enumeration for an allowlisted domain.
    Subfinder,
    /// ProjectDiscovery httpx HTTP probe.
    Httpx,
    /// Semgrep local static analysis with a local rule file.
    Semgrep,
}

impl ExternalTool {
    /// Parse a tool name.
    ///
    /// # Errors
    ///
    /// Returns [`ExternalError::Options`] for unknown tool names.
    pub fn parse(raw: &str) -> Result<Self, ExternalError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "nuclei" => Ok(Self::Nuclei),
            "nmap" => Ok(Self::Nmap),
            "ffuf" => Ok(Self::Ffuf),
            "subfinder" => Ok(Self::Subfinder),
            "httpx" => Ok(Self::Httpx),
            "semgrep" => Ok(Self::Semgrep),
            other => Err(ExternalError::Options(format!(
                "unknown external tool `{other}` (expected nuclei|nmap|ffuf|subfinder|httpx|semgrep)"
            ))),
        }
    }

    /// Wire name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Nuclei => "nuclei",
            Self::Nmap => "nmap",
            Self::Ffuf => "ffuf",
            Self::Subfinder => "subfinder",
            Self::Httpx => "httpx",
            Self::Semgrep => "semgrep",
        }
    }

    /// Bare executable name to look up on `PATH`.
    #[must_use]
    pub fn binary(self) -> &'static str {
        match self {
            Self::Nuclei => "nuclei",
            Self::Nmap => "nmap",
            Self::Ffuf => "ffuf",
            Self::Subfinder => "subfinder",
            Self::Httpx => "httpx",
            Self::Semgrep => "semgrep",
        }
    }

    /// Whether the tool sends network traffic to the target.
    #[must_use]
    pub fn is_network_tool(self) -> bool {
        !matches!(self, Self::Semgrep)
    }
}

/// Typed options for building an external tool plan.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExternalOptions {
    /// Opt into deep probes where the tool supports them (`nuclei`).
    pub deep: bool,
    /// Optional nuclei severity filter.
    pub severity: Option<String>,
    /// Wordlist path for `ffuf` (must be inside the workspace root).
    pub wordlist: Option<PathBuf>,
    /// Output file path for `ffuf` (must be inside the workspace root).
    pub output: Option<PathBuf>,
    /// Local semgrep rule config file (must be inside the workspace root).
    pub config: Option<PathBuf>,
    /// Workspace root used for path confinement of local files.
    pub workspace_root: Option<PathBuf>,
}

/// Scope-validated execution plan for an external tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalPlan {
    /// Tool name.
    pub tool: String,
    /// Bare executable name.
    pub binary: String,
    /// Argument vector passed verbatim without a shell.
    pub argv: Vec<String>,
    /// Whether the tool sends traffic to an authorized target.
    pub network: bool,
    /// Matched target name for rate limiting.
    pub target_name: Option<String>,
    /// Effective RPS for rate limiting.
    #[serde(skip)]
    pub max_rps_bits: u64,
    /// Output path the runner must ensure exists for file-writing tools.
    pub output_path: Option<PathBuf>,
    /// Request budget units reserved for this invocation.
    pub budget_units: u32,
    /// Sanitized wordlist snapshot path written before spawning (ffuf only).
    pub wordlist_snapshot: Option<PathBuf>,
    /// Sanitized wordlist content for the snapshot (ffuf only).
    #[serde(skip)]
    pub sanitized_wordlist: Option<String>,
}

impl ExternalPlan {
    /// Effective rate limit for network tools.
    #[must_use]
    pub fn max_rps(&self) -> f64 {
        f64::from_bits(self.max_rps_bits)
    }
}

/// Result of executing an external tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalRun {
    /// Tool name.
    pub tool: String,
    /// Resolved binary path used.
    pub binary: String,
    /// Argument vector passed verbatim.
    pub argv: Vec<String>,
    /// Process exit code when available.
    pub exit_code: Option<i32>,
    /// Captured standard output (bounded).
    pub stdout: String,
    /// Captured standard error (bounded).
    pub stderr: String,
    /// Whether stdout was truncated.
    pub stdout_truncated: bool,
    /// Whether stderr was truncated.
    pub stderr_truncated: bool,
}

/// External adapter errors.
#[derive(Debug, Error)]
pub enum ExternalError {
    /// Scope Guard denied the target or external-tool gate.
    #[error(transparent)]
    Scope(#[from] ScopeError),
    /// Invalid or missing typed options.
    #[error("invalid external tool options: {0}")]
    Options(String),
    /// The requested binary is not installed on PATH.
    #[error("`{binary}` is not installed on PATH; nothing was executed for {tool} ({hint})")]
    ToolUnavailable {
        /// Tool name.
        tool: String,
        /// Missing binary.
        binary: String,
        /// Remediation hint.
        hint: String,
    },
    /// Spawning or collecting the process failed.
    #[error("failed to execute external tool: {0}")]
    Spawn(String),
}

impl ExternalError {
    /// Stable machine-readable error code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Scope(error) => error.code(),
            Self::Options(_) => "invalid_tool_options",
            Self::ToolUnavailable { .. } => "tool_unavailable",
            Self::Spawn(_) => "tool_spawn_failed",
        }
    }

    /// Serialize as JSON.
    #[must_use]
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "code": self.code(),
            "message": self.to_string(),
            "tool": match self {
                Self::ToolUnavailable { tool, binary, .. } => Some((tool.clone(), binary.clone())),
                _ => None,
            },
        })
    }
}

fn format_rps(rps: f64) -> String {
    if (rps.fract()).abs() < 1e-9 {
        format!("{}", rps as u64)
    } else {
        format!("{rps:.2}")
    }
}

fn floor_rps(rps: f64) -> String {
    format!("{}", (rps.floor() as u64).max(1))
}

fn timeout_seconds(scope: &Scope) -> String {
    format!("{}", scope.timeout_ms.div_ceil(1000).max(1))
}

fn lexical_normalize(path: &Path) -> Result<PathBuf, ExternalError> {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => normalized.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    return Err(ExternalError::Options(format!(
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

fn canonical_workspace(root: &Path) -> Result<PathBuf, ExternalError> {
    std::fs::canonicalize(root).map_err(|error| {
        ExternalError::Options(format!("workspace root `{}`: {error}", root.display()))
    })
}

fn confine_existing(root: &Path, candidate: &Path, label: &str) -> Result<PathBuf, ExternalError> {
    let root = canonical_workspace(root)?;
    let joined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        root.join(candidate)
    };
    let resolved = std::fs::canonicalize(&joined).map_err(|error| {
        ExternalError::Options(format!("{label} `{}`: {error}", candidate.display()))
    })?;
    if !resolved.starts_with(&root) {
        return Err(ExternalError::Options(format!(
            "{label} `{}` must stay inside workspace root `{}`",
            resolved.display(),
            root.display()
        )));
    }
    if !resolved.is_file() {
        return Err(ExternalError::Options(format!(
            "{label} `{}` is not a regular file",
            resolved.display()
        )));
    }
    Ok(resolved)
}

fn confine_output(root: &Path, candidate: &Path) -> Result<PathBuf, ExternalError> {
    let root = canonical_workspace(root)?;
    let joined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        root.join(candidate)
    };
    let normalized = lexical_normalize(&joined)?;
    if !normalized.starts_with(&root) {
        return Err(ExternalError::Options(format!(
            "output path `{}` must stay inside workspace root `{}`",
            normalized.display(),
            root.display()
        )));
    }
    if normalized.exists() {
        let metadata = std::fs::symlink_metadata(&normalized).map_err(|error| {
            ExternalError::Options(format!("output path `{}`: {error}", normalized.display()))
        })?;
        if metadata.file_type().is_symlink() {
            return Err(ExternalError::Options(format!(
                "output path `{}` must not be a symbolic link",
                normalized.display()
            )));
        }
        if metadata.is_dir() {
            return Err(ExternalError::Options(format!(
                "output path `{}` is a directory",
                normalized.display()
            )));
        }
        let canonical = std::fs::canonicalize(&normalized).map_err(|error| {
            ExternalError::Options(format!("output path `{}`: {error}", normalized.display()))
        })?;
        if !canonical.starts_with(&root) {
            return Err(ExternalError::Options(format!(
                "output path `{}` resolves outside workspace root `{}`",
                normalized.display(),
                root.display()
            )));
        }
    }
    let mut ancestor = normalized.parent();
    while let Some(dir) = ancestor {
        if dir.exists() {
            let canonical = std::fs::canonicalize(dir).map_err(|error| {
                ExternalError::Options(format!("output directory `{}`: {error}", dir.display()))
            })?;
            if !canonical.starts_with(&root) {
                return Err(ExternalError::Options(format!(
                    "output path `{}` resolves outside workspace root `{}`",
                    normalized.display(),
                    root.display()
                )));
            }
            break;
        }
        ancestor = dir.parent();
    }
    Ok(normalized)
}

fn authorize_subfinder_domain(scope: &Scope, raw: &str) -> Result<(String, String), ExternalError> {
    let domain = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty()
        || domain.contains("://")
        || domain.contains('/')
        || domain.contains(':')
        || domain.contains('*')
        || !is_valid_domain_pattern(&domain)
    {
        return Err(ExternalError::Options(format!(
            "subfinder target `{raw}` must be a bare domain name allowlisted in scope.toml"
        )));
    }
    if is_metadata_host(&domain) {
        return Err(ScopeError::MetadataEndpoint(domain).into());
    }
    if scope
        .deny
        .domains
        .iter()
        .any(|pattern| domain_matches(pattern, &domain))
    {
        return Err(ScopeError::DeniedDomain(domain).into());
    }
    for target in &scope.targets {
        if target
            .domains
            .iter()
            .any(|pattern| domain_matches(pattern, &domain))
        {
            return Ok((domain, target.name.clone()));
        }
    }
    Err(ScopeError::HostNotAllowed(domain).into())
}

fn validate_severity(raw: &str) -> Result<String, ExternalError> {
    let mut levels = Vec::new();
    for part in raw.split(',') {
        let level = part.trim().to_ascii_lowercase();
        match level.as_str() {
            "info" | "low" | "medium" | "high" | "critical" | "unknown" => levels.push(level),
            _ => {
                return Err(ExternalError::Options(format!(
                    "invalid nuclei severity `{part}` (expected info,low,medium,high,critical)"
                )));
            }
        }
    }
    if levels.is_empty() {
        return Err(ExternalError::Options(
            "nuclei severity filter must not be empty".to_string(),
        ));
    }
    Ok(levels.join(","))
}

fn truncate_for_message(value: &str) -> String {
    if value.chars().count() <= 40 {
        value.to_string()
    } else {
        let mut output: String = value.chars().take(37).collect();
        output.push_str("...");
        output
    }
}

fn validate_ffuf_target(target: &str) -> Result<String, ExternalError> {
    if target.matches("FUZZ").count() != 1 {
        return Err(ExternalError::Options(
            "ffuf target must contain exactly one FUZZ marker".to_string(),
        ));
    }
    let url = Url::parse(target).map_err(|error| {
        ExternalError::Options(format!("ffuf target is not a valid URL: {error}"))
    })?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err(ExternalError::Options(
            "ffuf target must be an absolute http(s) URL".to_string(),
        ));
    }
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(ExternalError::Options(
            "ffuf target must not contain credentials, a query or a fragment; FUZZ must be the final path segment"
                .to_string(),
        ));
    }
    let path = url.path();
    if !path.ends_with("/FUZZ") || path.matches("FUZZ").count() != 1 {
        return Err(ExternalError::Options(
            "ffuf FUZZ marker must be the final path segment (for example http://127.0.0.1:8080/FUZZ)"
                .to_string(),
        ));
    }
    Ok(target.trim_end_matches("FUZZ").to_string())
}

fn read_safe_wordlist(
    scope: &Scope,
    wordlist: &Path,
    base_prefix: &str,
) -> Result<(String, u32), ExternalError> {
    let metadata = std::fs::metadata(wordlist)
        .map_err(|error| ExternalError::Options(format!("wordlist metadata: {error}")))?;
    if metadata.len() > MAX_WORDLIST_BYTES {
        return Err(ExternalError::Options(format!(
            "ffuf wordlist exceeds {MAX_WORDLIST_BYTES} bytes"
        )));
    }
    let content = std::fs::read_to_string(wordlist)
        .map_err(|error| ExternalError::Options(format!("wordlist must be UTF-8 text: {error}")))?;
    let mut safe_lines = Vec::new();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if safe_lines.len() >= MAX_WORDLIST_LINES {
            return Err(ExternalError::Options(format!(
                "ffuf wordlist exceeds {MAX_WORDLIST_LINES} entries"
            )));
        }
        let valid_token = line.len() <= 64
            && line
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | '~'))
            && line != "."
            && line != ".."
            && !line.contains("..");
        if !valid_token {
            return Err(ExternalError::Options(format!(
                "ffuf wordlist entry `{}` is not a safe single path token",
                truncate_for_message(line)
            )));
        }
        let candidate_url = Url::parse(&format!("{base_prefix}{line}")).map_err(|_| {
            ExternalError::Options(format!(
                "ffuf wordlist entry `{line}` produces an invalid URL"
            ))
        })?;
        let candidate_path = candidate_url.path();
        for denied in scope.deny.paths.iter().chain(
            scope
                .targets
                .iter()
                .flat_map(|target| target.excluded_paths.iter()),
        ) {
            if path_matches_prefix(candidate_path, denied) {
                return Err(ExternalError::Options(format!(
                    "ffuf wordlist entry `{line}` targets excluded path `{denied}`"
                )));
            }
        }
        safe_lines.push(line.to_string());
    }
    if safe_lines.is_empty() {
        return Err(ExternalError::Options(
            "ffuf wordlist has no usable entries".to_string(),
        ));
    }
    let count = safe_lines.len() as u32;
    Ok((format!("{}\n", safe_lines.join("\n")), count))
}

/// Build a scope-validated argument plan for an external tool.
///
/// This function performs no I/O to the network and does not spawn anything.
///
/// # Errors
///
/// Returns [`ExternalError::Scope`] when the external gate or target is not
/// authorized, or [`ExternalError::Options`] for missing/unsafe options.
pub fn plan_external(
    tool: ExternalTool,
    scope: &Scope,
    target: Option<&str>,
    options: &ExternalOptions,
) -> Result<ExternalPlan, ExternalError> {
    scope.check_external_tools()?;
    let target = target
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            ExternalError::Options(format!("{} requires an explicit --target", tool.as_str()))
        })?;

    let mut plan = ExternalPlan {
        tool: tool.as_str().to_string(),
        binary: tool.binary().to_string(),
        argv: Vec::new(),
        network: tool.is_network_tool(),
        target_name: None,
        max_rps_bits: scope.max_rps.to_bits(),
        output_path: None,
        budget_units: 0,
        wordlist_snapshot: None,
        sanitized_wordlist: None,
    };

    match tool {
        ExternalTool::Nuclei => {
            let class = if options.deep {
                ProbeClass::Deep
            } else {
                ProbeClass::Active
            };
            let decision = scope.authorize(target, "GET", class)?;
            let severity = match &options.severity {
                Some(raw) => validate_severity(raw)?,
                None => "info,low,medium,high,critical".to_string(),
            };
            let rate = format_rps(decision.max_rps());
            let timeout = timeout_seconds(scope);
            plan.argv = vec![
                "-u".to_string(),
                decision.url.clone(),
                "-jsonl".to_string(),
                "-silent".to_string(),
                "-no-interactsh".to_string(),
                "-rl".to_string(),
                rate,
                "-timeout".to_string(),
                timeout,
                "-severity".to_string(),
                severity,
            ];
            plan.target_name = Some(decision.target.clone());
            plan.max_rps_bits = decision.max_rps_bits;
            plan.budget_units = 1;
        }
        ExternalTool::Httpx => {
            let decision = scope.authorize(target, "GET", ProbeClass::Passive)?;
            plan.argv = vec![
                "-u".to_string(),
                decision.url.clone(),
                "-silent".to_string(),
                "-json".to_string(),
                "-no-color".to_string(),
                "-timeout".to_string(),
                timeout_seconds(scope),
                "-rate-limit".to_string(),
                floor_rps(decision.max_rps()),
            ];
            plan.target_name = Some(decision.target.clone());
            plan.max_rps_bits = decision.max_rps_bits;
            plan.budget_units = 1;
        }
        ExternalTool::Nmap => {
            let decision = scope.authorize(target, "GET", ProbeClass::Passive)?;
            let ips: Vec<String> = decision.resolved.iter().map(ToString::to_string).collect();
            let mut argv = vec![
                "-sT".to_string(),
                "-Pn".to_string(),
                "-n".to_string(),
                "-p".to_string(),
                decision.port.to_string(),
                "--max-rate".to_string(),
                floor_rps(decision.max_rps()),
                "--host-timeout".to_string(),
                format!("{}s", timeout_seconds(scope)),
            ];
            argv.extend(ips);
            plan.argv = argv;
            plan.target_name = Some(decision.target.clone());
            plan.max_rps_bits = decision.max_rps_bits;
            plan.budget_units = 1;
        }
        ExternalTool::Ffuf => {
            let base_prefix = validate_ffuf_target(target)?;
            let validation_url = format!("{base_prefix}fsecurityfuzz");
            let decision = scope.authorize(&validation_url, "GET", ProbeClass::Active)?;
            let root = options.workspace_root.as_deref().ok_or_else(|| {
                ExternalError::Options(
                    "ffuf requires options.workspace_root to confine wordlist and output paths"
                        .to_string(),
                )
            })?;
            let wordlist = options.wordlist.as_deref().ok_or_else(|| {
                ExternalError::Options(
                    "ffuf requires a --wordlist inside the workspace root".to_string(),
                )
            })?;
            let wordlist = confine_existing(root, wordlist, "wordlist")?;
            let (sanitized, count) = read_safe_wordlist(scope, &wordlist, &base_prefix)?;
            let output_candidate = options
                .output
                .clone()
                .unwrap_or_else(|| PathBuf::from(".fsecurity/external/ffuf-output.json"));
            let output = confine_output(root, &output_candidate)?;
            let snapshot_candidate =
                output
                    .parent()
                    .unwrap_or_else(|| Path::new("."))
                    .join(format!(
                        "wordlist-{}.txt",
                        &sha256_hex(sanitized.as_bytes())[..12]
                    ));
            let snapshot = confine_output(root, &snapshot_candidate)?;
            plan.argv = vec![
                "-u".to_string(),
                target.to_string(),
                "-w".to_string(),
                snapshot.display().to_string(),
                "-rate".to_string(),
                floor_rps(decision.max_rps()),
                "-timeout".to_string(),
                timeout_seconds(scope),
                "-t".to_string(),
                "1".to_string(),
                "-of".to_string(),
                "json".to_string(),
                "-o".to_string(),
                output.display().to_string(),
            ];
            plan.target_name = Some(decision.target.clone());
            plan.max_rps_bits = decision.max_rps_bits;
            plan.output_path = Some(output);
            plan.budget_units = count;
            plan.wordlist_snapshot = Some(snapshot);
            plan.sanitized_wordlist = Some(sanitized);
        }
        ExternalTool::Subfinder => {
            let (domain, target_name) = authorize_subfinder_domain(scope, target)?;
            plan.argv = vec![
                "-d".to_string(),
                domain,
                "-silent".to_string(),
                "-timeout".to_string(),
                timeout_seconds(scope),
                "-rate-limit".to_string(),
                floor_rps(scope.max_rps),
            ];
            plan.target_name = Some(target_name);
            plan.max_rps_bits = scope.max_rps.to_bits();
            plan.budget_units = 1;
        }
        ExternalTool::Semgrep => {
            let root = options.workspace_root.as_deref().ok_or_else(|| {
                ExternalError::Options(
                    "semgrep requires options.workspace_root to confine paths".to_string(),
                )
            })?;
            let target_path = Path::new(target);
            let target_resolved = if target_path.is_absolute() {
                target_path.to_path_buf()
            } else {
                root.join(target_path)
            };
            let target_resolved = std::fs::canonicalize(&target_resolved).map_err(|error| {
                ExternalError::Options(format!("semgrep target `{target}`: {error}"))
            })?;
            let root_canonical = canonical_workspace(root)?;
            if !target_resolved.starts_with(&root_canonical) {
                return Err(ExternalError::Options(format!(
                    "semgrep target `{}` must stay inside workspace root `{}`",
                    target_resolved.display(),
                    root_canonical.display()
                )));
            }
            let config = options
                .config
                .as_deref()
                .ok_or_else(|| ExternalError::Options("semgrep requires a local --config rule file inside the workspace root (registry configs such as auto are not allowed)".to_string()))?;
            let config_path = if config.is_absolute() {
                config.to_path_buf()
            } else {
                root.join(config)
            };
            let config_resolved = confine_existing(root, &config_path, "semgrep config")?;
            plan.argv = vec![
                "scan".to_string(),
                "--quiet".to_string(),
                "--sarif".to_string(),
                "--metrics=off".to_string(),
                "--disable-version-check".to_string(),
                "--config".to_string(),
                config_resolved.display().to_string(),
                target_resolved.display().to_string(),
            ];
            plan.network = false;
        }
    }
    Ok(plan)
}

/// Execute an external security CLI according to a scope-validated plan.
///
/// The caller may provide `binary_override` for deterministic tests; in normal
/// use `None` resolves the bare binary from `PATH`. Scope validation always
/// runs before binary discovery, budgeting or spawning. Output is bounded and
/// the child is killed after a wall-clock timeout derived from `scope.timeout_ms`.
///
/// # Errors
///
/// Returns [`ExternalError`] for scope denials, invalid options, budget
/// exhaustion, a missing binary, timeouts or process spawn failures.
pub fn run_external(
    scope: &Scope,
    limiter: &RateLimiter,
    tool: ExternalTool,
    target: Option<&str>,
    options: &ExternalOptions,
    binary_override: Option<&Path>,
) -> Result<ExternalRun, ExternalError> {
    let plan = plan_external(tool, scope, target, options)?;
    let binary = match binary_override {
        Some(path) => path.to_path_buf(),
        None => find_binary(&plan.binary).ok_or_else(|| ExternalError::ToolUnavailable {
            tool: plan.tool.clone(),
            binary: plan.binary.clone(),
            hint: format!(
                "install {} and re-run; no output was fabricated",
                plan.binary
            ),
        })?,
    };
    if plan.network {
        if plan.tool == "ffuf" {
            limiter.consume(plan.budget_units)?;
        } else if let Some(target_name) = &plan.target_name {
            limiter.acquire(target_name, plan.max_rps())?;
        }
    }
    if let Some(output) = &plan.output_path
        && let Some(parent) = output.parent()
    {
        std::fs::create_dir_all(parent).map_err(|error| {
            ExternalError::Spawn(format!("cannot create output directory: {error}"))
        })?;
    }
    if let (Some(snapshot), Some(content)) = (&plan.wordlist_snapshot, &plan.sanitized_wordlist) {
        crate::write_file_nofollow(snapshot, content.as_bytes()).map_err(|error| {
            ExternalError::Spawn(format!("cannot write sanitized wordlist: {error}"))
        })?;
    }
    let timeout = Duration::from_millis(scope.timeout_ms.saturating_mul(6).clamp(10_000, 300_000));
    let output = run_bounded(
        &binary,
        &plan.argv,
        options.workspace_root.as_deref(),
        &[("NO_COLOR", "1"), ("SEMGREP_SEND_METRICS", "off")],
        timeout,
        MAX_TOOL_OUTPUT_BYTES,
    )
    .map_err(ExternalError::Spawn)?;
    if output.timed_out {
        return Err(ExternalError::Spawn(format!(
            "{} timed out after {} ms and was killed; no findings were fabricated",
            plan.tool,
            timeout.as_millis()
        )));
    }
    Ok(ExternalRun {
        tool: plan.tool,
        binary: binary.display().to_string(),
        argv: plan.argv,
        exit_code: output.exit_code,
        stdout: output.stdout,
        stderr: output.stderr,
        stdout_truncated: output.stdout_truncated,
        stderr_truncated: output.stderr_truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACTIVE_SCOPE: &str = r#"
schema_version = 1
engagement = "external-lab"
mode = "active"
allow_loopback = true
allow_deep = true
allow_external_tools = true
max_rps = 5.0
timeout_ms = 3000
methods = ["GET", "HEAD", "OPTIONS"]

[[targets]]
name = "loopback-lab"
domains = ["localhost"]
cidrs = ["127.0.0.1/32"]
url_prefixes = ["http://127.0.0.1:8080/", "http://127.0.0.1:8080/api/"]
methods = ["GET", "HEAD", "OPTIONS"]
"#;

    fn scope() -> Scope {
        Scope::parse(ACTIVE_SCOPE).expect("scope")
    }

    #[test]
    fn external_gate_and_scope_fail_closed_before_binary_lookup() {
        let no_tools = Scope::parse(&ACTIVE_SCOPE.replace(
            "allow_external_tools = true",
            "allow_external_tools = false",
        ))
        .expect("scope");
        let denied = plan_external(
            ExternalTool::Nuclei,
            &no_tools,
            Some("http://127.0.0.1:8080/"),
            &ExternalOptions::default(),
        )
        .expect_err("gate");
        assert_eq!(denied.code(), "external_tools_not_allowed");

        let denied = plan_external(
            ExternalTool::Nuclei,
            &scope(),
            Some("http://127.0.0.1:9999/"),
            &ExternalOptions::default(),
        )
        .expect_err("out of scope");
        assert_eq!(denied.code(), "prefix_not_allowed");

        let denied = plan_external(
            ExternalTool::Nuclei,
            &scope(),
            Some("http://169.254.169.254/latest/meta-data/"),
            &ExternalOptions::default(),
        )
        .expect_err("metadata");
        assert_eq!(denied.code(), "metadata_endpoint");

        // Even with a missing binary override, scope denial wins because the
        // plan is validated before any process lookup.
        let denied = run_external(
            &scope(),
            &scope().limiter(),
            ExternalTool::Nuclei,
            Some("https://example.com/"),
            &ExternalOptions::default(),
            Some(Path::new("/nonexistent/nuclei")),
        )
        .expect_err("scope before spawn");
        assert_eq!(denied.code(), "prefix_not_allowed");
    }

    #[test]
    fn nuclei_plan_is_typed_and_rate_limited() {
        let plan = plan_external(
            ExternalTool::Nuclei,
            &scope(),
            Some("http://127.0.0.1:8080/"),
            &ExternalOptions {
                severity: Some("high,critical".to_string()),
                ..ExternalOptions::default()
            },
        )
        .expect("plan");
        assert_eq!(plan.binary, "nuclei");
        assert!(
            plan.argv
                .windows(2)
                .any(|pair| pair == ["-u", "http://127.0.0.1:8080/"])
        );
        assert!(plan.argv.windows(2).any(|pair| pair == ["-rl", "5"]));
        assert!(
            plan.argv
                .windows(2)
                .any(|pair| pair == ["-severity", "high,critical"])
        );
        assert!(plan.argv.iter().any(|arg| arg == "-no-interactsh"));
        let bad = plan_external(
            ExternalTool::Nuclei,
            &scope(),
            Some("http://127.0.0.1:8080/"),
            &ExternalOptions {
                severity: Some("high;rm -rf /".to_string()),
                ..ExternalOptions::default()
            },
        )
        .expect_err("bad severity");
        assert_eq!(bad.code(), "invalid_tool_options");
    }

    #[test]
    fn nmap_plan_uses_pinned_ip_and_single_port() {
        let plan = plan_external(
            ExternalTool::Nmap,
            &scope(),
            Some("http://127.0.0.1:8080/"),
            &ExternalOptions::default(),
        )
        .expect("plan");
        assert!(plan.argv.contains(&"-sT".to_string()));
        assert!(
            !plan
                .argv
                .iter()
                .any(|arg| arg.contains("-sS") || arg.contains("-A"))
        );
        assert!(plan.argv.windows(2).any(|pair| pair == ["-p", "8080"]));
        assert!(plan.argv.contains(&"127.0.0.1".to_string()));
    }

    #[test]
    fn ffuf_confines_wordlist_and_output_to_workspace() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        std::fs::write(root.join("words.txt"), "admin\nlogin\n").expect("wordlist");
        let options = ExternalOptions {
            workspace_root: Some(root.to_path_buf()),
            wordlist: Some(root.join("words.txt")),
            output: Some(PathBuf::from("reports/ffuf.json")),
            ..ExternalOptions::default()
        };
        let plan = plan_external(
            ExternalTool::Ffuf,
            &scope(),
            Some("http://127.0.0.1:8080/FUZZ"),
            &options,
        )
        .expect("plan");
        assert!(plan.argv.windows(2).any(|pair| pair == ["-of", "json"]));
        let output = plan.output_path.expect("output");
        assert!(output.starts_with(std::fs::canonicalize(root).expect("canonical")));

        let escaping = ExternalOptions {
            output: Some(PathBuf::from("../../escape.json")),
            ..options.clone()
        };
        let denied = plan_external(
            ExternalTool::Ffuf,
            &scope(),
            Some("http://127.0.0.1:8080/FUZZ"),
            &escaping,
        )
        .expect_err("escape");
        assert_eq!(denied.code(), "invalid_tool_options");

        let outside = tempfile::tempdir().expect("outside");
        let outside_words = outside.path().join("words.txt");
        std::fs::write(&outside_words, "admin\n").expect("outside wordlist");
        let escaping = ExternalOptions {
            wordlist: Some(outside_words),
            ..options
        };
        let denied = plan_external(
            ExternalTool::Ffuf,
            &scope(),
            Some("http://127.0.0.1:8080/FUZZ"),
            &escaping,
        )
        .expect_err("outside wordlist");
        assert_eq!(denied.code(), "invalid_tool_options");

        let missing_marker = plan_external(
            ExternalTool::Ffuf,
            &scope(),
            Some("http://127.0.0.1:8080/"),
            &ExternalOptions {
                workspace_root: Some(root.to_path_buf()),
                wordlist: Some(root.join("words.txt")),
                ..ExternalOptions::default()
            },
        )
        .expect_err("no FUZZ");
        assert_eq!(missing_marker.code(), "invalid_tool_options");
    }

    #[test]
    fn subfinder_requires_allowlisted_domain() {
        let sub_scope = r#"
schema_version = 1
engagement = "sub-lab"
mode = "active"
allow_external_tools = true
max_rps = 4.0
methods = ["GET"]

[[targets]]
name = "lab"
domains = ["*.lab.example.test"]
url_prefixes = ["https://api.lab.example.test/"]
"#;
        let scope = Scope::parse(sub_scope).expect("scope");
        let plan = plan_external(
            ExternalTool::Subfinder,
            &scope,
            Some("api.lab.example.test"),
            &ExternalOptions::default(),
        )
        .expect("plan");
        assert!(
            plan.argv
                .windows(2)
                .any(|pair| pair == ["-d", "api.lab.example.test"])
        );
        assert!(
            plan.argv
                .windows(2)
                .any(|pair| pair == ["-rate-limit", "4"])
        );

        for denied_target in [
            "evil.example.test",
            "lab.example.test",
            "http://api.lab.example.test/",
            "metadata.google.internal",
        ] {
            let denied = plan_external(
                ExternalTool::Subfinder,
                &scope,
                Some(denied_target),
                &ExternalOptions::default(),
            )
            .expect_err("denied");
            assert!(
                matches!(
                    denied.code(),
                    "invalid_tool_options" | "host_not_allowed" | "metadata_endpoint"
                ),
                "{denied_target}: {}",
                denied.code()
            );
        }
    }

    #[test]
    fn semgrep_requires_local_config_and_confined_target() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).expect("src");
        std::fs::write(root.join("src/app.py"), "print('hi')\n").expect("app");
        std::fs::write(root.join("rules.yml"), "rules: []\n").expect("rules");
        let options = ExternalOptions {
            workspace_root: Some(root.to_path_buf()),
            config: Some(PathBuf::from("rules.yml")),
            ..ExternalOptions::default()
        };
        let plan =
            plan_external(ExternalTool::Semgrep, &scope(), Some("src"), &options).expect("plan");
        assert!(plan.argv.iter().any(|arg| arg == "--metrics=off"));
        assert!(plan.argv.iter().any(|arg| arg == "--sarif"));
        assert!(!plan.argv.iter().any(|arg| arg == "--autofix"));
        assert!(!plan.network);

        let auto = ExternalOptions {
            config: Some(PathBuf::from("auto")),
            ..options.clone()
        };
        let denied =
            plan_external(ExternalTool::Semgrep, &scope(), Some("src"), &auto).expect_err("auto");
        assert_eq!(denied.code(), "invalid_tool_options");

        let no_config = ExternalOptions {
            workspace_root: Some(root.to_path_buf()),
            ..ExternalOptions::default()
        };
        let denied = plan_external(ExternalTool::Semgrep, &scope(), Some("src"), &no_config)
            .expect_err("no config");
        assert_eq!(denied.code(), "invalid_tool_options");

        let outside = tempfile::tempdir().expect("outside");
        let outside_file = outside.path().join("app.py");
        std::fs::write(&outside_file, "print('x')\n").expect("outside");
        let denied = plan_external(
            ExternalTool::Semgrep,
            &scope(),
            Some(&outside_file.display().to_string()),
            &options,
        )
        .expect_err("outside target");
        assert_eq!(denied.code(), "invalid_tool_options");
    }

    #[test]
    fn missing_binary_reports_honestly() {
        if find_binary("nuclei").is_some() {
            return;
        }
        let scope = scope();
        let error = run_external(
            &scope,
            &scope.limiter(),
            ExternalTool::Nuclei,
            Some("http://127.0.0.1:8080/"),
            &ExternalOptions::default(),
            None,
        )
        .expect_err("missing binary");
        assert_eq!(error.code(), "tool_unavailable");
        let json = error.to_json();
        assert_eq!(json["code"], "tool_unavailable");
    }

    #[test]
    fn ffuf_validates_target_wordlist_and_reserves_budget() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        std::fs::write(root.join("good.txt"), "admin\nlogin\n").expect("good");
        std::fs::write(root.join("traversal.txt"), "admin\n../admin/delete\n").expect("bad");
        std::fs::write(root.join("spaces.txt"), "admin\nbad word\n").expect("spaces");
        let base_options = ExternalOptions {
            workspace_root: Some(root.to_path_buf()),
            wordlist: Some(PathBuf::from("good.txt")),
            output: Some(PathBuf::from("reports/ffuf.json")),
            ..ExternalOptions::default()
        };
        let good = plan_external(
            ExternalTool::Ffuf,
            &scope(),
            Some("http://127.0.0.1:8080/FUZZ"),
            &base_options,
        )
        .expect("good plan");
        assert_eq!(good.budget_units, 2);
        assert!(good.argv.windows(2).any(|pair| pair == ["-t", "1"]));
        let snapshot = good.wordlist_snapshot.clone().expect("snapshot");
        assert!(snapshot.to_string_lossy().contains("wordlist-"));
        assert_eq!(good.sanitized_wordlist.as_deref(), Some("admin\nlogin\n"));
        assert!(
            good.argv
                .windows(2)
                .any(|pair| pair[0] == "-w" && pair[1] == snapshot.display().to_string())
        );

        for wordlist in ["traversal.txt", "spaces.txt"] {
            let options = ExternalOptions {
                wordlist: Some(PathBuf::from(wordlist)),
                ..base_options.clone()
            };
            let denied = plan_external(
                ExternalTool::Ffuf,
                &scope(),
                Some("http://127.0.0.1:8080/FUZZ"),
                &options,
            )
            .expect_err(wordlist);
            assert_eq!(denied.code(), "invalid_tool_options", "{wordlist}");
        }
        for target in [
            "http://127.0.0.1:8080/?x=FUZZ",
            "http://127.0.0.1:8080/FUZZ?x=1",
            "http://FUZZ.127.0.0.1:8080/",
            "http://127.0.0.1:8080/a/FUZZ/b",
            "http://127.0.0.1:8080/FUZZFUZZ",
        ] {
            let denied = plan_external(ExternalTool::Ffuf, &scope(), Some(target), &base_options)
                .expect_err(target);
            assert_eq!(denied.code(), "invalid_tool_options", "{target}");
        }

        let excluded_scope = Scope::parse(&format!(
            "{ACTIVE_SCOPE}excluded_paths = [\"/api/admin\"]\n"
        ))
        .expect("scope");
        let excluded = plan_external(
            ExternalTool::Ffuf,
            &excluded_scope,
            Some("http://127.0.0.1:8080/api/FUZZ"),
            &base_options,
        )
        .expect_err("excluded wordlist word");
        assert_eq!(excluded.code(), "invalid_tool_options");

        let limited =
            Scope::parse(&ACTIVE_SCOPE.replace("max_rps = 5.0", "max_rps = 5.0\nmax_requests = 2"))
                .expect("limited scope");
        std::fs::write(root.join("three.txt"), "one\ntwo\nthree\n").expect("three");
        let options = ExternalOptions {
            wordlist: Some(PathBuf::from("three.txt")),
            ..base_options
        };
        let exhausted = run_external(
            &limited,
            &limited.limiter(),
            ExternalTool::Ffuf,
            Some("http://127.0.0.1:8080/FUZZ"),
            &options,
            Some(Path::new("/nonexistent/ffuf")),
        )
        .expect_err("budget");
        assert_eq!(exhausted.code(), "request_budget_exceeded");

        let nuclei = plan_external(
            ExternalTool::Nuclei,
            &scope(),
            Some("http://127.0.0.1:8080/"),
            &ExternalOptions::default(),
        )
        .expect("nuclei plan");
        assert_eq!(nuclei.budget_units, 1);
    }

    #[cfg(unix)]
    #[test]
    fn ffuf_rejects_symlink_output_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("ws");
        std::fs::create_dir_all(&root).expect("root");
        std::fs::write(root.join("good.txt"), "admin\n").expect("wordlist");
        let outside = dir.path().join("outside.json");
        std::fs::write(&outside, "keep").expect("outside");
        std::os::unix::fs::symlink(&outside, root.join("link.json")).expect("symlink");
        let options = ExternalOptions {
            workspace_root: Some(root.clone()),
            wordlist: Some(PathBuf::from("good.txt")),
            output: Some(PathBuf::from("link.json")),
            ..ExternalOptions::default()
        };
        let denied = plan_external(
            ExternalTool::Ffuf,
            &scope(),
            Some("http://127.0.0.1:8080/FUZZ"),
            &options,
        )
        .expect_err("symlink output");
        assert_eq!(denied.code(), "invalid_tool_options");
        assert_eq!(std::fs::read_to_string(&outside).expect("outside"), "keep");
    }

    #[cfg(unix)]
    #[test]
    fn argv_is_passed_verbatim_without_a_shell() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().expect("tempdir");
        let script = dir.path().join("fake-nuclei");
        std::fs::write(
            &script,
            "#!/bin/sh\nfor arg in \"$@\"; do printf '%s\\n' \"$arg\"; done\n",
        )
        .expect("script");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let scope = scope();
        let target = "http://127.0.0.1:8080/search?q=1;echo%20pwned&next=$(id)";
        let run = run_external(
            &scope,
            &scope.limiter(),
            ExternalTool::Nuclei,
            Some(target),
            &ExternalOptions::default(),
            Some(&script),
        )
        .expect("run fake");
        assert_eq!(run.exit_code, Some(0));
        let lines: Vec<&str> = run.stdout.lines().collect();
        assert!(lines.contains(&"-u"));
        assert!(
            lines
                .iter()
                .any(|line| line.contains("127.0.0.1:8080/search?q=1")),
            "{lines:?}"
        );
        // Shell metacharacters stay inside the single URL argument; the fake
        // script never receives a standalone `pwned` or `id` token.
        assert!(!lines.contains(&"pwned"));
        assert!(!lines.contains(&"id"));
        assert!(!lines.contains(&"sh"));
    }
}
