// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Furkan Köykıran

//! Safe adapters for installed external security CLIs.
//!
//! No adapter ever builds a shell command. Each tool receives a typed plan
//! derived from a declarative [`BridgePolicy`] whose values come from
//! scope-validated targets. Every plan is checked for required safety flags,
//! forbidden flags and declared RPS before binary discovery or spawn. The
//! runner reports [`ExternalError::ToolUnavailable`] when the binary is not
//! installed instead of fabricating output, and launches every child through
//! [`run_sandboxed_prepared`] with an ephemeral `HOME`/`XDG_*`/temp
//! environment.
//! Network tools require active mode plus `allow_external_tools = true`; local
//! scanner paths and configs are confined to the configured workspace root.

use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use url::Url;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::process::run_sandboxed_prepared;
use crate::scope::{
    MIN_RPS, ProbeClass, RateLimiter, Scope, ScopeError, domain_matches, is_metadata_host,
    is_valid_domain_pattern, path_matches_prefix,
};
use crate::sha256_hex;
use crate::whitebox::{find_binary_in_path, redact_sensitive_text};

/// Maximum captured stdout or stderr bytes from an external tool.
pub const MAX_TOOL_OUTPUT_BYTES: usize = 64 * 1024;
const MAX_WORDLIST_BYTES: u64 = 512 * 1024;
const MAX_WORDLIST_LINES: usize = 10_000;

/// Executables that tool bridges must never launch directly.
const FORBIDDEN_EXECUTABLES: &[&str] = &[
    "docker",
    "docker-desktop",
    "sh",
    "bash",
    "zsh",
    "cmd",
    "cmd.exe",
    "powershell",
    "pwsh",
    "open",
    "xdg-open",
    "start",
];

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
    /// Trivy local filesystem vulnerability, secret and misconfig scanner.
    Trivy,
    /// Gitleaks local secret scanner.
    Gitleaks,
}

impl ExternalTool {
    /// All registered external tools in stable order.
    pub const ALL: &'static [Self] = &[
        Self::Nuclei,
        Self::Nmap,
        Self::Ffuf,
        Self::Subfinder,
        Self::Httpx,
        Self::Semgrep,
        Self::Trivy,
        Self::Gitleaks,
    ];

    /// Parse a tool name.
    ///
    /// # Errors
    ///
    /// Returns [`ExternalError::Options`] for unknown tool names.
    pub fn parse(raw: &str) -> Result<Self, ExternalError> {
        let name = raw.trim().to_ascii_lowercase();
        Self::ALL
            .iter()
            .copied()
            .find(|tool| tool.as_str() == name)
            .ok_or_else(|| {
                ExternalError::Options(format!(
                    "unknown external tool `{raw}` (expected {})",
                    Self::ALL
                        .iter()
                        .map(|tool| tool.as_str())
                        .collect::<Vec<_>>()
                        .join("|")
                ))
            })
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
            Self::Trivy => "trivy",
            Self::Gitleaks => "gitleaks",
        }
    }

    /// Bare executable name to look up on `PATH`.
    #[must_use]
    pub fn binary(self) -> &'static str {
        self.as_str()
    }

    /// Declarative validation policy for this bridge.
    #[must_use]
    pub fn policy(self) -> &'static BridgePolicy {
        match self {
            Self::Nuclei => &NUCLEI_POLICY,
            Self::Nmap => &NMAP_POLICY,
            Self::Ffuf => &FFUF_POLICY,
            Self::Subfinder => &SUBFINDER_POLICY,
            Self::Httpx => &HTTPX_POLICY,
            Self::Semgrep => &SEMGREP_POLICY,
            Self::Trivy => &TRIVY_POLICY,
            Self::Gitleaks => &GITLEAKS_POLICY,
        }
    }

    /// Whether the tool sends network traffic to the target.
    #[must_use]
    pub fn is_network_tool(self) -> bool {
        self.policy().target.is_network()
    }
}

/// Kind of target accepted by a declarative bridge policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeTarget {
    /// Allowlisted `http(s)` URL authorized via [`Scope::authorize`].
    ScopeUrl,
    /// Allowlisted URL ending in a single `/FUZZ` path segment.
    FfufUrl,
    /// Bare allowlisted domain for passive subdomain enumeration.
    SubfinderDomain,
    /// Canonical path confined to the workspace root.
    LocalPath,
}

impl BridgeTarget {
    /// Whether invocation reaches an external network target.
    #[must_use]
    pub fn is_network(self) -> bool {
        !matches!(self, Self::LocalPath)
    }
}

/// Declarative Scope Guard policy for one external tool bridge.
#[derive(Debug, Clone, Copy)]
pub struct BridgePolicy {
    /// Target format accepted by this bridge.
    pub target: BridgeTarget,
    /// Default probe class required by Scope Guard.
    pub probe: ProbeClass,
    /// Flag that carries the explicit RPS derived from the scope decision.
    pub rps_flag: Option<&'static str>,
    /// Optional flag carrying the rate-limit window duration.
    pub rps_duration_flag: Option<&'static str>,
    /// Flags that must be present in every generated argv.
    pub safe_flags: &'static [&'static str],
    /// Flags that must never appear in a generated argv.
    pub denied_flags: &'static [&'static str],
    /// Allowed severity tokens when `severity` is supported.
    pub severity_levels: Option<&'static [&'static str]>,
    /// Whether `options.deep` is supported.
    pub supports_deep: bool,
    /// Whether a local config file is mandatory.
    pub requires_config: bool,
    /// Whether a local config file inside the workspace root is allowed.
    pub supports_config: bool,
    /// Label used in config path error messages.
    pub config_label: Option<&'static str>,
    /// Whether `options.wordlist` is supported.
    pub supports_wordlist: bool,
    /// Whether `options.output` is supported.
    pub supports_output: bool,
}

const LOCAL_DENIED_FLAGS: &[&str] = &[
    "--autofix",
    "--fix",
    "--replace",
    "--shell",
    "--exec",
    "--delete",
    "--remove",
    "--force",
    "--follow-symlinks",
    "--diagnostics",
    "--enable-rule",
    "--baseline-path",
    "--cache-dir",
    "--download-db-only",
    "--reset",
    "--clear-cache",
    "--gitleaks-ignore-path",
    "--ignore-gitleaks-allow",
];

const NUCLEI_POLICY: BridgePolicy = BridgePolicy {
    target: BridgeTarget::ScopeUrl,
    probe: ProbeClass::Active,
    rps_flag: Some("-rl"),
    rps_duration_flag: Some("-rld"),
    safe_flags: &[
        "-jsonl",
        "-silent",
        "-no-interactsh",
        "-ni",
        "--disable-update-check",
        "-exclude-tags",
        "-rl",
    ],
    denied_flags: &[
        "-t",
        "-templates",
        "-tu",
        "-template-url",
        "-tc",
        "-et",
        "-exclude-templates",
        "-fuzz",
        "-f",
        "-ft",
        "-fw",
        "-fd",
        "-proxy",
        "-config",
        "-c",
        "-interactsh",
        "-i",
        "-header",
        "-H",
        "-d",
        "-data",
        "-X",
        "-method",
        "-m",
        "-ss",
    ],
    severity_levels: Some(&["info", "low", "medium", "high", "critical", "unknown"]),
    supports_deep: true,
    requires_config: false,
    supports_config: false,
    config_label: None,
    supports_wordlist: false,
    supports_output: false,
};

const NMAP_POLICY: BridgePolicy = BridgePolicy {
    target: BridgeTarget::ScopeUrl,
    probe: ProbeClass::Passive,
    rps_flag: Some("--max-rate"),
    rps_duration_flag: None,
    safe_flags: &["-sT", "-Pn", "-n", "--max-rate"],
    denied_flags: &["-sS", "-A", "--script", "-p-", "-iL", "-oN", "-oX", "-oG"],
    severity_levels: None,
    supports_deep: false,
    requires_config: false,
    supports_config: false,
    config_label: None,
    supports_wordlist: false,
    supports_output: false,
};

const FFUF_POLICY: BridgePolicy = BridgePolicy {
    target: BridgeTarget::FfufUrl,
    probe: ProbeClass::Active,
    rps_flag: Some("-rate"),
    rps_duration_flag: None,
    safe_flags: &["-w", "-rate", "-t", "-of", "json", "-o"],
    denied_flags: &["-recursion", "-H", "-X", "-d", "-cmd"],
    severity_levels: None,
    supports_deep: false,
    requires_config: false,
    supports_config: false,
    config_label: None,
    supports_wordlist: true,
    supports_output: true,
};

const SUBFINDER_POLICY: BridgePolicy = BridgePolicy {
    target: BridgeTarget::SubfinderDomain,
    probe: ProbeClass::Passive,
    rps_flag: Some("-rate-limit"),
    rps_duration_flag: None,
    safe_flags: &["-silent", "-rate-limit", "-timeout"],
    denied_flags: &["-config", "-sources", "-all-sources", "-o", "-json"],
    severity_levels: None,
    supports_deep: false,
    requires_config: false,
    supports_config: false,
    config_label: None,
    supports_wordlist: false,
    supports_output: false,
};

const HTTPX_POLICY: BridgePolicy = BridgePolicy {
    target: BridgeTarget::ScopeUrl,
    probe: ProbeClass::Passive,
    rps_flag: Some("-rate-limit"),
    rps_duration_flag: None,
    safe_flags: &["-silent", "-json", "-no-color", "-rate-limit", "-timeout"],
    denied_flags: &["-t", "-config", "-proxy", "-o", "-x", "-method", "-X"],
    severity_levels: None,
    supports_deep: false,
    requires_config: false,
    supports_config: false,
    config_label: None,
    supports_wordlist: false,
    supports_output: false,
};

const SEMGREP_POLICY: BridgePolicy = BridgePolicy {
    target: BridgeTarget::LocalPath,
    probe: ProbeClass::Passive,
    rps_flag: None,
    rps_duration_flag: None,
    safe_flags: &[
        "scan",
        "--quiet",
        "--sarif",
        "--metrics=off",
        "--disable-version-check",
    ],
    denied_flags: LOCAL_DENIED_FLAGS,
    severity_levels: None,
    supports_deep: false,
    requires_config: true,
    supports_config: true,
    config_label: Some("semgrep config"),
    supports_wordlist: false,
    supports_output: false,
};

const TRIVY_POLICY: BridgePolicy = BridgePolicy {
    target: BridgeTarget::LocalPath,
    probe: ProbeClass::Passive,
    rps_flag: None,
    rps_duration_flag: None,
    safe_flags: &[
        "fs",
        "--offline-scan",
        "--skip-db-update",
        "--skip-check-update",
        "--skip-java-db-update",
        "--config",
        "--no-progress",
        "--quiet",
        "--format",
    ],
    denied_flags: LOCAL_DENIED_FLAGS,
    severity_levels: Some(&["low", "medium", "high", "critical", "unknown"]),
    supports_deep: false,
    requires_config: false,
    supports_config: true,
    config_label: Some("trivy config"),
    supports_wordlist: false,
    supports_output: false,
};

const GITLEAKS_POLICY: BridgePolicy = BridgePolicy {
    target: BridgeTarget::LocalPath,
    probe: ProbeClass::Passive,
    rps_flag: None,
    rps_duration_flag: None,
    safe_flags: &[
        "dir",
        "--report-format",
        "sarif",
        "--report-path",
        "-",
        "--no-banner",
        "--no-color",
        "--redact",
    ],
    denied_flags: LOCAL_DENIED_FLAGS,
    severity_levels: None,
    supports_deep: false,
    requires_config: false,
    supports_config: true,
    config_label: Some("gitleaks config"),
    supports_wordlist: false,
    supports_output: false,
};

/// Typed options for building an external tool plan.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExternalOptions {
    /// Opt into deep probes where the tool supports them (`nuclei`).
    pub deep: bool,
    /// Optional severity filter (`nuclei`, `trivy`).
    pub severity: Option<String>,
    /// Wordlist path for `ffuf` (must be inside the workspace root).
    pub wordlist: Option<PathBuf>,
    /// Output file path for `ffuf` (must be inside the workspace root).
    pub output: Option<PathBuf>,
    /// Local rule/config file (must be inside the workspace root).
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
                Self::ToolUnavailable { tool, .. } => Some(tool.clone()),
                _ => None,
            },
            "binary": match self {
                Self::ToolUnavailable { binary, .. } => Some(binary.clone()),
                _ => None,
            },
        })
    }
}

fn nuclei_rate_args(clamped_rps: f64) -> (String, Option<String>) {
    if !clamped_rps.is_finite() || clamped_rps <= 0.0 {
        return ("1".to_string(), Some("1s".to_string()));
    }
    if clamped_rps >= 1.0 {
        (format!("{}", (clamped_rps.floor() as u64).max(1)), None)
    } else {
        let seconds = ((1.0 / clamped_rps) - 1e-9).ceil().max(1.0) as u64;
        ("1".to_string(), Some(format!("{seconds}s")))
    }
}

fn parse_duration_seconds(raw: &str) -> Option<f64> {
    let seconds = raw.trim().strip_suffix('s')?.parse::<f64>().ok()?;
    if seconds.is_finite() && seconds > 0.0 {
        Some(seconds)
    } else {
        None
    }
}

fn floor_rps(rps: f64) -> String {
    format!("{}", (rps.floor() as u64).max(1))
}

fn timeout_seconds(scope: &Scope) -> String {
    format!("{}", scope.timeout_ms.div_ceil(1000).max(1))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TrivyDbFiles {
    db: PathBuf,
    metadata: PathBuf,
}

fn trivy_cache_candidates() -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(raw) = std::env::var_os("TRIVY_CACHE_DIR") {
        let path = PathBuf::from(raw);
        if !path.as_os_str().is_empty() {
            candidates.push(path);
        }
    }
    if let Some(raw) = std::env::var_os("XDG_CACHE_HOME") {
        let path = PathBuf::from(raw);
        if !path.as_os_str().is_empty() {
            candidates.push(path.join("trivy"));
        }
    }
    if let Some(raw) = std::env::var_os("HOME") {
        let home = PathBuf::from(raw);
        if !home.as_os_str().is_empty() {
            candidates.push(home.join(".cache").join("trivy"));
            #[cfg(target_os = "macos")]
            candidates.push(home.join("Library").join("Caches").join("trivy"));
        }
    }
    if let Some(raw) = std::env::var_os("LOCALAPPDATA") {
        let path = PathBuf::from(raw);
        if !path.as_os_str().is_empty() {
            candidates.push(path.join("trivy"));
        }
    }
    if let Some(raw) = std::env::var_os("USERPROFILE") {
        let home = PathBuf::from(raw);
        if !home.as_os_str().is_empty() {
            candidates.push(home.join(".cache").join("trivy"));
            candidates.push(home.join("AppData").join("Local").join("trivy"));
        }
    }
    candidates
}

fn validate_trivy_db_cache(cache_dir: &Path) -> Option<TrivyDbFiles> {
    let db_dir = cache_dir.join("db");
    let db = db_dir.join("trivy.db");
    let metadata = db_dir.join("metadata.json");
    let db_meta = std::fs::metadata(&db).ok()?;
    if !db_meta.is_file() || db_meta.len() == 0 {
        return None;
    }
    let metadata_meta = std::fs::metadata(&metadata).ok()?;
    if !metadata_meta.is_file() || metadata_meta.len() == 0 || metadata_meta.len() > 64 * 1024 {
        return None;
    }
    let content = std::fs::read(&metadata).ok()?;
    let value: serde_json::Value = serde_json::from_slice(&content).ok()?;
    let version = value
        .get("Version")
        .or_else(|| value.get("version"))?
        .as_u64()?;
    if version == 0 {
        return None;
    }
    for field in ["NextUpdate", "UpdatedAt", "DownloadedAt"] {
        if value.get(field).is_some_and(|field| !field.is_string()) {
            return None;
        }
    }
    Some(TrivyDbFiles { db, metadata })
}

fn find_trivy_db() -> Option<TrivyDbFiles> {
    trivy_cache_candidates()
        .iter()
        .find_map(|cache| validate_trivy_db_cache(cache))
}

fn sandbox_trivy_cache_dirs(root: &Path) -> Vec<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        vec![root.join("Library").join("Caches").join("trivy")]
    }
    #[cfg(not(target_os = "macos"))]
    {
        vec![root.join("cache").join("trivy")]
    }
}

fn copy_trivy_db_into_sandbox(root: &Path, source: &TrivyDbFiles) -> Result<(), String> {
    for cache_dir in sandbox_trivy_cache_dirs(root) {
        let db_dir = cache_dir.join("db");
        std::fs::create_dir_all(&db_dir)
            .map_err(|error| format!("cannot prepare offline Trivy cache: {error}"))?;
        std::fs::copy(&source.db, db_dir.join("trivy.db"))
            .map_err(|error| format!("cannot stage offline Trivy database: {error}"))?;
        std::fs::copy(&source.metadata, db_dir.join("metadata.json"))
            .map_err(|error| format!("cannot stage offline Trivy metadata: {error}"))?;
    }
    Ok(())
}

fn stage_trivy_db(root: &Path) -> Result<(), String> {
    let Some(source) = find_trivy_db() else {
        return Ok(());
    };
    copy_trivy_db_into_sandbox(root, &source)
}

fn nuclei_config_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(raw) = std::env::var_os("NUCLEI_CONFIG_DIR") {
        let path = PathBuf::from(raw);
        if !path.as_os_str().is_empty() {
            dirs.push(path);
        }
    }
    if let Some(raw) = std::env::var_os("XDG_CONFIG_HOME") {
        let path = PathBuf::from(raw);
        if !path.as_os_str().is_empty() {
            dirs.push(path.join("nuclei"));
        }
    }
    if let Some(raw) = std::env::var_os("HOME") {
        let home = PathBuf::from(raw);
        if !home.as_os_str().is_empty() {
            dirs.push(home.join(".config").join("nuclei"));
            #[cfg(target_os = "macos")]
            dirs.push(
                home.join("Library")
                    .join("Application Support")
                    .join("nuclei"),
            );
        }
    }
    if let Some(raw) = std::env::var_os("APPDATA") {
        let path = PathBuf::from(raw);
        if !path.as_os_str().is_empty() {
            dirs.push(path.join("nuclei"));
        }
    }
    dirs
}

fn templates_from_nuclei_config(config_dir: &Path) -> Option<PathBuf> {
    let raw = std::fs::read(config_dir.join(".templates-config.json")).ok()?;
    let value: serde_json::Value = serde_json::from_slice(&raw).ok()?;
    let candidate = value
        .get("nuclei-templates-directory")
        .and_then(serde_json::Value::as_str)
        .filter(|candidate| !candidate.is_empty())?;
    let path = PathBuf::from(candidate);
    if path.is_absolute() {
        Some(path)
    } else {
        Some(config_dir.join(path))
    }
}

fn contains_nuclei_template(root: &Path) -> bool {
    let mut stack = vec![root.to_path_buf()];
    let mut inspected = 0usize;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            inspected += 1;
            if inspected > 16_384 {
                return false;
            }
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            let path = entry.path();
            if file_type.is_dir() {
                stack.push(path);
            } else if file_type.is_file() {
                let extension = path
                    .extension()
                    .and_then(|value| value.to_str())
                    .map(str::to_ascii_lowercase);
                if matches!(extension.as_deref(), Some("yaml" | "yml")) {
                    return true;
                }
            }
        }
    }
    false
}

fn validate_nuclei_templates_dir(candidate: &Path) -> Option<PathBuf> {
    let canonical = std::fs::canonicalize(candidate).ok()?;
    if !canonical.is_dir() || !contains_nuclei_template(&canonical) {
        return None;
    }
    Some(canonical)
}

fn resolve_nuclei_templates_dir() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(raw) = std::env::var_os("NUCLEI_TEMPLATES_DIR") {
        let path = PathBuf::from(raw);
        if !path.as_os_str().is_empty() {
            candidates.push(path);
        }
    }
    for config_dir in nuclei_config_dirs() {
        if let Some(path) = templates_from_nuclei_config(&config_dir) {
            candidates.push(path);
        }
    }
    for key in ["HOME", "USERPROFILE"] {
        if let Some(raw) = std::env::var_os(key) {
            let home = PathBuf::from(raw);
            if !home.as_os_str().is_empty() {
                candidates.push(home.join("nuclei-templates"));
            }
        }
    }
    candidates
        .iter()
        .find_map(|candidate| validate_nuclei_templates_dir(candidate))
}

fn stage_nuclei_templates(root: &Path, templates: Option<&Path>) -> Result<(), String> {
    let Some(source) = templates else {
        return Ok(());
    };
    #[cfg(target_os = "macos")]
    let config_dirs = vec![
        root.join("config").join("nuclei"),
        root.join("Library")
            .join("Application Support")
            .join("nuclei"),
    ];
    #[cfg(not(target_os = "macos"))]
    let config_dirs = vec![root.join("config").join("nuclei")];
    let config = serde_json::json!({
        "nuclei-templates-directory": source.display().to_string(),
    });
    let config_bytes = serde_json::to_vec(&config)
        .map_err(|error| format!("cannot encode Nuclei templates config: {error}"))?;
    for dir in config_dirs {
        std::fs::create_dir_all(&dir)
            .map_err(|error| format!("cannot prepare Nuclei config directory: {error}"))?;
        std::fs::write(dir.join(".templates-config.json"), &config_bytes)
            .map_err(|error| format!("cannot stage Nuclei templates config: {error}"))?;
    }
    let link = root.join("nuclei-templates");
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(source, &link)
            .map_err(|error| format!("cannot stage Nuclei templates: {error}"))?;
    }
    #[cfg(windows)]
    {
        if std::os::windows::fs::symlink_dir(source, &link).is_err() {
            // The templates config file remains available when symlink
            // creation is not permitted on this host.
        }
    }
    Ok(())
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

fn confine_local_target(
    root: &Path,
    candidate: &str,
    tool: &str,
) -> Result<PathBuf, ExternalError> {
    let path = Path::new(candidate);
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        root.join(path)
    };
    let resolved = std::fs::canonicalize(&joined)
        .map_err(|error| ExternalError::Options(format!("{tool} target `{candidate}`: {error}")))?;
    if !resolved.starts_with(root) {
        return Err(ExternalError::Options(format!(
            "{tool} target `{}` must stay inside workspace root `{}`",
            resolved.display(),
            root.display()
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

fn authorize_subfinder_domain(
    scope: &Scope,
    raw: &str,
) -> Result<(String, String, f64), ExternalError> {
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
            return Ok((
                domain,
                target.name.clone(),
                target.effective_rps(scope.max_rps),
            ));
        }
    }
    Err(ScopeError::HostNotAllowed(domain).into())
}

fn validate_severity(raw: &str, tool: &str, allowed: &[&str]) -> Result<String, ExternalError> {
    let mut levels = Vec::new();
    for part in raw.split(',') {
        let level = part.trim().to_ascii_lowercase();
        if allowed.contains(&level.as_str()) {
            levels.push(level);
        } else {
            return Err(ExternalError::Options(format!(
                "invalid {tool} severity `{part}` (expected {})",
                allowed.join(",")
            )));
        }
    }
    if levels.is_empty() {
        return Err(ExternalError::Options(format!(
            "{tool} severity filter must not be empty"
        )));
    }
    Ok(levels.join(","))
}

fn has_flag(argv: &[String], flag: &str) -> bool {
    let prefix = format!("{flag}=");
    argv.iter()
        .any(|arg| arg == flag || arg.starts_with(&prefix))
}

fn validate_options(
    tool: &str,
    policy: &BridgePolicy,
    options: &ExternalOptions,
) -> Result<(), ExternalError> {
    if options.deep && !policy.supports_deep {
        return Err(ExternalError::Options(format!(
            "{tool} does not support --deep (destructive or payload-carrying options are not allowed)"
        )));
    }
    if options.severity.is_some() && policy.severity_levels.is_none() {
        return Err(ExternalError::Options(format!(
            "{tool} does not accept --severity"
        )));
    }
    if options.config.is_some() && !policy.supports_config {
        return Err(ExternalError::Options(format!(
            "{tool} does not accept custom templates or configs; use the built-in safe defaults"
        )));
    }
    if options.wordlist.is_some() && !policy.supports_wordlist {
        return Err(ExternalError::Options(format!(
            "{tool} does not accept --wordlist"
        )));
    }
    if options.output.is_some() && !policy.supports_output {
        return Err(ExternalError::Options(format!(
            "{tool} does not accept --output; reports stay on stdout"
        )));
    }
    Ok(())
}

fn validate_bridge_argv(
    tool: &str,
    policy: &BridgePolicy,
    plan: &ExternalPlan,
) -> Result<(), ExternalError> {
    for flag in policy.denied_flags {
        if has_flag(&plan.argv, flag) {
            return Err(ExternalError::Options(format!(
                "{tool} rejects unsafe flag `{flag}`"
            )));
        }
    }
    for flag in policy.safe_flags {
        if !has_flag(&plan.argv, flag) {
            return Err(ExternalError::Options(format!(
                "{tool} plan is missing required safety flag `{flag}`"
            )));
        }
    }
    if let Some(rps_flag) = policy.rps_flag {
        let index = plan
            .argv
            .iter()
            .position(|arg| arg == rps_flag)
            .ok_or_else(|| {
                ExternalError::Options(format!("{tool} plan is missing RPS flag `{rps_flag}`"))
            })?;
        let raw = plan.argv.get(index + 1).ok_or_else(|| {
            ExternalError::Options(format!("{tool} plan is missing value for `{rps_flag}`"))
        })?;
        let rps: f64 = raw.parse().map_err(|_| {
            ExternalError::Options(format!("{tool} RPS value `{raw}` is not numeric"))
        })?;
        let duration_seconds = if let Some(duration_flag) = policy.rps_duration_flag {
            if let Some(duration_index) = plan.argv.iter().position(|arg| arg == duration_flag) {
                let raw_duration = plan.argv.get(duration_index + 1).ok_or_else(|| {
                    ExternalError::Options(format!(
                        "{tool} plan is missing value for `{duration_flag}`"
                    ))
                })?;
                Some(parse_duration_seconds(raw_duration).ok_or_else(|| {
                    ExternalError::Options(format!(
                        "{tool} rate duration `{raw_duration}` is invalid"
                    ))
                })?)
            } else {
                None
            }
        } else {
            None
        };
        let effective_rps = duration_seconds.map_or(rps, |seconds| rps / seconds);
        if !rps.is_finite()
            || rps <= 0.0
            || effective_rps < MIN_RPS - 1e-12
            || effective_rps > plan.max_rps() + 1e-9
        {
            return Err(ExternalError::Options(format!(
                "{tool} RPS value `{raw}` exceeds the authorized rate {}",
                plan.max_rps()
            )));
        }
    }
    Ok(())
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

fn local_config_path(
    root: &Path,
    policy: &BridgePolicy,
    options: &ExternalOptions,
    tool: &str,
) -> Result<Option<PathBuf>, ExternalError> {
    let label = policy.config_label.unwrap_or("config");
    if policy.requires_config && options.config.is_none() {
        return Err(ExternalError::Options(format!(
            "{tool} requires a local --config rule file inside the workspace root (registry configs such as auto are not allowed)"
        )));
    }
    let Some(config) = &options.config else {
        return Ok(None);
    };
    let raw = config.to_string_lossy();
    if raw == "auto" || raw.starts_with("p/") || raw.starts_with("r/") || raw.contains("://") {
        return Err(ExternalError::Options(format!(
            "{tool} {label} must be a local file inside the workspace root (registry configs such as auto are not allowed)"
        )));
    }
    let config_path = if config.is_absolute() {
        config.to_path_buf()
    } else {
        root.join(config)
    };
    confine_existing(root, &config_path, label).map(Some)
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
    let policy = tool.policy();
    let tool_name = tool.as_str();
    validate_options(tool_name, policy, options)?;
    let target = target
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            ExternalError::Options(format!("{tool_name} requires an explicit --target"))
        })?;

    let mut plan = ExternalPlan {
        tool: tool_name.to_string(),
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

    match policy.target {
        BridgeTarget::ScopeUrl => {
            let class = if options.deep {
                ProbeClass::Deep
            } else {
                policy.probe
            };
            let decision = scope.authorize(target, "GET", class)?;
            let timeout = timeout_seconds(scope);
            plan.target_name = Some(decision.target.clone());
            plan.max_rps_bits = decision.max_rps_bits;
            plan.budget_units = 1;
            match tool {
                ExternalTool::Nuclei => {
                    let severity = match &options.severity {
                        Some(raw) => validate_severity(
                            raw,
                            tool_name,
                            policy.severity_levels.expect("nuclei severities"),
                        )?,
                        None => "info,low,medium,high,critical".to_string(),
                    };
                    let (rate_limit, rate_duration) = nuclei_rate_args(decision.clamped_rps());
                    let mut argv = vec![
                        "-u".to_string(),
                        decision.url.clone(),
                        "-jsonl".to_string(),
                        "-silent".to_string(),
                        "-no-interactsh".to_string(),
                        "-ni".to_string(),
                        "--disable-update-check".to_string(),
                        "-exclude-tags".to_string(),
                        "intrusive,exploit,fuzz,dos,destructive".to_string(),
                        "-rl".to_string(),
                        rate_limit,
                        "-timeout".to_string(),
                        timeout,
                        "-severity".to_string(),
                        severity,
                    ];
                    if let Some(duration) = rate_duration {
                        argv.extend(["-rld".to_string(), duration]);
                    }
                    plan.argv = argv;
                }
                ExternalTool::Httpx => {
                    plan.argv = vec![
                        "-u".to_string(),
                        decision.url.clone(),
                        "-silent".to_string(),
                        "-json".to_string(),
                        "-no-color".to_string(),
                        "-timeout".to_string(),
                        timeout,
                        "-rate-limit".to_string(),
                        floor_rps(decision.max_rps()),
                    ];
                }
                ExternalTool::Nmap => {
                    let ips: Vec<String> =
                        decision.resolved.iter().map(ToString::to_string).collect();
                    let mut argv = vec![
                        "-sT".to_string(),
                        "-Pn".to_string(),
                        "-n".to_string(),
                        "-p".to_string(),
                        decision.port.to_string(),
                        "--max-rate".to_string(),
                        floor_rps(decision.max_rps()),
                        "--host-timeout".to_string(),
                        format!("{timeout}s"),
                    ];
                    argv.extend(ips);
                    plan.argv = argv;
                }
                _ => unreachable!("policy target ScopeUrl only covers nuclei, httpx and nmap"),
            }
        }
        BridgeTarget::FfufUrl => {
            let base_prefix = validate_ffuf_target(target)?;
            let validation_url = format!("{base_prefix}fsecurityfuzz");
            let decision = scope.authorize(&validation_url, "GET", policy.probe)?;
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
        BridgeTarget::SubfinderDomain => {
            let (domain, target_name, target_rps) = authorize_subfinder_domain(scope, target)?;
            plan.argv = vec![
                "-d".to_string(),
                domain,
                "-silent".to_string(),
                "-timeout".to_string(),
                timeout_seconds(scope),
                "-rate-limit".to_string(),
                floor_rps(target_rps),
            ];
            plan.target_name = Some(target_name);
            plan.max_rps_bits = target_rps.to_bits();
            plan.budget_units = 1;
        }
        BridgeTarget::LocalPath => {
            let root = options.workspace_root.as_deref().ok_or_else(|| {
                ExternalError::Options(format!(
                    "{tool_name} requires options.workspace_root to confine paths"
                ))
            })?;
            let root_canonical = canonical_workspace(root)?;
            let target_resolved = confine_local_target(&root_canonical, target, tool_name)?;
            let config_resolved = local_config_path(&root_canonical, policy, options, tool_name)?;
            let timeout = timeout_seconds(scope);
            match tool {
                ExternalTool::Semgrep => {
                    let config = config_resolved.expect("semgrep requires a local config");
                    plan.argv = vec![
                        "scan".to_string(),
                        "--quiet".to_string(),
                        "--sarif".to_string(),
                        "--metrics=off".to_string(),
                        "--disable-version-check".to_string(),
                        "--config".to_string(),
                        config.display().to_string(),
                        target_resolved.display().to_string(),
                    ];
                }
                ExternalTool::Trivy => {
                    plan.argv = vec![
                        "fs".to_string(),
                        target_resolved.display().to_string(),
                        "--scanners".to_string(),
                        "vuln,secret,misconfig".to_string(),
                        "--format".to_string(),
                        "sarif".to_string(),
                        "--quiet".to_string(),
                        "--offline-scan".to_string(),
                        "--skip-db-update".to_string(),
                        "--skip-check-update".to_string(),
                        "--skip-java-db-update".to_string(),
                        "--no-progress".to_string(),
                        "--timeout".to_string(),
                        format!("{timeout}s"),
                    ];
                    if let Some(raw) = &options.severity {
                        let severity = validate_severity(
                            raw,
                            tool_name,
                            policy.severity_levels.expect("trivy severities"),
                        )?
                        .to_ascii_uppercase();
                        plan.argv.extend(["--severity".to_string(), severity]);
                    }
                    let config_value = config_resolved
                        .map(|config| config.display().to_string())
                        .unwrap_or_default();
                    plan.argv.extend(["--config".to_string(), config_value]);
                }
                ExternalTool::Gitleaks => {
                    plan.argv = vec![
                        "dir".to_string(),
                        target_resolved.display().to_string(),
                        "--report-format".to_string(),
                        "sarif".to_string(),
                        "--report-path".to_string(),
                        "-".to_string(),
                        "--no-banner".to_string(),
                        "--no-color".to_string(),
                        "--redact".to_string(),
                        "--timeout".to_string(),
                        timeout,
                    ];
                    if let Some(config) = config_resolved {
                        plan.argv
                            .extend(["--config".to_string(), config.display().to_string()]);
                    }
                }
                _ => {
                    unreachable!("policy target LocalPath only covers semgrep, trivy and gitleaks")
                }
            }
            plan.network = false;
        }
    }
    validate_bridge_argv(tool_name, policy, &plan)?;
    Ok(plan)
}

fn validate_executable(binary: &Path) -> Result<(), ExternalError> {
    let name = binary
        .file_stem()
        .map(|stem| stem.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if FORBIDDEN_EXECUTABLES.contains(&name.as_str()) {
        return Err(ExternalError::Options(format!(
            "executable `{name}` is forbidden for tool bridges (no shells, containers or GUI launchers)"
        )));
    }
    Ok(())
}

/// Execute an external security CLI according to a scope-validated plan.
///
/// The caller may provide `binary_override` for deterministic tests; in normal
/// use `None` resolves the bare binary from `PATH`. Scope validation always
/// runs before binary discovery, budgeting or spawning. Output is bounded,
/// inherited credentials are cleared, and the child runs in an ephemeral
/// sandbox killed after a wall-clock timeout derived from `scope.timeout_ms`.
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
    let path_var = std::env::var_os("PATH");
    run_external_with_path(
        scope,
        limiter,
        tool,
        target,
        options,
        binary_override,
        path_var.as_deref(),
    )
}

/// Execute an external CLI using an explicit `PATH` value for binary lookup.
///
/// `None` for `path_override` means no binary can be discovered via `PATH`,
/// which makes missing-binary behavior deterministic in tests.
///
/// # Errors
///
/// Returns [`ExternalError`] for the same conditions as [`run_external`].
pub fn run_external_with_path(
    scope: &Scope,
    limiter: &RateLimiter,
    tool: ExternalTool,
    target: Option<&str>,
    options: &ExternalOptions,
    binary_override: Option<&Path>,
    path_override: Option<&OsStr>,
) -> Result<ExternalRun, ExternalError> {
    let plan = plan_external(tool, scope, target, options)?;
    let binary = match binary_override {
        Some(path) => {
            validate_executable(path)?;
            path.to_path_buf()
        }
        None => find_binary_in_path(&plan.binary, path_override.unwrap_or_default()).ok_or_else(
            || ExternalError::ToolUnavailable {
                tool: plan.tool.clone(),
                binary: plan.binary.clone(),
                hint: format!(
                    "install {} and re-run; no output was fabricated",
                    plan.binary
                ),
            },
        )?,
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
    let nuclei_templates = if tool == ExternalTool::Nuclei {
        resolve_nuclei_templates_dir()
    } else {
        None
    };
    let nuclei_templates_env = nuclei_templates
        .as_ref()
        .map(|path| path.to_string_lossy().into_owned());
    let mut extra_env: Vec<(&str, &str)> = vec![("SEMGREP_SEND_METRICS", "off")];
    if let Some(path) = nuclei_templates_env.as_deref() {
        extra_env.push(("NUCLEI_TEMPLATES_DIR", path));
    }
    let output = run_sandboxed_prepared(
        &binary,
        &plan.argv,
        options.workspace_root.as_deref(),
        &extra_env,
        timeout,
        MAX_TOOL_OUTPUT_BYTES,
        |root| {
            if tool == ExternalTool::Trivy {
                stage_trivy_db(root)?;
            }
            if tool == ExternalTool::Nuclei {
                stage_nuclei_templates(root, nuclei_templates.as_deref())?;
            }
            Ok(())
        },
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
        stdout: redact_sensitive_text(&output.stdout),
        stderr: redact_sensitive_text(&output.stderr),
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

    fn local_workspace() -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).expect("src");
        std::fs::write(root.join("src/app.py"), "print('hi')\n").expect("app");
        std::fs::write(root.join("rules.yml"), "rules: []\n").expect("rules");
        std::fs::write(root.join("trivy.yaml"), "severity: LOW\n").expect("trivy config");
        std::fs::write(root.join(".gitleaks.toml"), "title = 'test'\n").expect("gitleaks config");
        dir
    }

    fn local_options(root: &Path, config: &str) -> ExternalOptions {
        ExternalOptions {
            workspace_root: Some(root.to_path_buf()),
            config: Some(PathBuf::from(config)),
            ..ExternalOptions::default()
        }
    }

    #[test]
    fn registry_parses_all_bridges_and_rejects_unknown() {
        assert_eq!(ExternalTool::ALL.len(), 8);
        for tool in ExternalTool::ALL {
            assert_eq!(ExternalTool::parse(tool.as_str()).expect("parse"), *tool);
            assert_eq!(tool.binary(), tool.as_str());
            assert_eq!(tool.policy().target.is_network(), tool.is_network_tool());
        }
        let error = ExternalTool::parse("powershell").expect_err("unknown");
        assert_eq!(error.code(), "invalid_tool_options");
        let message = error.to_string();
        for tool in ["semgrep", "nuclei", "trivy", "gitleaks"] {
            assert!(message.contains(tool), "{message}");
        }
        assert!(!ExternalTool::Semgrep.is_network_tool());
        assert!(!ExternalTool::Trivy.is_network_tool());
        assert!(!ExternalTool::Gitleaks.is_network_tool());
        assert!(ExternalTool::Nuclei.is_network_tool());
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
    fn all_four_bridges_require_external_tool_gate() {
        let no_tools = Scope::parse(&ACTIVE_SCOPE.replace(
            "allow_external_tools = true",
            "allow_external_tools = false",
        ))
        .expect("scope");
        let passive =
            Scope::parse(&ACTIVE_SCOPE.replace("mode = \"active\"", "mode = \"passive\""))
                .expect("scope");
        let workspace = local_workspace();
        let local_target = workspace.path().join("src");
        for (tool, target, options) in [
            (
                ExternalTool::Semgrep,
                local_target.display().to_string(),
                local_options(workspace.path(), "rules.yml"),
            ),
            (
                ExternalTool::Trivy,
                local_target.display().to_string(),
                ExternalOptions {
                    workspace_root: Some(workspace.path().to_path_buf()),
                    ..ExternalOptions::default()
                },
            ),
            (
                ExternalTool::Gitleaks,
                local_target.display().to_string(),
                ExternalOptions {
                    workspace_root: Some(workspace.path().to_path_buf()),
                    ..ExternalOptions::default()
                },
            ),
            (
                ExternalTool::Nuclei,
                "http://127.0.0.1:8080/".to_string(),
                ExternalOptions::default(),
            ),
        ] {
            for denied_scope in [&no_tools, &passive] {
                let denied = plan_external(tool, denied_scope, Some(&target), &options)
                    .expect_err("external gate");
                assert_eq!(
                    denied.code(),
                    "external_tools_not_allowed",
                    "{}",
                    tool.as_str()
                );
            }
        }
    }

    #[test]
    fn nuclei_plan_is_typed_rate_limited_and_non_destructive() {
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
        assert!(
            plan.argv
                .windows(2)
                .any(|pair| pair == ["-exclude-tags", "intrusive,exploit,fuzz,dos,destructive"])
        );
        for safe in [
            "-ni",
            "-no-interactsh",
            "--disable-update-check",
            "-jsonl",
            "-silent",
        ] {
            assert!(plan.argv.iter().any(|arg| arg == safe), "missing {safe}");
        }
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
    fn nuclei_rps_follows_per_target_decision_and_clamps_downward() {
        let targeted =
            Scope::parse(&ACTIVE_SCOPE.replace("max_rps = 5.0", "max_rps = 1.239")).expect("scope");
        let plan = plan_external(
            ExternalTool::Nuclei,
            &targeted,
            Some("http://127.0.0.1:8080/"),
            &ExternalOptions::default(),
        )
        .expect("plan");
        assert!(plan.argv.windows(2).any(|pair| pair == ["-rl", "1"]));
        assert!(!plan.argv.iter().any(|arg| arg == "-rld"));
        assert!((plan.max_rps() - 1.239).abs() < 1e-9);

        let per_target = Scope::parse(&ACTIVE_SCOPE.replace(
            "url_prefixes = [\"http://127.0.0.1:8080/\", \"http://127.0.0.1:8080/api/\"]",
            "url_prefixes = [\"http://127.0.0.1:8080/\", \"http://127.0.0.1:8080/api/\"]\nmax_rps = 1.25",
        ))
        .expect("scope");
        let plan = plan_external(
            ExternalTool::Nuclei,
            &per_target,
            Some("http://127.0.0.1:8080/api/"),
            &ExternalOptions::default(),
        )
        .expect("plan");
        assert!(plan.argv.windows(2).any(|pair| pair == ["-rl", "1"]));
        assert!((plan.max_rps() - 1.25).abs() < 1e-9);

        let tiny =
            Scope::parse(&ACTIVE_SCOPE.replace("max_rps = 5.0", "max_rps = 0.019")).expect("scope");
        let plan = plan_external(
            ExternalTool::Nuclei,
            &tiny,
            Some("http://127.0.0.1:8080/"),
            &ExternalOptions::default(),
        )
        .expect("plan");
        assert!(plan.argv.windows(2).any(|pair| pair == ["-rl", "1"]));
        assert!(plan.argv.windows(2).any(|pair| pair == ["-rld", "100s"]));
        let raw_rl = plan
            .argv
            .windows(2)
            .find_map(|pair| (pair[0] == "-rl").then_some(pair[1].as_str()))
            .expect("-rl value");
        assert!(
            raw_rl.parse::<u64>().is_ok(),
            "`{raw_rl}` is not an integer"
        );
        assert!(1.0 / 100.0 <= plan.max_rps() + 1e-12);

        let half =
            Scope::parse(&ACTIVE_SCOPE.replace("max_rps = 5.0", "max_rps = 0.5")).expect("scope");
        let plan = plan_external(
            ExternalTool::Nuclei,
            &half,
            Some("http://127.0.0.1:8080/"),
            &ExternalOptions::default(),
        )
        .expect("plan");
        assert!(plan.argv.windows(2).any(|pair| pair == ["-rl", "1"]));
        assert!(plan.argv.windows(2).any(|pair| pair == ["-rld", "2s"]));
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
max_rps = 2.0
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
                .any(|pair| pair == ["-rate-limit", "2"])
        );
        assert!((plan.max_rps() - 2.0).abs() < 1e-9);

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
        let dir = local_workspace();
        let root = dir.path();
        let options = local_options(root, "rules.yml");
        let plan =
            plan_external(ExternalTool::Semgrep, &scope(), Some("src"), &options).expect("plan");
        assert!(plan.argv.iter().any(|arg| arg == "--metrics=off"));
        assert!(plan.argv.iter().any(|arg| arg == "--sarif"));
        assert!(!plan.argv.iter().any(|arg| arg == "--autofix"));
        assert!(!plan.network);

        for config in [
            "auto",
            "p/ci",
            "r/python.lang.security",
            "https://example.com/r.yml",
        ] {
            let denied = plan_external(
                ExternalTool::Semgrep,
                &scope(),
                Some("src"),
                &ExternalOptions {
                    config: Some(PathBuf::from(config)),
                    ..options.clone()
                },
            )
            .expect_err(config);
            assert_eq!(denied.code(), "invalid_tool_options", "{config}");
        }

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
    fn trivy_and_gitleaks_plans_are_offline_non_destructive_and_confined() {
        let dir = local_workspace();
        let root = dir.path();
        let canonical_root = std::fs::canonicalize(root).expect("canonical workspace root");
        let base = ExternalOptions {
            workspace_root: Some(root.to_path_buf()),
            ..ExternalOptions::default()
        };
        let trivy =
            plan_external(ExternalTool::Trivy, &scope(), Some("src"), &base).expect("trivy plan");
        assert_eq!(trivy.binary, "trivy");
        assert!(!trivy.network);
        assert_eq!(
            trivy.argv,
            vec![
                "fs".to_string(),
                canonical_root.join("src").display().to_string(),
                "--scanners".to_string(),
                "vuln,secret,misconfig".to_string(),
                "--format".to_string(),
                "sarif".to_string(),
                "--quiet".to_string(),
                "--offline-scan".to_string(),
                "--skip-db-update".to_string(),
                "--skip-check-update".to_string(),
                "--skip-java-db-update".to_string(),
                "--no-progress".to_string(),
                "--timeout".to_string(),
                "3s".to_string(),
                "--config".to_string(),
                String::new(),
            ]
        );
        assert_eq!(
            trivy
                .argv
                .iter()
                .filter(|arg| arg.as_str() == "--config")
                .count(),
            1
        );
        let trivy_with_config = plan_external(
            ExternalTool::Trivy,
            &scope(),
            Some("src"),
            &local_options(root, "trivy.yaml"),
        )
        .expect("trivy config plan");
        assert!(trivy_with_config.argv.windows(2).any(|pair| pair
            == [
                "--config",
                &canonical_root.join("trivy.yaml").display().to_string()
            ]));
        assert_eq!(
            trivy_with_config
                .argv
                .iter()
                .filter(|arg| arg.as_str() == "--config")
                .count(),
            1
        );
        let trivy_severity = plan_external(
            ExternalTool::Trivy,
            &scope(),
            Some("src"),
            &ExternalOptions {
                severity: Some("low,high".to_string()),
                ..base.clone()
            },
        )
        .expect("trivy severity plan");
        assert!(
            trivy_severity
                .argv
                .windows(2)
                .any(|pair| pair == ["--severity", "LOW,HIGH"])
        );

        let gitleaks = plan_external(ExternalTool::Gitleaks, &scope(), Some("src"), &base)
            .expect("gitleaks plan");
        assert_eq!(gitleaks.binary, "gitleaks");
        assert!(!gitleaks.network);
        assert_eq!(
            gitleaks.argv,
            vec![
                "dir".to_string(),
                canonical_root.join("src").display().to_string(),
                "--report-format".to_string(),
                "sarif".to_string(),
                "--report-path".to_string(),
                "-".to_string(),
                "--no-banner".to_string(),
                "--no-color".to_string(),
                "--redact".to_string(),
                "--timeout".to_string(),
                "3".to_string(),
            ]
        );
        let gitleaks_with_config = plan_external(
            ExternalTool::Gitleaks,
            &scope(),
            Some("src"),
            &local_options(root, ".gitleaks.toml"),
        )
        .expect("gitleaks config plan");
        assert!(gitleaks_with_config.argv.windows(2).any(|pair| pair
            == [
                "--config",
                &canonical_root.join(".gitleaks.toml").display().to_string()
            ]));
    }

    #[test]
    fn destructive_options_and_workspace_config_escapes_are_denied() {
        let dir = local_workspace();
        let root = dir.path();
        let outside = tempfile::tempdir().expect("outside");
        let outside_config = outside.path().join("outside.yml");
        std::fs::write(&outside_config, "rules: []\n").expect("outside config");
        let base = ExternalOptions {
            workspace_root: Some(root.to_path_buf()),
            ..ExternalOptions::default()
        };
        for tool in [
            ExternalTool::Semgrep,
            ExternalTool::Trivy,
            ExternalTool::Gitleaks,
        ] {
            let deep = ExternalOptions {
                deep: true,
                ..base.clone()
            };
            let denied = plan_external(tool, &scope(), Some("src"), &deep).expect_err("deep");
            assert_eq!(denied.code(), "invalid_tool_options", "{}", tool.as_str());

            let escaping_config = ExternalOptions {
                config: Some(outside_config.clone()),
                ..base.clone()
            };
            let denied =
                plan_external(tool, &scope(), Some("src"), &escaping_config).expect_err("escape");
            assert_eq!(denied.code(), "invalid_tool_options", "{}", tool.as_str());

            let escaping_target = ExternalOptions {
                workspace_root: Some(root.to_path_buf()),
                ..base.clone()
            };
            let denied = plan_external(
                tool,
                &scope(),
                Some(&outside.path().display().to_string()),
                &escaping_target,
            )
            .expect_err("outside target");
            assert_eq!(denied.code(), "invalid_tool_options", "{}", tool.as_str());
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside_config, root.join("escape.yml")).expect("symlink");
            let symlink_config = local_options(root, "escape.yml");
            let denied = plan_external(
                ExternalTool::Semgrep,
                &scope(),
                Some("src"),
                &symlink_config,
            )
            .expect_err("symlink config");
            assert_eq!(denied.code(), "invalid_tool_options");
        }

        let nuclei_config = ExternalOptions {
            config: Some(PathBuf::from("rules.yml")),
            ..ExternalOptions::default()
        };
        let denied = plan_external(
            ExternalTool::Nuclei,
            &scope(),
            Some("http://127.0.0.1:8080/"),
            &nuclei_config,
        )
        .expect_err("nuclei config");
        assert_eq!(denied.code(), "invalid_tool_options");

        let trivy_severity = ExternalOptions {
            severity: Some("HIGH;rm -rf /".to_string()),
            ..base.clone()
        };
        let denied = plan_external(ExternalTool::Trivy, &scope(), Some("src"), &trivy_severity)
            .expect_err("severity injection");
        assert_eq!(denied.code(), "invalid_tool_options");

        let gitleaks_severity = ExternalOptions {
            severity: Some("high".to_string()),
            ..base
        };
        let denied = plan_external(
            ExternalTool::Gitleaks,
            &scope(),
            Some("src"),
            &gitleaks_severity,
        )
        .expect_err("gitleaks severity");
        assert_eq!(denied.code(), "invalid_tool_options");

        let forbidden = plan_external(
            ExternalTool::Nuclei,
            &scope(),
            Some("http://127.0.0.1:8080/"),
            &ExternalOptions::default(),
        )
        .expect("plan");
        assert!(
            !forbidden
                .argv
                .iter()
                .any(|arg| arg == "-t" || arg == "-fuzz")
        );
    }

    #[test]
    fn missing_binary_reports_honestly_for_all_bridges() {
        let dir = local_workspace();
        let root = dir.path();
        let tools = [
            (
                ExternalTool::Nuclei,
                Some("http://127.0.0.1:8080/"),
                ExternalOptions {
                    workspace_root: Some(root.to_path_buf()),
                    ..ExternalOptions::default()
                },
            ),
            (
                ExternalTool::Semgrep,
                Some("src"),
                local_options(root, "rules.yml"),
            ),
            (
                ExternalTool::Trivy,
                Some("src"),
                ExternalOptions {
                    workspace_root: Some(root.to_path_buf()),
                    ..ExternalOptions::default()
                },
            ),
            (
                ExternalTool::Gitleaks,
                Some("src"),
                ExternalOptions {
                    workspace_root: Some(root.to_path_buf()),
                    ..ExternalOptions::default()
                },
            ),
        ];
        let scope = scope();
        for (tool, target, options) in tools {
            let error = run_external_with_path(
                &scope,
                &scope.limiter(),
                tool,
                target,
                &options,
                None,
                Some(OsStr::new("")),
            )
            .expect_err("missing binary");
            assert_eq!(error.code(), "tool_unavailable", "{}", tool.as_str());
            let json = error.to_json();
            assert_eq!(json["code"], "tool_unavailable");
            assert_eq!(json["tool"], tool.as_str());
            assert_eq!(json["binary"], tool.binary());
        }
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

    #[cfg(unix)]
    #[test]
    fn stub_executables_capture_exact_argv_and_sandbox_env() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = local_workspace();
        let root = dir.path();
        let bin_dir = tempfile::tempdir().expect("bin dir");
        let script = bin_dir.path().join("capture");
        std::fs::write(
            &script,
            "#!/bin/sh\nprintf 'ARGV_START\\n'\nfor arg in \"$@\"; do printf '%s\\n' \"$arg\"; done\nprintf 'ARGV_END\\nHOME=%s\\nXDG_CONFIG_HOME=%s\\nXDG_CACHE_HOME=%s\\nTMPDIR=%s\\nNO_COLOR=%s\\nSEMGREP_SEND_METRICS=%s\\nCARGO_MANIFEST_DIR=%s\\nPWD=%s\\n' \"$HOME\" \"$XDG_CONFIG_HOME\" \"$XDG_CACHE_HOME\" \"$TMPDIR\" \"$NO_COLOR\" \"$SEMGREP_SEND_METRICS\" \"$CARGO_MANIFEST_DIR\" \"$PWD\"\n",
        )
        .expect("script");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let scope = scope();
        let cases = [
            (
                ExternalTool::Nuclei,
                Some("http://127.0.0.1:8080/"),
                ExternalOptions {
                    workspace_root: Some(root.to_path_buf()),
                    ..ExternalOptions::default()
                },
            ),
            (
                ExternalTool::Semgrep,
                Some("src"),
                local_options(root, "rules.yml"),
            ),
            (
                ExternalTool::Trivy,
                Some("src"),
                ExternalOptions {
                    workspace_root: Some(root.to_path_buf()),
                    ..ExternalOptions::default()
                },
            ),
            (
                ExternalTool::Gitleaks,
                Some("src"),
                ExternalOptions {
                    workspace_root: Some(root.to_path_buf()),
                    ..ExternalOptions::default()
                },
            ),
        ];
        for (tool, target, options) in cases {
            let run = run_external(
                &scope,
                &scope.limiter(),
                tool,
                target,
                &options,
                Some(&script),
            )
            .expect("stub run");
            assert_eq!(run.exit_code, Some(0), "{}", tool.as_str());
            let stdout = run.stdout;
            let start = stdout.find("ARGV_START\n").expect("argv start") + "ARGV_START\n".len();
            let end = stdout.find("ARGV_END\n").expect("argv end");
            let captured: Vec<&str> = stdout[start..end].lines().collect();
            let expected: Vec<&str> = run.argv.iter().map(String::as_str).collect();
            assert_eq!(captured, expected, "{} argv did not match", tool.as_str());
            let env: std::collections::HashMap<&str, &str> = stdout[end + "ARGV_END\n".len()..]
                .lines()
                .filter_map(|line| line.split_once('='))
                .collect();
            let home = env["HOME"];
            assert!(home.contains("fsecurity-bridge-"), "{home}");
            assert_eq!(env["XDG_CONFIG_HOME"], format!("{home}/config"));
            assert_eq!(env["XDG_CACHE_HOME"], format!("{home}/cache"));
            assert_eq!(env["TMPDIR"], format!("{home}/tmp"));
            assert_eq!(env["NO_COLOR"], "1");
            assert_eq!(env["SEMGREP_SEND_METRICS"], "off");
            assert_eq!(env["CARGO_MANIFEST_DIR"], "");
            assert_eq!(
                std::fs::canonicalize(env["PWD"]).expect("cwd"),
                std::fs::canonicalize(root).expect("workspace")
            );
            assert!(!Path::new(home).exists(), "sandbox was not cleaned up");
        }
    }

    #[test]
    fn forbidden_executables_are_rejected() {
        let scope = scope();
        for name in ["docker", "docker-desktop", "sh", "cmd.exe", "xdg-open"] {
            let error = run_external(
                &scope,
                &scope.limiter(),
                ExternalTool::Nuclei,
                Some("http://127.0.0.1:8080/"),
                &ExternalOptions::default(),
                Some(Path::new(name)),
            )
            .expect_err("forbidden executable");
            assert_eq!(error.code(), "invalid_tool_options", "{name}");
        }
    }

    #[test]
    fn trivy_offline_cache_is_validated_and_staged() {
        let source = tempfile::tempdir().expect("source");
        let cache = source.path().join("trivy");
        let db_dir = cache.join("db");
        std::fs::create_dir_all(&db_dir).expect("db dir");
        std::fs::write(db_dir.join("trivy.db"), b"offline-database").expect("db");
        std::fs::write(db_dir.join("metadata.json"), r#"{"Version":2}"#).expect("metadata");

        let files = validate_trivy_db_cache(&cache).expect("validated cache");
        let sandbox = tempfile::tempdir().expect("sandbox");
        copy_trivy_db_into_sandbox(sandbox.path(), &files).expect("stage cache");
        for cache_dir in sandbox_trivy_cache_dirs(sandbox.path()) {
            assert_eq!(
                std::fs::read(cache_dir.join("db").join("trivy.db")).expect("staged db"),
                b"offline-database"
            );
            assert_eq!(
                std::fs::read(cache_dir.join("db").join("metadata.json")).expect("staged metadata"),
                br#"{"Version":2}"#
            );
        }

        std::fs::write(db_dir.join("metadata.json"), r#"{"Version":0}"#).expect("zero version");
        assert!(validate_trivy_db_cache(&cache).is_none());
        std::fs::write(db_dir.join("metadata.json"), "not json").expect("bad json");
        assert!(validate_trivy_db_cache(&cache).is_none());
        std::fs::write(db_dir.join("trivy.db"), b"").expect("empty db");
        std::fs::write(db_dir.join("metadata.json"), r#"{"Version":2}"#).expect("metadata");
        assert!(validate_trivy_db_cache(&cache).is_none());
    }

    #[test]
    fn nuclei_templates_are_validated_and_staged() {
        let templates = tempfile::tempdir().expect("templates");
        std::fs::create_dir_all(templates.path().join("http")).expect("http dir");
        std::fs::write(
            templates.path().join("http").join("test.yaml"),
            "id: test
",
        )
        .expect("template");
        assert!(contains_nuclei_template(templates.path()));
        let validated = validate_nuclei_templates_dir(templates.path()).expect("validated");
        let sandbox = tempfile::tempdir().expect("sandbox");
        stage_nuclei_templates(sandbox.path(), Some(&validated)).expect("stage templates");

        let config_path = sandbox
            .path()
            .join("config")
            .join("nuclei")
            .join(".templates-config.json");
        let config: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&config_path).expect("config"))
                .expect("config json");
        assert_eq!(
            config["nuclei-templates-directory"],
            validated.display().to_string()
        );
        #[cfg(unix)]
        {
            let link = sandbox.path().join("nuclei-templates");
            let metadata = std::fs::symlink_metadata(&link).expect("link metadata");
            assert!(metadata.file_type().is_symlink());
            assert_eq!(std::fs::read_link(&link).expect("link target"), validated);
            assert!(
                std::fs::read_dir(&link)
                    .expect("staged templates")
                    .next()
                    .is_some()
            );
        }
        stage_nuclei_templates(sandbox.path(), None).expect("no templates");
    }

    #[cfg(unix)]
    #[test]
    fn external_run_redacts_secret_output() {
        use std::os::unix::fs::PermissionsExt as _;
        let workspace = local_workspace();
        let root = workspace.path();
        let bin_dir = tempfile::tempdir().expect("bin dir");
        let script = bin_dir.path().join("fake-semgrep");
        let aws = format!("AKIA{}", "IOSFODNN7EXAMPLE");
        let stripe = format!("sk_live_{}", "9".repeat(24));
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nprintf '%s\\n' 'match: {aws}' 'APP_SECRET=supersecretvalue123'\nprintf '%s\\n' 'stderr: token={stripe}' >&2\n"
            ),
        )
        .expect("script");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let run = run_external(
            &scope(),
            &scope().limiter(),
            ExternalTool::Semgrep,
            Some("src"),
            &local_options(root, "rules.yml"),
            Some(&script),
        )
        .expect("run");
        assert_eq!(run.exit_code, Some(0));
        assert!(!run.stdout.contains(&aws), "{}", run.stdout);
        assert!(
            !run.stdout.contains("supersecretvalue123"),
            "{}",
            run.stdout
        );
        assert!(run.stdout.contains("<redacted"), "{}", run.stdout);
        assert!(!run.stderr.contains(&stripe), "{}", run.stderr);
        assert!(run.stderr.contains("<redacted"), "{}", run.stderr);
    }
}
