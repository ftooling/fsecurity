// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Furkan Köykıran

//! Fail-closed Scope Guard for all active network operations.
//!
//! A [`Scope`] is parsed from a strict `scope.toml`. Every HTTP probe,
//! TLS handshake, or external security CLI invocation must first obtain a
//! [`ScopeDecision`] from [`Scope::authorize`]. The decision contains the
//! DNS-pinned resolved addresses so callers connect to exactly the addresses
//! that passed the policy checks, closing the DNS-rebinding gap.
//!
//! Failure policy is fail closed:
//!
//! - unknown keys, missing targets, unsupported schema versions and malformed
//!   prefixes are rejected at load time;
//! - metadata, link-local, and IPv4-mapped private addresses are always denied;
//! - loopback requires both `allow_loopback = true` and an explicit CIDR;
//! - private or otherwise non-public addresses require an explicit CIDR entry;
//! - active and deep probes require explicit mode flags;
//! - methods, paths, excluded paths, deny lists and time windows are checked
//!   before any socket is opened.

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::{Host, Url};

/// Supported `scope.toml` schema version.
pub const SCOPE_SCHEMA_VERSION: u32 = 1;
/// Maximum accepted `scope.toml` size in bytes.
pub const MAX_SCOPE_BYTES: u64 = 256 * 1024;
/// Maximum accepted rate limit in requests per second.
pub const MAX_RPS: f64 = 1000.0;
/// Minimum accepted rate limit in requests per second.
pub const MIN_RPS: f64 = 0.01;

/// Active/passive execution toggle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScopeMode {
    /// Only single passive requests (GET/HEAD and non-intrusive surface reads).
    Passive,
    /// Safe active checks are allowed (CORS reflection, exposure probes).
    Active,
}

impl ScopeMode {
    /// Whether active probes are enabled.
    #[must_use]
    pub fn is_active(self) -> bool {
        matches!(self, Self::Active)
    }

    /// Wire name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Passive => "passive",
            Self::Active => "active",
        }
    }
}

/// Classification of a probe's invasiveness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProbeClass {
    /// Single non-intrusive request.
    Passive,
    /// Safe active check, requires `mode = "active"`.
    Active,
    /// Payload-carrying check, requires `mode = "active"` and `allow_deep = true`.
    Deep,
}

/// Network location class of an IP address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpClass {
    /// Globally routable unicast address.
    Public,
    /// Loopback (`127.0.0.0/8`, `::1`).
    Loopback,
    /// RFC 1918, CGNAT or IPv6 ULA address.
    Private,
    /// Link-local (`169.254.0.0/16`, `fe80::/10`) including cloud IMDS.
    LinkLocal,
    /// Unspecified, multicast, broadcast, documentation, benchmark or reserved.
    OtherNonPublic,
}

/// Typed, machine-readable Scope Guard denial or parse error.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ScopeError {
    /// The scope file exceeds [`MAX_SCOPE_BYTES`].
    #[error("scope file exceeds {MAX_SCOPE_BYTES} bytes")]
    ScopeTooLarge,
    /// The scope file could not be read.
    #[error("cannot read scope file: {0}")]
    ScopeIo(String),
    /// The scope TOML is malformed or uses unknown keys.
    #[error("invalid scope: {0}")]
    InvalidScope(String),
    /// The scope uses an unsupported schema version.
    #[error("unsupported scope schema_version {0}")]
    UnsupportedSchemaVersion(u32),
    /// No scope is configured for the operation.
    #[error("no scope is configured")]
    ScopeNotConfigured,
    /// The URL is missing or cannot be parsed.
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
    /// Only `http` and `https` URLs are accepted.
    #[error("unsupported URL scheme `{0}`")]
    UnsupportedScheme(String),
    /// Credentials in a URL can smuggle a different authority.
    #[error("URL must not contain credentials")]
    CredentialsInUrl,
    /// The HTTP method token is invalid.
    #[error("invalid HTTP method `{0}`")]
    InvalidMethod(String),
    /// The method is not in the allowlist or is explicitly denied.
    #[error("method `{0}` is not allowed in scope")]
    MethodNotAllowed(String),
    /// No target rule matched the URL prefix and host.
    #[error("target `{0}` is not covered by any scope allowlist entry")]
    TargetNotAllowed(String),
    /// The host is not in any matching target's domain or CIDR allowlist.
    #[error("host `{0}` is not allowlisted")]
    HostNotAllowed(String),
    /// No target `url_prefixes` entry covers the URL.
    #[error("URL `{0}` is outside the allowlisted URL prefixes")]
    PrefixNotAllowed(String),
    /// The path is on the deny or excluded path list.
    #[error("path `{0}` is excluded from scope")]
    PathExcluded(String),
    /// The path contains encoded traversal or unsafe segments.
    #[error("path `{0}` contains traversal or unsafe segments")]
    PathTraversal(String),
    /// The host matches the domain denylist.
    #[error("host `{0}` is denied by scope policy")]
    DeniedDomain(String),
    /// A resolved address matches the CIDR denylist.
    #[error("address `{0}` is denied by scope policy")]
    DeniedAddress(String),
    /// A host or address is a known cloud metadata endpoint.
    #[error("metadata endpoint `{0}` is always blocked")]
    MetadataEndpoint(String),
    /// Link-local addresses (`169.254.0.0/16`, `fe80::/10`) are always blocked.
    #[error("link-local address `{0}` is always blocked")]
    LinkLocalBlocked(String),
    /// Loopback was blocked because `allow_loopback` is false or no CIDR allows it.
    #[error("loopback address `{0}` is blocked: {1}")]
    LoopbackBlocked(String, String),
    /// A private address was blocked because no explicit CIDR allows it.
    #[error("private address `{0}` is blocked: {1}")]
    PrivateAddressBlocked(String, String),
    /// Another non-public address was blocked because no explicit CIDR allows it.
    #[error("non-public address `{0}` is blocked: {1}")]
    NonPublicAddressBlocked(String, String),
    /// DNS resolution failed or returned no addresses.
    #[error("DNS resolution failed for `{0}`: {1}")]
    DnsResolutionFailed(String, String),
    /// Active probes require `mode = "active"`.
    #[error("probe requires active mode: {0}")]
    ActiveModeRequired(String),
    /// Deep probes require `allow_deep = true`.
    #[error("deep probe is not enabled: {0}")]
    DeepProbeNotAllowed(String),
    /// External security tools require `allow_external_tools = true`.
    #[error("external tools are not enabled in scope: {0}")]
    ExternalToolsNotAllowed(String),
    /// Current time is outside the declared testing window.
    #[error("current time is outside the testing window: {0}")]
    OutsideTimeWindow(String),
    /// Per-run request budget is exhausted.
    #[error("request budget exhausted ({0} requests)")]
    RequestBudgetExceeded(u32),
}

impl ScopeError {
    /// Stable machine-readable error code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::ScopeTooLarge => "scope_too_large",
            Self::ScopeIo(_) => "scope_io",
            Self::InvalidScope(_) => "invalid_scope",
            Self::UnsupportedSchemaVersion(_) => "unsupported_schema_version",
            Self::ScopeNotConfigured => "scope_not_configured",
            Self::InvalidUrl(_) => "invalid_url",
            Self::UnsupportedScheme(_) => "unsupported_scheme",
            Self::CredentialsInUrl => "credentials_in_url",
            Self::InvalidMethod(_) => "invalid_method",
            Self::MethodNotAllowed(_) => "method_not_allowed",
            Self::TargetNotAllowed(_) => "target_not_allowed",
            Self::HostNotAllowed(_) => "host_not_allowed",
            Self::PrefixNotAllowed(_) => "prefix_not_allowed",
            Self::PathExcluded(_) => "path_excluded",
            Self::PathTraversal(_) => "path_traversal",
            Self::DeniedDomain(_) => "denied_domain",
            Self::DeniedAddress(_) => "denied_address",
            Self::MetadataEndpoint(_) => "metadata_endpoint",
            Self::LinkLocalBlocked(_) => "link_local_blocked",
            Self::LoopbackBlocked(_, _) => "loopback_blocked",
            Self::PrivateAddressBlocked(_, _) => "private_address_blocked",
            Self::NonPublicAddressBlocked(_, _) => "non_public_address_blocked",
            Self::DnsResolutionFailed(_, _) => "dns_resolution_failed",
            Self::ActiveModeRequired(_) => "active_mode_required",
            Self::DeepProbeNotAllowed(_) => "deep_probe_not_allowed",
            Self::ExternalToolsNotAllowed(_) => "external_tools_not_allowed",
            Self::OutsideTimeWindow(_) => "outside_time_window",
            Self::RequestBudgetExceeded(_) => "request_budget_exceeded",
        }
    }

    /// Serialize the error as `{"code": "...", "message": "..."}`.
    #[must_use]
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({ "code": self.code(), "message": self.to_string() })
    }
}

/// Optional testing window with RFC 3339 timestamps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeWindow {
    /// Earliest allowed instant.
    pub not_before: Option<jiff::Timestamp>,
    /// Latest allowed instant.
    pub not_after: Option<jiff::Timestamp>,
}

impl TimeWindow {
    /// Parse raw optional RFC 3339 strings.
    fn parse(raw: &RawWindow) -> Result<Self, ScopeError> {
        let parse_one =
            |value: &Option<String>, field: &str| -> Result<Option<jiff::Timestamp>, ScopeError> {
                let Some(text) = value else {
                    return Ok(None);
                };
                let timestamp: jiff::Timestamp = text.parse().map_err(|error| {
                    ScopeError::InvalidScope(format!("window.{field}: {error}"))
                })?;
                Ok(Some(timestamp))
            };
        let window = Self {
            not_before: parse_one(&raw.not_before, "not_before")?,
            not_after: parse_one(&raw.not_after, "not_after")?,
        };
        if let (Some(before), Some(after)) = (window.not_before, window.not_after)
            && before > after
        {
            return Err(ScopeError::InvalidScope(
                "window.not_before is after window.not_after".to_string(),
            ));
        }
        Ok(window)
    }
}

/// Parsed URL prefix with normalized origin and path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefixRule {
    /// Original prefix string from `scope.toml`.
    pub raw: String,
    /// Lowercase scheme (`http` or `https`).
    pub scheme: String,
    /// Lowercase host without brackets.
    pub host: String,
    /// Effective port.
    pub port: u16,
    /// Normalized absolute path prefix.
    pub path: String,
}

impl PrefixRule {
    /// Parse and validate one prefix string.
    fn parse(raw: &str) -> Result<Self, ScopeError> {
        let url = Url::parse(raw)
            .map_err(|error| ScopeError::InvalidScope(format!("url_prefix `{raw}`: {error}")))?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(ScopeError::InvalidScope(format!(
                "url_prefix `{raw}` must use http or https"
            )));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(ScopeError::InvalidScope(format!(
                "url_prefix `{raw}` must not contain credentials"
            )));
        }
        if url.query().is_some() || url.fragment().is_some() {
            return Err(ScopeError::InvalidScope(format!(
                "url_prefix `{raw}` must not contain a query or fragment"
            )));
        }
        let host = normalize_url_host(&url)
            .ok_or_else(|| ScopeError::InvalidScope(format!("url_prefix `{raw}` has no host")))?;
        let port = url
            .port_or_known_default()
            .ok_or_else(|| ScopeError::InvalidScope(format!("url_prefix `{raw}` has no port")))?;
        let path = url.path().to_string();
        if !path.starts_with('/') {
            return Err(ScopeError::InvalidScope(format!(
                "url_prefix `{raw}` has a non-absolute path"
            )));
        }
        Ok(Self {
            raw: raw.to_string(),
            scheme: url.scheme().to_string(),
            host,
            port,
            path,
        })
    }

    /// Whether this prefix covers the parsed URL.
    fn matches(&self, url: &Url, host: &str, port: u16, path: &str) -> bool {
        url.scheme() == self.scheme
            && host == self.host
            && port == self.port
            && path_matches_prefix(path, &self.path)
    }
}

/// One allowlist target rule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TargetRule {
    /// Operator-facing target name.
    pub name: String,
    /// Exact or `*.wildcard` domain patterns.
    pub domains: Vec<String>,
    /// Allowed IP networks.
    pub cidrs: Vec<IpNet>,
    /// Parsed allowlisted URL prefixes.
    pub url_prefixes: Vec<PrefixRule>,
    /// Optional per-target method allowlist (empty inherits global methods).
    pub methods: Vec<String>,
    /// Path prefixes excluded for this target.
    pub excluded_paths: Vec<String>,
    /// Optional per-target RPS override.
    pub max_rps: Option<f64>,
}

impl TargetRule {
    /// Effective requests per second for this target.
    #[must_use]
    pub fn effective_rps(&self, global: f64) -> f64 {
        self.max_rps.unwrap_or(global)
    }

    fn host_allowed(&self, host: &str) -> bool {
        self.domains
            .iter()
            .any(|pattern| domain_matches(pattern, host))
    }

    fn ip_allowed(&self, ip: IpAddr) -> bool {
        self.cidrs.iter().any(|network| network.contains(&ip))
    }

    fn method_allowed(&self, method: &str) -> bool {
        self.methods.is_empty() || self.methods.iter().any(|item| item == method)
    }

    fn path_excluded(&self, path: &str) -> bool {
        self.excluded_paths
            .iter()
            .any(|prefix| path_matches_prefix(path, prefix))
    }
}

/// Domain, CIDR and path denylist.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DenyList {
    /// Exact or `*.wildcard` denied domains.
    pub domains: Vec<String>,
    /// Denied IP networks.
    pub cidrs: Vec<IpNet>,
    /// Denied path prefixes.
    pub paths: Vec<String>,
    /// Denied HTTP methods.
    pub methods: Vec<String>,
}

/// Parsed and validated `scope.toml`.
#[derive(Debug, Clone, PartialEq)]
pub struct Scope {
    /// Parsed schema version (always [`SCOPE_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Engagement identifier used as report subject.
    pub engagement: String,
    /// Active/passive toggle.
    pub mode: ScopeMode,
    /// Whether loopback addresses may be used when also CIDR-allowlisted.
    pub allow_loopback: bool,
    /// Whether deep payload probes are enabled in active mode.
    pub allow_deep: bool,
    /// Whether external security CLI adapters may run in active mode.
    pub allow_external_tools: bool,
    /// Global requests per second limit.
    pub max_rps: f64,
    /// Per-request timeout in milliseconds.
    pub timeout_ms: u64,
    /// Maximum response body bytes read by probes.
    pub max_body_bytes: usize,
    /// Maximum number of network requests issued under this scope.
    pub max_requests: u32,
    /// Optional testing window.
    pub window: Option<TimeWindow>,
    /// Global method allowlist.
    pub methods: BTreeSet<String>,
    /// Denylist.
    pub deny: DenyList,
    /// Target allowlist rules.
    pub targets: Vec<TargetRule>,
    /// Source path when loaded from disk.
    pub source_path: Option<PathBuf>,
}

/// Successful Scope Guard decision with DNS-pinned addresses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeDecision {
    /// Normalized URL that was authorized.
    pub url: String,
    /// Uppercased HTTP method.
    pub method: String,
    /// Normalized host name or IP literal.
    pub host: String,
    /// Effective port.
    pub port: u16,
    /// Pinned canonical IP addresses that passed all checks.
    pub resolved: Vec<IpAddr>,
    /// Matched target rule name.
    pub target: String,
    /// Effective requests per second for this target.
    #[serde(skip)]
    pub max_rps_bits: u64,
    /// Requested probe class.
    pub probe: ProbeClass,
    /// Scope mode at authorization time.
    pub mode: ScopeMode,
}

impl ScopeDecision {
    /// Effective requests per second limit.
    #[must_use]
    pub fn max_rps(&self) -> f64 {
        f64::from_bits(self.max_rps_bits)
    }

    /// Conservative RPS value for external CLI flags.
    ///
    /// Floors to 0.01 steps inside `[MIN_RPS, MAX_RPS]` so the rate passed to a
    /// tool never exceeds the authorized per-target limit.
    #[must_use]
    pub fn clamped_rps(&self) -> f64 {
        let rps = self.max_rps().clamp(MIN_RPS, MAX_RPS);
        ((rps * 100.0).floor() / 100.0).max(MIN_RPS)
    }

    /// Socket addresses to pin for DNS-safe connections.
    #[must_use]
    pub fn pinned_sockets(&self) -> Vec<std::net::SocketAddr> {
        self.resolved
            .iter()
            .map(|ip| std::net::SocketAddr::new(*ip, self.port))
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Raw TOML model
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawScope {
    schema_version: u32,
    engagement: String,
    #[serde(default = "default_mode")]
    mode: ScopeMode,
    #[serde(default)]
    allow_loopback: bool,
    #[serde(default)]
    allow_deep: bool,
    #[serde(default)]
    allow_external_tools: bool,
    #[serde(default = "default_max_rps")]
    max_rps: f64,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u64,
    #[serde(default = "default_max_body_bytes")]
    max_body_bytes: usize,
    #[serde(default = "default_max_requests")]
    max_requests: u32,
    #[serde(default)]
    window: Option<RawWindow>,
    #[serde(default = "default_methods")]
    methods: Vec<String>,
    #[serde(default)]
    deny: RawDeny,
    #[serde(default)]
    targets: Vec<RawTarget>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawWindow {
    #[serde(default)]
    not_before: Option<String>,
    #[serde(default)]
    not_after: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDeny {
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    cidrs: Vec<String>,
    #[serde(default)]
    paths: Vec<String>,
    #[serde(default)]
    methods: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTarget {
    name: String,
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    cidrs: Vec<String>,
    #[serde(default)]
    url_prefixes: Vec<String>,
    #[serde(default)]
    methods: Vec<String>,
    #[serde(default)]
    excluded_paths: Vec<String>,
    #[serde(default)]
    max_rps: Option<f64>,
}

fn default_mode() -> ScopeMode {
    ScopeMode::Passive
}

fn default_max_rps() -> f64 {
    2.0
}

fn default_timeout_ms() -> u64 {
    5_000
}

fn default_max_body_bytes() -> usize {
    1_048_576
}

fn default_max_requests() -> u32 {
    100
}

fn default_methods() -> Vec<String> {
    vec!["GET".to_string(), "HEAD".to_string()]
}

const KNOWN_METHODS: &[&str] = &[
    "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE",
];

fn normalize_method(raw: &str) -> Result<String, ScopeError> {
    let method = raw.trim().to_ascii_uppercase();
    if KNOWN_METHODS.contains(&method.as_str()) {
        Ok(method)
    } else {
        Err(ScopeError::InvalidMethod(raw.to_string()))
    }
}

fn normalize_methods(raw: &[String], field: &str) -> Result<BTreeSet<String>, ScopeError> {
    let mut methods = BTreeSet::new();
    for method in raw {
        let normalized = normalize_method(method)
            .map_err(|_| ScopeError::InvalidScope(format!("{field}: invalid method `{method}`")))?;
        methods.insert(normalized);
    }
    Ok(methods)
}

fn validate_hex_or_rate(value: f64, field: &str) -> Result<(), ScopeError> {
    if !value.is_finite() || !(MIN_RPS..=MAX_RPS).contains(&value) {
        return Err(ScopeError::InvalidScope(format!(
            "{field} must be >= {MIN_RPS} and <= {MAX_RPS}"
        )));
    }
    Ok(())
}

fn validate_path_prefix(raw: &str, field: &str) -> Result<String, ScopeError> {
    if !raw.starts_with('/') {
        return Err(ScopeError::InvalidScope(format!(
            "{field}: path `{raw}` must start with /"
        )));
    }
    if raw.contains(['?', '#', '\\']) {
        return Err(ScopeError::InvalidScope(format!(
            "{field}: path `{raw}` must not contain ?, # or backslash"
        )));
    }
    Ok(raw.to_string())
}

/// Validate an exact or `*.wildcard` domain pattern.
#[must_use]
pub fn is_valid_domain_pattern(pattern: &str) -> bool {
    let candidate = pattern.strip_prefix("*.").unwrap_or(pattern);
    if candidate.is_empty() || candidate.len() > 253 || pattern == "*" {
        return false;
    }
    if pattern.contains('*') && !pattern.starts_with("*.") {
        return false;
    }
    if pattern.matches('*').count() > 1 || candidate.contains('*') {
        return false;
    }
    candidate.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    })
}

/// Exact or wildcard domain match.
///
/// `*.example.test` matches any subdomain depth of `example.test` but not the
/// apex `example.test` itself.
#[must_use]
pub fn domain_matches(pattern: &str, host: &str) -> bool {
    let pattern = pattern.trim_end_matches('.').to_ascii_lowercase();
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if let Some(suffix) = pattern.strip_prefix("*.") {
        host.len() > suffix.len() + 1 && host.ends_with(&format!(".{suffix}"))
    } else {
        host == pattern
    }
}

/// Path prefix match with segment boundaries.
#[must_use]
pub fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return path.starts_with('/');
    }
    if path == prefix {
        return true;
    }
    if prefix.ends_with('/') {
        return path.starts_with(prefix);
    }
    path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/')
}

fn normalize_url_host(url: &Url) -> Option<String> {
    match url.host()? {
        Host::Domain(domain) => Some(domain.trim_end_matches('.').to_ascii_lowercase()),
        Host::Ipv4(ip) => Some(ip.to_string()),
        Host::Ipv6(ip) => Some(ip.to_string()),
    }
}

/// Decode `%XX` escapes in a URL path (without treating `+` as space).
#[must_use]
pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && let (Some(high), Some(low)) =
                (hex_value(bytes[index + 1]), hex_value(bytes[index + 2]))
        {
            output.push((high << 4) | low);
            index += 3;
            continue;
        }
        output.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&output).into_owned()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn has_unsafe_path_segment(path: &str) -> bool {
    path.split('/')
        .any(|segment| segment == ".." || segment == ".")
        || path.contains(['\\', '\0'])
}

fn collapse_slashes(path: &str) -> String {
    let mut output = String::with_capacity(path.len());
    let mut previous_slash = false;
    for ch in path.chars() {
        if ch == '/' {
            if !previous_slash {
                output.push('/');
            }
            previous_slash = true;
        } else {
            output.push(ch);
            previous_slash = false;
        }
    }
    output
}

/// Produce every canonical form of a URL path for deny/exclude matching.
///
/// Rejects repeated/nested percent-encoding beyond four passes, encoded
/// slashes or NUL bytes, repeated slashes, backslashes and dot segments in any
/// decoded stage. This closes `//admin`, `%2fadmin`, `admin/%2fdelete`,
/// `%252fadmin` and triple-encoded traversal variants.
fn path_check_variants(path: &str) -> Result<Vec<String>, ScopeError> {
    let mut variants = Vec::new();
    let mut current = path.to_string();
    for _ in 0..=4 {
        let lower = current.to_ascii_lowercase();
        if has_unsafe_path_segment(&current)
            || current.contains("//")
            || lower.contains("%2f")
            || lower.contains("%5c")
            || lower.contains("%00")
        {
            return Err(ScopeError::PathTraversal(path.to_string()));
        }
        if !variants.contains(&current) {
            variants.push(current.clone());
        }
        let collapsed = collapse_slashes(&current);
        if !variants.contains(&collapsed) {
            variants.push(collapsed);
        }
        let decoded = percent_decode(&current);
        if decoded == current {
            return Ok(variants);
        }
        current = decoded;
    }
    Err(ScopeError::PathTraversal(path.to_string()))
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    }
}

/// Classify an IP address into its network location class.
#[must_use]
pub fn classify_ip(ip: IpAddr) -> IpClass {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => classify_ipv4(v4),
        IpAddr::V6(v6) => classify_ipv6(v6),
    }
}

fn classify_ipv4(ip: Ipv4Addr) -> IpClass {
    let octets = ip.octets();
    if ip.is_loopback() {
        IpClass::Loopback
    } else if ip.is_link_local() {
        IpClass::LinkLocal
    } else if ip.is_private() || (octets[0] == 100 && (64..=127).contains(&octets[1])) {
        IpClass::Private
    } else if ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || octets[0] == 0
        || octets[0] >= 240
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
        || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
    {
        IpClass::OtherNonPublic
    } else {
        IpClass::Public
    }
}

fn classify_ipv6(ip: Ipv6Addr) -> IpClass {
    let segments = ip.segments();
    if ip.is_loopback() {
        IpClass::Loopback
    } else if (segments[0] & 0xffc0) == 0xfe80 {
        IpClass::LinkLocal
    } else if (segments[0] & 0xfe00) == 0xfc00 {
        IpClass::Private
    } else if ip.is_unspecified()
        || ip.is_multicast()
        || (segments[0] == 0x2001 && segments[1] == 0x0db8)
        // NAT64 well-known (64:ff9b::/96) and local-use (64:ff9b:1::/48).
        || (segments[0] == 0x0064 && segments[1] == 0xff9b)
        // 6to4 (2002::/16) and Teredo (2001:0::/32) embed IPv4 addresses and
        // can route to internal or metadata targets on tunneled hosts.
        || segments[0] == 0x2002
        || (segments[0] == 0x2001 && segments[1] == 0x0000)
    {
        IpClass::OtherNonPublic
    } else {
        IpClass::Public
    }
}

/// Whether an address is non-public in any way.
#[must_use]
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    classify_ip(ip) != IpClass::Public
}

/// Known cloud metadata addresses that are always denied.
#[must_use]
pub fn is_metadata_ip(ip: IpAddr) -> bool {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => {
            v4 == Ipv4Addr::new(169, 254, 169, 254)
                || v4 == Ipv4Addr::new(169, 254, 170, 2)
                || v4 == Ipv4Addr::new(100, 100, 100, 200)
        }
        IpAddr::V6(v6) => v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254),
    }
}

/// Known cloud metadata host names that are always denied.
#[must_use]
pub fn is_metadata_host(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    matches!(
        host.as_str(),
        "metadata.google.internal"
            | "metadata.goog"
            | "metadata.azure.internal"
            | "instance-data"
            | "instance-data.ec2.internal"
            | "metadata"
            | "169.254.169.254"
            | "fd00:ec2::254"
            | "100.100.100.200"
    )
}

impl Scope {
    /// Load and validate a `scope.toml` from disk.
    ///
    /// # Errors
    ///
    /// Returns a typed [`ScopeError`] when the file is missing, oversized,
    /// malformed, uses unknown keys or fails policy validation.
    pub fn load(path: impl AsRef<std::path::Path>) -> Result<Self, ScopeError> {
        let path = path.as_ref();
        let metadata =
            std::fs::metadata(path).map_err(|error| ScopeError::ScopeIo(error.to_string()))?;
        if metadata.len() > MAX_SCOPE_BYTES {
            return Err(ScopeError::ScopeTooLarge);
        }
        let text = std::fs::read_to_string(path)
            .map_err(|error| ScopeError::ScopeIo(error.to_string()))?;
        let mut scope = Self::parse(&text)?;
        scope.source_path = Some(path.to_path_buf());
        Ok(scope)
    }

    /// Parse and validate `scope.toml` text.
    ///
    /// # Errors
    ///
    /// Returns a typed [`ScopeError`] on malformed or unsafe configuration.
    pub fn parse(text: &str) -> Result<Self, ScopeError> {
        if text.len() as u64 > MAX_SCOPE_BYTES {
            return Err(ScopeError::ScopeTooLarge);
        }
        let raw: RawScope =
            toml::from_str(text).map_err(|error| ScopeError::InvalidScope(error.to_string()))?;
        if raw.schema_version != SCOPE_SCHEMA_VERSION {
            return Err(ScopeError::UnsupportedSchemaVersion(raw.schema_version));
        }
        let engagement = raw.engagement.trim().to_string();
        if engagement.is_empty()
            || engagement.len() > 96
            || !engagement
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, ' ' | '-' | '_' | '.' | ':'))
        {
            return Err(ScopeError::InvalidScope(
                "engagement must be 1..=96 characters of ASCII letters, digits, space, - _ . :"
                    .to_string(),
            ));
        }
        validate_hex_or_rate(raw.max_rps, "max_rps")?;
        if !(100..=120_000).contains(&raw.timeout_ms) {
            return Err(ScopeError::InvalidScope(
                "timeout_ms must be between 100 and 120000".to_string(),
            ));
        }
        if !(1_024..=16 * 1024 * 1024).contains(&raw.max_body_bytes) {
            return Err(ScopeError::InvalidScope(
                "max_body_bytes must be between 1024 and 16777216".to_string(),
            ));
        }
        if !(1..=100_000).contains(&raw.max_requests) {
            return Err(ScopeError::InvalidScope(
                "max_requests must be between 1 and 100000".to_string(),
            ));
        }
        let methods = normalize_methods(&raw.methods, "methods")?;
        if methods.is_empty() {
            return Err(ScopeError::InvalidScope(
                "methods allowlist must not be empty".to_string(),
            ));
        }
        let deny_methods = normalize_methods(&raw.deny.methods, "deny.methods")?;
        let window = raw.window.as_ref().map(TimeWindow::parse).transpose()?;

        let deny_domains = raw
            .deny
            .domains
            .iter()
            .map(|pattern| {
                if is_valid_domain_pattern(pattern) {
                    Ok(pattern.to_ascii_lowercase())
                } else {
                    Err(ScopeError::InvalidScope(format!(
                        "deny.domains: invalid pattern `{pattern}`"
                    )))
                }
            })
            .collect::<Result<Vec<_>, _>>()?;
        let deny_cidrs = raw
            .deny
            .cidrs
            .iter()
            .map(|cidr| {
                IpNet::from_str(cidr).map_err(|error| {
                    ScopeError::InvalidScope(format!("deny.cidrs `{cidr}`: {error}"))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let deny_paths = raw
            .deny
            .paths
            .iter()
            .map(|path| validate_path_prefix(path, "deny.paths"))
            .collect::<Result<Vec<_>, _>>()?;

        if raw.targets.is_empty() {
            return Err(ScopeError::InvalidScope(
                "scope must declare at least one [[targets]] entry".to_string(),
            ));
        }
        let mut seen_names = BTreeSet::new();
        let mut targets = Vec::with_capacity(raw.targets.len());
        for raw_target in &raw.targets {
            let name = raw_target.name.trim().to_string();
            if name.is_empty() || name.len() > 96 {
                return Err(ScopeError::InvalidScope(
                    "target name must be 1..=96 characters".to_string(),
                ));
            }
            if !seen_names.insert(name.clone()) {
                return Err(ScopeError::InvalidScope(format!(
                    "duplicate target name `{name}`"
                )));
            }
            if raw_target.url_prefixes.is_empty() {
                return Err(ScopeError::InvalidScope(format!(
                    "target `{name}` must declare at least one url_prefixes entry"
                )));
            }
            if raw_target.domains.is_empty() && raw_target.cidrs.is_empty() {
                return Err(ScopeError::InvalidScope(format!(
                    "target `{name}` must declare domains or cidrs"
                )));
            }
            let domains = raw_target
                .domains
                .iter()
                .map(|pattern| {
                    if is_valid_domain_pattern(pattern) {
                        Ok(pattern.to_ascii_lowercase())
                    } else {
                        Err(ScopeError::InvalidScope(format!(
                            "target `{name}`: invalid domain pattern `{pattern}`"
                        )))
                    }
                })
                .collect::<Result<Vec<_>, _>>()?;
            let cidrs = raw_target
                .cidrs
                .iter()
                .map(|cidr| {
                    IpNet::from_str(cidr).map_err(|error| {
                        ScopeError::InvalidScope(format!("target `{name}` cidr `{cidr}`: {error}"))
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            let target_methods = normalize_methods(&raw_target.methods, "target.methods")?
                .into_iter()
                .collect::<Vec<_>>();
            let excluded_paths = raw_target
                .excluded_paths
                .iter()
                .map(|path| validate_path_prefix(path, "excluded_paths"))
                .collect::<Result<Vec<_>, _>>()?;
            if let Some(rps) = raw_target.max_rps {
                validate_hex_or_rate(rps, "target.max_rps")?;
            }
            let url_prefixes = raw_target
                .url_prefixes
                .iter()
                .map(|prefix| {
                    let rule = PrefixRule::parse(prefix)?;
                    let host_in_domains = domains.iter().any(|pattern| domain_matches(pattern, &rule.host));
                    let host_ip = rule.host.parse::<IpAddr>().ok();
                    let host_in_cidrs = host_ip
                        .map(|ip| cidrs.iter().any(|network| network.contains(&canonical_ip(ip))))
                        .unwrap_or(false);
                    if !host_in_domains && !host_in_cidrs {
                        return Err(ScopeError::InvalidScope(format!(
                            "target `{name}` url_prefix `{prefix}` host `{}` is not covered by its domains or cidrs",
                            rule.host
                        )));
                    }
                    Ok(rule)
                })
                .collect::<Result<Vec<_>, _>>()?;
            targets.push(TargetRule {
                name,
                domains,
                cidrs,
                url_prefixes,
                methods: target_methods,
                excluded_paths,
                max_rps: raw_target.max_rps,
            });
        }

        Ok(Self {
            schema_version: raw.schema_version,
            engagement,
            mode: raw.mode,
            allow_loopback: raw.allow_loopback,
            allow_deep: raw.allow_deep,
            allow_external_tools: raw.allow_external_tools,
            max_rps: raw.max_rps,
            timeout_ms: raw.timeout_ms,
            max_body_bytes: raw.max_body_bytes,
            max_requests: raw.max_requests,
            window,
            methods,
            deny: DenyList {
                domains: deny_domains,
                cidrs: deny_cidrs,
                paths: deny_paths,
                methods: deny_methods.into_iter().collect(),
            },
            targets,
            source_path: None,
        })
    }

    /// Check probe-class gates without evaluating a URL.
    ///
    /// # Errors
    ///
    /// Returns [`ScopeError::ActiveModeRequired`] or
    /// [`ScopeError::DeepProbeNotAllowed`] when the gate is closed.
    pub fn check_probe_class(&self, class: ProbeClass) -> Result<(), ScopeError> {
        match class {
            ProbeClass::Passive => Ok(()),
            ProbeClass::Active => {
                if self.mode.is_active() {
                    Ok(())
                } else {
                    Err(ScopeError::ActiveModeRequired(
                        "set mode = \"active\" in scope.toml after confirming authorization"
                            .to_string(),
                    ))
                }
            }
            ProbeClass::Deep => {
                if !self.mode.is_active() {
                    return Err(ScopeError::ActiveModeRequired(
                        "deep probes require mode = \"active\"".to_string(),
                    ));
                }
                if self.allow_deep {
                    Ok(())
                } else {
                    Err(ScopeError::DeepProbeNotAllowed(
                        "set allow_deep = true in scope.toml for payload-carrying checks"
                            .to_string(),
                    ))
                }
            }
        }
    }

    /// Check the external-tool gate.
    ///
    /// # Errors
    ///
    /// Returns [`ScopeError::ExternalToolsNotAllowed`] unless active mode and
    /// `allow_external_tools = true` are both set.
    pub fn check_external_tools(&self) -> Result<(), ScopeError> {
        if self.mode.is_active() && self.allow_external_tools {
            Ok(())
        } else {
            Err(ScopeError::ExternalToolsNotAllowed(
                "external tools require mode = \"active\" and allow_external_tools = true"
                    .to_string(),
            ))
        }
    }

    /// Authorize a request against the scope using the current time.
    ///
    /// # Errors
    ///
    /// Returns a typed [`ScopeError`] on any policy violation. No socket is
    /// opened by this function; DNS resolution is performed only when needed
    /// and the resolved addresses are returned pinned in [`ScopeDecision`].
    pub fn authorize(
        &self,
        raw_url: &str,
        method: &str,
        class: ProbeClass,
    ) -> Result<ScopeDecision, ScopeError> {
        self.authorize_at(raw_url, method, class, jiff::Timestamp::now())
    }

    /// Authorize a request at an explicit instant (deterministic tests).
    ///
    /// # Errors
    ///
    /// Returns a typed [`ScopeError`] on any policy violation.
    pub fn authorize_at(
        &self,
        raw_url: &str,
        method: &str,
        class: ProbeClass,
        now: jiff::Timestamp,
    ) -> Result<ScopeDecision, ScopeError> {
        self.check_probe_class(class)?;
        if let Some(window) = &self.window {
            if let Some(not_before) = window.not_before
                && now < not_before
            {
                return Err(ScopeError::OutsideTimeWindow(format!(
                    "testing window starts at {not_before}"
                )));
            }
            if let Some(not_after) = window.not_after
                && now > not_after
            {
                return Err(ScopeError::OutsideTimeWindow(format!(
                    "testing window ended at {not_after}"
                )));
            }
        }
        let mut url = Url::parse(raw_url.trim())
            .map_err(|error| ScopeError::InvalidUrl(error.to_string()))?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(ScopeError::UnsupportedScheme(url.scheme().to_string()));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(ScopeError::CredentialsInUrl);
        }
        let host = normalize_url_host(&url)
            .ok_or_else(|| ScopeError::InvalidUrl("URL has no host".to_string()))?;
        // Canonicalize trailing-dot FQDNs so the pinned host name and the URL
        // host name used by the HTTP client are byte-identical.
        if let Some(Host::Domain(domain)) = url.host()
            && domain.ends_with('.')
        {
            url.set_host(Some(&host))
                .map_err(|_| ScopeError::InvalidUrl("cannot canonicalize host name".to_string()))?;
        }
        let port = url
            .port_or_known_default()
            .ok_or_else(|| ScopeError::UnsupportedScheme(url.scheme().to_string()))?;
        let method = normalize_method(method)?;
        if !self.methods.contains(&method) || self.deny.methods.contains(&method) {
            return Err(ScopeError::MethodNotAllowed(method));
        }
        if is_metadata_host(&host) {
            return Err(ScopeError::MetadataEndpoint(host));
        }
        if self
            .deny
            .domains
            .iter()
            .any(|pattern| domain_matches(pattern, &host))
        {
            return Err(ScopeError::DeniedDomain(host));
        }

        let path = url.path().to_string();
        let path_variants = path_check_variants(&path)?;
        for candidate in &path_variants {
            if self
                .deny
                .paths
                .iter()
                .any(|prefix| path_matches_prefix(candidate, prefix))
            {
                return Err(ScopeError::PathExcluded(candidate.clone()));
            }
        }

        // Candidate targets: URL prefix must match, method must be allowed for
        // the target, and the path must not be excluded.
        let mut prefix_matched = Vec::new();
        for target in &self.targets {
            if !target.method_allowed(&method) {
                continue;
            }
            if !target
                .url_prefixes
                .iter()
                .any(|prefix| prefix.matches(&url, &host, port, &path))
            {
                continue;
            }
            prefix_matched.push(target);
        }
        if prefix_matched.is_empty() {
            // Distinguish method exclusion from prefix failure for diagnostics.
            let any_prefix = self.targets.iter().any(|target| {
                target
                    .url_prefixes
                    .iter()
                    .any(|prefix| prefix.matches(&url, &host, port, &path))
            });
            if any_prefix {
                return Err(ScopeError::MethodNotAllowed(method));
            }
            return Err(ScopeError::PrefixNotAllowed(raw_url.to_string()));
        }
        for target in &prefix_matched {
            for candidate in &path_variants {
                if target.path_excluded(candidate) {
                    return Err(ScopeError::PathExcluded(candidate.clone()));
                }
            }
        }

        // Resolve once and pin. Literal IPs skip DNS.
        let resolved: Vec<IpAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
            vec![canonical_ip(ip)]
        } else {
            let addrs = (host.as_str(), port).to_socket_addrs().map_err(|error| {
                ScopeError::DnsResolutionFailed(host.clone(), error.to_string())
            })?;
            let mut unique = Vec::new();
            for address in addrs {
                let ip = canonical_ip(address.ip());
                if !unique.contains(&ip) {
                    unique.push(ip);
                }
            }
            if unique.is_empty() {
                return Err(ScopeError::DnsResolutionFailed(
                    host.clone(),
                    "no addresses returned".to_string(),
                ));
            }
            unique
        };

        // Global deny checks apply to every resolved address.
        for ip in &resolved {
            if is_metadata_ip(*ip) {
                return Err(ScopeError::MetadataEndpoint(ip.to_string()));
            }
            if self.deny.cidrs.iter().any(|network| network.contains(ip)) {
                return Err(ScopeError::DeniedAddress(ip.to_string()));
            }
        }

        // Evaluate every target that matched the prefix and pick one that
        // satisfies host/domain, CIDR and address classification rules.
        let mut last_error: Option<ScopeError> = None;
        for target in prefix_matched {
            match self.evaluate_target(target, &host, &resolved) {
                Ok(()) => {
                    let rps = target.effective_rps(self.max_rps);
                    return Ok(ScopeDecision {
                        url: url.to_string(),
                        method,
                        host,
                        port,
                        resolved,
                        target: target.name.clone(),
                        max_rps_bits: rps.to_bits(),
                        probe: class,
                        mode: self.mode,
                    });
                }
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or_else(|| ScopeError::TargetNotAllowed(raw_url.to_string())))
    }

    fn evaluate_target(
        &self,
        target: &TargetRule,
        host: &str,
        resolved: &[IpAddr],
    ) -> Result<(), ScopeError> {
        let host_listed = target.host_allowed(host);
        let mut any_ip_cidr_listed = false;
        for ip in resolved {
            let class = classify_ip(*ip);
            let cidr_listed = target.ip_allowed(*ip);
            any_ip_cidr_listed |= cidr_listed;
            match class {
                IpClass::LinkLocal => {
                    return Err(ScopeError::LinkLocalBlocked(ip.to_string()));
                }
                IpClass::Loopback => {
                    if !self.allow_loopback {
                        return Err(ScopeError::LoopbackBlocked(
                            ip.to_string(),
                            "allow_loopback is false".to_string(),
                        ));
                    }
                    if !cidr_listed {
                        return Err(ScopeError::LoopbackBlocked(
                            ip.to_string(),
                            "loopback requires an explicit target CIDR entry".to_string(),
                        ));
                    }
                }
                IpClass::Private => {
                    if !cidr_listed {
                        return Err(ScopeError::PrivateAddressBlocked(
                            ip.to_string(),
                            "private addresses require an explicit target CIDR entry".to_string(),
                        ));
                    }
                }
                IpClass::OtherNonPublic => {
                    if !cidr_listed {
                        return Err(ScopeError::NonPublicAddressBlocked(
                            ip.to_string(),
                            "non-public addresses require an explicit target CIDR entry"
                                .to_string(),
                        ));
                    }
                }
                IpClass::Public => {}
            }
        }
        if !host_listed && !any_ip_cidr_listed {
            return Err(ScopeError::HostNotAllowed(host.to_string()));
        }
        // When the host matches a domain allowlist but resolves to a public
        // address we still need at least one allow entry; the domain itself is
        // that entry. Private/loopback addresses were already CIDR-checked.
        Ok(())
    }

    /// Summary JSON for panels, CLI output and MCP `scope_status`.
    #[must_use]
    pub fn summary_json(&self) -> serde_json::Value {
        let targets: Vec<serde_json::Value> = self
            .targets
            .iter()
            .map(|target| {
                serde_json::json!({
                    "name": target.name,
                    "domains": target.domains,
                    "cidrs": target.cidrs.iter().map(ToString::to_string).collect::<Vec<_>>(),
                    "url_prefixes": target.url_prefixes.iter().map(|prefix| prefix.raw.clone()).collect::<Vec<_>>(),
                    "methods": target.methods,
                    "excluded_paths": target.excluded_paths,
                    "max_rps": target.max_rps,
                })
            })
            .collect();
        serde_json::json!({
            "configured": true,
            "path": self.source_path.as_ref().map(|path| path.display().to_string()),
            "engagement": self.engagement,
            "schema_version": self.schema_version,
            "mode": self.mode,
            "allow_loopback": self.allow_loopback,
            "allow_deep": self.allow_deep,
            "allow_external_tools": self.allow_external_tools,
            "max_rps": self.max_rps,
            "timeout_ms": self.timeout_ms,
            "max_body_bytes": self.max_body_bytes,
            "max_requests": self.max_requests,
            "methods": self.methods.iter().cloned().collect::<Vec<_>>(),
            "window": self.window.as_ref().map(|window| serde_json::json!({
                "not_before": window.not_before.as_ref().map(ToString::to_string),
                "not_after": window.not_after.as_ref().map(ToString::to_string),
            })),
            "deny": {
                "domains": self.deny.domains,
                "cidrs": self.deny.cidrs.iter().map(ToString::to_string).collect::<Vec<_>>(),
                "paths": self.deny.paths,
                "methods": self.deny.methods,
            },
            "targets": targets,
        })
    }

    /// Create a fresh request budget and rate limiter for this scope.
    #[must_use]
    pub fn limiter(&self) -> RateLimiter {
        RateLimiter::new(self.max_requests)
    }
}

/// Request budget and per-target rate limiter.
#[derive(Debug)]
pub struct RateLimiter {
    state: Mutex<LimiterState>,
}

#[derive(Debug)]
struct LimiterState {
    last: HashMap<String, Instant>,
    remaining: u32,
}

/// Outcome of reserving one request slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateReservation {
    /// Delay that must elapse before the request may be sent.
    pub wait: Duration,
    /// Requests remaining in the budget after this reservation.
    pub remaining: u32,
}

impl RateLimiter {
    /// Create a limiter with a total request budget.
    #[must_use]
    pub fn new(max_requests: u32) -> Self {
        Self {
            state: Mutex::new(LimiterState {
                last: HashMap::new(),
                remaining: max_requests,
            }),
        }
    }

    /// Reserve one request slot without sleeping.
    ///
    /// # Errors
    ///
    /// Returns [`ScopeError::RequestBudgetExceeded`] when the budget is spent.
    pub fn reserve(
        &self,
        target: &str,
        max_rps: f64,
        now: Instant,
    ) -> Result<RateReservation, ScopeError> {
        let interval = Duration::try_from_secs_f64(1.0 / max_rps).map_err(|_| {
            ScopeError::InvalidScope(format!("max_rps {max_rps} is not representable"))
        })?;
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.remaining == 0 {
            return Err(ScopeError::RequestBudgetExceeded(0));
        }
        let wait = match state.last.get(target).copied() {
            Some(last) => (last + interval).saturating_duration_since(now),
            None => Duration::ZERO,
        };
        state.last.insert(target.to_string(), now + wait);
        state.remaining -= 1;
        Ok(RateReservation {
            wait,
            remaining: state.remaining,
        })
    }

    /// Consume `count` budget units atomically without sleeping.
    ///
    /// Used for DNS lookups during validation and for measurable external
    /// tool request counts (for example `ffuf` wordlist lines).
    ///
    /// # Errors
    ///
    /// Returns [`ScopeError::RequestBudgetExceeded`] when fewer than `count`
    /// units remain.
    pub fn consume(&self, count: u32) -> Result<(), ScopeError> {
        if count == 0 {
            return Ok(());
        }
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.remaining < count {
            return Err(ScopeError::RequestBudgetExceeded(state.remaining));
        }
        state.remaining -= count;
        Ok(())
    }

    /// Reserve a slot and sleep until the request may be sent.
    ///
    /// # Errors
    ///
    /// Returns [`ScopeError::RequestBudgetExceeded`] when the budget is spent.
    pub fn acquire(&self, target: &str, max_rps: f64) -> Result<RateReservation, ScopeError> {
        let reservation = self.reserve(target, max_rps, Instant::now())?;
        if !reservation.wait.is_zero() {
            std::thread::sleep(reservation.wait);
        }
        Ok(reservation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LAB_SCOPE: &str = r#"
schema_version = 1
engagement = "local-lab"
mode = "active"
allow_loopback = true
allow_deep = true
max_rps = 5.0
timeout_ms = 4000
methods = ["GET", "HEAD", "OPTIONS", "TRACE"]

[deny]
domains = ["*.internal"]
paths = ["/admin/delete", "/logout"]
methods = ["DELETE"]

[[targets]]
name = "loopback-lab"
domains = ["localhost"]
cidrs = ["127.0.0.1/32"]
url_prefixes = ["http://127.0.0.1:8080/", "http://127.0.0.1:8080/api/"]
methods = ["GET", "HEAD", "OPTIONS"]
excluded_paths = ["/admin/shutdown"]
max_rps = 2.0
"#;

    fn now() -> jiff::Timestamp {
        "2026-12-23T01:00:00Z".parse().expect("timestamp")
    }

    #[test]
    fn parses_and_summarises_scope() {
        let scope = Scope::parse(LAB_SCOPE).expect("scope");
        assert_eq!(scope.engagement, "local-lab");
        assert_eq!(scope.mode, ScopeMode::Active);
        assert_eq!(scope.targets.len(), 1);
        assert_eq!(scope.targets[0].url_prefixes.len(), 2);
        let summary = scope.summary_json();
        assert_eq!(summary["configured"], true);
        assert_eq!(summary["targets"][0]["name"], "loopback-lab");
        assert_eq!(summary["max_rps"], 5.0);
    }

    #[test]
    fn strict_parser_rejects_unknown_keys_and_bad_config() {
        let unknown = LAB_SCOPE.replace("max_rps = 5.0", "max_rps = 5.0\nsurprise = true");
        assert!(matches!(
            Scope::parse(&unknown),
            Err(ScopeError::InvalidScope(_))
        ));

        let bad_version = LAB_SCOPE.replace("schema_version = 1", "schema_version = 2");
        assert!(matches!(
            Scope::parse(&bad_version),
            Err(ScopeError::UnsupportedSchemaVersion(2))
        ));

        let uncovered = LAB_SCOPE.replace("http://127.0.0.1:8080/api/", "http://evil.example/");
        assert!(matches!(
            Scope::parse(&uncovered),
            Err(ScopeError::InvalidScope(_))
        ));

        let no_targets = "schema_version = 1\nengagement = \"x\"\n";
        assert!(matches!(
            Scope::parse(no_targets),
            Err(ScopeError::InvalidScope(_))
        ));
    }

    #[test]
    fn allows_loopback_lab_when_fully_declared() {
        let scope = Scope::parse(LAB_SCOPE).expect("scope");
        let decision = scope
            .authorize_at(
                "http://127.0.0.1:8080/api/users?id=1",
                "GET",
                ProbeClass::Passive,
                now(),
            )
            .expect("allowed");
        assert_eq!(decision.target, "loopback-lab");
        assert_eq!(decision.resolved, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        assert_eq!(decision.port, 8080);
        assert!((decision.max_rps() - 2.0).abs() < f64::EPSILON);
        assert_eq!(decision.pinned_sockets()[0].port(), 8080);
    }

    #[test]
    fn out_of_scope_prefix_and_port_fail_closed() {
        let scope = Scope::parse(LAB_SCOPE).expect("scope");
        let denied = scope
            .authorize_at("http://127.0.0.1:9090/", "GET", ProbeClass::Passive, now())
            .expect_err("wrong port");
        assert_eq!(denied.code(), "prefix_not_allowed");

        let denied = scope
            .authorize_at("https://example.com/", "GET", ProbeClass::Passive, now())
            .expect_err("out of scope");
        assert_eq!(denied.code(), "prefix_not_allowed");

        let denied = scope
            .authorize_at("file:///etc/passwd", "GET", ProbeClass::Passive, now())
            .expect_err("bad scheme");
        assert_eq!(denied.code(), "unsupported_scheme");

        let denied = scope
            .authorize_at(
                "http://user:pass@127.0.0.1:8080/",
                "GET",
                ProbeClass::Passive,
                now(),
            )
            .expect_err("credentials");
        assert_eq!(denied.code(), "credentials_in_url");
    }

    #[test]
    fn loopback_requires_flag_and_cidr() {
        let scope =
            Scope::parse(&LAB_SCOPE.replace("allow_loopback = true", "allow_loopback = false"))
                .expect("scope");
        let denied = scope
            .authorize_at("http://127.0.0.1:8080/", "GET", ProbeClass::Passive, now())
            .expect_err("loopback off");
        assert_eq!(denied.code(), "loopback_blocked");

        let no_cidr = LAB_SCOPE.replace("cidrs = [\"127.0.0.1/32\"]", "");
        // Removing the only CIDR would normally fail prefix coverage, so give
        // the target a public CIDR instead and keep the loopback prefix via domain.
        let no_cidr = no_cidr.replace("domains = [\"localhost\"]", "domains = [\"127.0.0.1\"]");
        let scope = Scope::parse(&no_cidr).expect("scope parses");
        let denied = scope
            .authorize_at("http://127.0.0.1:8080/", "GET", ProbeClass::Passive, now())
            .expect_err("loopback cidr missing");
        assert_eq!(denied.code(), "loopback_blocked");
    }

    #[test]
    fn metadata_and_private_targets_are_hard_blocked() {
        let scope = Scope::parse(LAB_SCOPE).expect("scope");
        let denied = scope
            .authorize_at(
                "http://169.254.169.254/latest/meta-data/",
                "GET",
                ProbeClass::Passive,
                now(),
            )
            .expect_err("imds");
        assert_eq!(denied.code(), "metadata_endpoint");

        let denied = scope
            .authorize_at(
                "http://metadata.google.internal/",
                "GET",
                ProbeClass::Passive,
                now(),
            )
            .expect_err("metadata host");
        assert_eq!(denied.code(), "metadata_endpoint");

        // Even when an operator allowlists the metadata endpoint explicitly,
        // the hard metadata check still wins.
        let risky = format!(
            "{LAB_SCOPE}\n\n[[targets]]\nname = \"imds\"\ndomains = [\"169.254.169.254\"]\ncidrs = [\"169.254.0.0/16\"]\nurl_prefixes = [\"http://169.254.169.254/\"]\n"
        );
        let scope = Scope::parse(&risky).expect("scope");
        let denied = scope
            .authorize_at(
                "http://169.254.169.254/latest/meta-data/",
                "GET",
                ProbeClass::Passive,
                now(),
            )
            .expect_err("imds hard block");
        assert_eq!(denied.code(), "metadata_endpoint");

        // Private address without explicit target CIDR is denied.
        let private_scope = r#"
schema_version = 1
engagement = "private-test"
mode = "active"
methods = ["GET"]
[[targets]]
name = "rfc1918"
domains = ["10.20.0.5"]
url_prefixes = ["http://10.20.0.5/"]
"#;
        let scope = Scope::parse(private_scope).expect("scope");
        let denied = scope
            .authorize_at("http://10.20.0.5/", "GET", ProbeClass::Passive, now())
            .expect_err("private without cidr");
        assert_eq!(denied.code(), "private_address_blocked");

        let explicit = private_scope.replace(
            "url_prefixes = [\"http://10.20.0.5/\"]",
            "cidrs = [\"10.20.0.5/32\"]\nurl_prefixes = [\"http://10.20.0.5/\"]",
        );
        let scope = Scope::parse(&explicit).expect("scope");
        let decision = scope
            .authorize_at("http://10.20.0.5/", "GET", ProbeClass::Passive, now())
            .expect("explicit private allowed");
        assert_eq!(decision.target, "rfc1918");
    }

    #[test]
    fn methods_paths_and_active_gates_are_enforced() {
        let scope = Scope::parse(LAB_SCOPE).expect("scope");
        let denied = scope
            .authorize_at(
                "http://127.0.0.1:8080/",
                "DELETE",
                ProbeClass::Passive,
                now(),
            )
            .expect_err("method not allowlisted");
        assert_eq!(denied.code(), "method_not_allowed");

        let denied = scope
            .authorize_at(
                "http://127.0.0.1:8080/admin/delete",
                "GET",
                ProbeClass::Passive,
                now(),
            )
            .expect_err("deny path");
        assert_eq!(denied.code(), "path_excluded");

        let denied = scope
            .authorize_at(
                "http://127.0.0.1:8080/admin/shutdown",
                "GET",
                ProbeClass::Passive,
                now(),
            )
            .expect_err("target excluded path");
        assert_eq!(denied.code(), "path_excluded");

        let denied = scope
            .authorize_at(
                "http://127.0.0.1:8080/api/%252e%252e/admin/secret",
                "GET",
                ProbeClass::Passive,
                now(),
            )
            .expect_err("double-encoded traversal");
        assert_eq!(denied.code(), "path_traversal");

        let passive = Scope::parse(&LAB_SCOPE.replace("mode = \"active\"", "mode = \"passive\""))
            .expect("scope");
        let denied = passive
            .authorize_at("http://127.0.0.1:8080/", "GET", ProbeClass::Active, now())
            .expect_err("active gate");
        assert_eq!(denied.code(), "active_mode_required");

        let no_deep = Scope::parse(&LAB_SCOPE.replace("allow_deep = true", "allow_deep = false"))
            .expect("scope");
        let denied = no_deep
            .authorize_at("http://127.0.0.1:8080/", "GET", ProbeClass::Deep, now())
            .expect_err("deep gate");
        assert_eq!(denied.code(), "deep_probe_not_allowed");
    }

    #[test]
    fn deny_list_and_time_window_apply() {
        let scope = Scope::parse(&LAB_SCOPE.replace(
            "domains = [\"*.internal\"]",
            "domains = [\"*.internal\", \"127.0.0.1\"]",
        ))
        .expect("scope");
        let denied = scope
            .authorize_at("http://127.0.0.1:8080/", "GET", ProbeClass::Passive, now())
            .expect_err("denied domain");
        assert_eq!(denied.code(), "denied_domain");

        // Top-level [window] must appear before [[targets]] in TOML.
        let windowed = "schema_version = 1\nengagement = \"w\"\nmode = \"active\"\nallow_loopback = true\nmethods = [\"GET\"]\n[window]\nnot_before = \"2026-12-24T00:00:00Z\"\nnot_after = \"2026-12-31T00:00:00Z\"\n[[targets]]\nname = \"lab\"\ncidrs = [\"127.0.0.1/32\"]\nurl_prefixes = [\"http://127.0.0.1:8080/\"]\n";
        let scope = Scope::parse(windowed).expect("window scope");
        let denied = scope
            .authorize_at("http://127.0.0.1:8080/", "GET", ProbeClass::Passive, now())
            .expect_err("before window");
        assert_eq!(denied.code(), "outside_time_window");
        let inside: jiff::Timestamp = "2026-12-25T00:00:00Z".parse().expect("ts");
        assert!(
            scope
                .authorize_at("http://127.0.0.1:8080/", "GET", ProbeClass::Passive, inside)
                .is_ok()
        );
    }

    #[test]
    fn wildcard_and_exact_domain_matching() {
        assert!(domain_matches("*.lab.example.test", "api.lab.example.test"));
        assert!(domain_matches("*.lab.example.test", "a.b.lab.example.test"));
        assert!(!domain_matches("*.lab.example.test", "lab.example.test"));
        assert!(!domain_matches(
            "*.lab.example.test",
            "evil-lab.example.test"
        ));
        assert!(domain_matches("lab.example.test", "lab.example.test"));
        assert!(!domain_matches("lab.example.test", "api.lab.example.test"));
        assert!(!is_valid_domain_pattern("*"));
        assert!(!is_valid_domain_pattern("a.*.example.test"));
        assert!(!is_valid_domain_pattern("-bad.example.test"));
    }

    #[test]
    fn ip_classification_covers_metadata_private_and_mapped() {
        assert_eq!(
            classify_ip("169.254.169.254".parse().unwrap()),
            IpClass::LinkLocal
        );
        assert_eq!(classify_ip("10.1.2.3".parse().unwrap()), IpClass::Private);
        assert_eq!(classify_ip("127.0.0.1".parse().unwrap()), IpClass::Loopback);
        assert_eq!(classify_ip("8.8.8.8".parse().unwrap()), IpClass::Public);
        assert_eq!(
            classify_ip("::ffff:127.0.0.1".parse().unwrap()),
            IpClass::Loopback
        );
        assert_eq!(classify_ip("fd00::1".parse().unwrap()), IpClass::Private);
        assert_eq!(classify_ip("fe80::1".parse().unwrap()), IpClass::LinkLocal);
        assert!(is_metadata_ip("169.254.169.254".parse().unwrap()));
        assert!(is_blocked_ip("192.168.1.1".parse().unwrap()));
        assert!(!is_blocked_ip("1.1.1.1".parse().unwrap()));
    }

    #[test]
    fn rate_limiter_spaces_requests_and_enforces_budget() {
        let limiter = RateLimiter::new(3);
        let start = Instant::now();
        let first = limiter.reserve("lab", 2.0, start).expect("first");
        assert_eq!(first.wait, Duration::ZERO);
        let second = limiter.reserve("lab", 2.0, start).expect("second");
        assert_eq!(second.wait, Duration::from_millis(500));
        let third = limiter
            .reserve("lab", 2.0, start + Duration::from_secs(1))
            .expect("third");
        assert_eq!(third.wait, Duration::ZERO);
        let denied = limiter
            .reserve("lab", 2.0, start + Duration::from_secs(2))
            .expect_err("budget");
        assert_eq!(denied.code(), "request_budget_exceeded");
    }

    #[test]
    fn trailing_dot_host_is_canonicalized_for_pinning() {
        let trailing_scope = r#"
schema_version = 1
engagement = "trailing-dot"
mode = "active"
allow_loopback = true
methods = ["GET"]
[[targets]]
name = "localhost-lab"
domains = ["localhost"]
cidrs = ["127.0.0.1/32", "::1/128"]
url_prefixes = ["http://localhost:8080/"]
"#;
        let scope = Scope::parse(trailing_scope).expect("scope");
        let decision = scope
            .authorize_at("http://localhost.:8080/", "GET", ProbeClass::Passive, now())
            .expect("trailing dot host allowed");
        assert_eq!(decision.host, "localhost");
        assert_eq!(decision.url, "http://localhost:8080/");
        assert!(!decision.resolved.is_empty());
    }

    #[test]
    fn ambiguous_paths_and_encoded_slashes_fail_closed() {
        let scope = Scope::parse(LAB_SCOPE).expect("scope");
        for raw in [
            "http://127.0.0.1:8080//admin/delete",
            "http://127.0.0.1:8080/%2fadmin/delete",
            "http://127.0.0.1:8080/admin/%2fdelete",
            "http://127.0.0.1:8080/%252fadmin/delete",
            "http://127.0.0.1:8080/%25252e%25252e/admin/delete",
        ] {
            let error = scope
                .authorize_at(raw, "GET", ProbeClass::Passive, now())
                .expect_err(raw);
            assert!(
                matches!(error.code(), "path_traversal" | "path_excluded"),
                "{raw}: {}",
                error.code()
            );
        }
        scope
            .authorize_at(
                "http://127.0.0.1:8080/api/users/42",
                "GET",
                ProbeClass::Passive,
                now(),
            )
            .expect("legitimate nested path stays allowed");
    }

    #[test]
    fn tunnel_and_translation_ipv6_ranges_are_non_public() {
        assert_eq!(
            classify_ip("2002:7f00:1::".parse().unwrap()),
            IpClass::OtherNonPublic
        );
        assert_eq!(
            classify_ip("2001:0000:4136:e378:8000:63bf:3fff:fdd2".parse().unwrap()),
            IpClass::OtherNonPublic
        );
        assert_eq!(
            classify_ip("64:ff9b::7f00:1".parse().unwrap()),
            IpClass::OtherNonPublic
        );
        assert_eq!(
            classify_ip("64:ff9b:1::a9fe:a9fe".parse().unwrap()),
            IpClass::OtherNonPublic
        );
        assert_eq!(
            classify_ip("2001:4860:4860::8888".parse().unwrap()),
            IpClass::Public
        );
    }

    #[test]
    fn tiny_rps_and_bad_engagement_are_rejected() {
        let tiny = LAB_SCOPE.replace("max_rps = 5.0", "max_rps = 0.0000001");
        assert!(matches!(
            Scope::parse(&tiny),
            Err(ScopeError::InvalidScope(_))
        ));
        let bad_engagement =
            LAB_SCOPE.replace("engagement = \"local-lab\"", "engagement = \"bad\\nname\"");
        assert!(matches!(
            Scope::parse(&bad_engagement),
            Err(ScopeError::InvalidScope(_))
        ));
        let limiter = RateLimiter::new(3);
        limiter.consume(2).expect("two units");
        assert_eq!(
            limiter.consume(2).expect_err("budget").code(),
            "request_budget_exceeded"
        );
        limiter.consume(1).expect("one unit left");
        assert!(limiter.consume(1).is_err());
    }

    #[test]
    fn percent_decoding_and_path_boundaries() {
        assert_eq!(percent_decode("/api/%2e%2e/%41"), "/api/../A");
        assert!(path_matches_prefix("/api/users", "/api"));
        assert!(path_matches_prefix("/api/users", "/api/"));
        assert!(!path_matches_prefix("/api2/users", "/api"));
        assert!(path_matches_prefix("/anything", "/"));
    }
}
