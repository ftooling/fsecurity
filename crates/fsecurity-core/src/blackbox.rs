// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Furkan Köykıran

//! Outside-in (black-box) authorized probe engine.
//!
//! Every request is authorized by the [`Scope`] immediately before a socket is
//! opened, rate limited through the shared [`RateLimiter`], sent with
//! redirects disabled and DNS pinned to the addresses that passed the scope
//! checks. Probes are non-destructive: passive checks issue single GET
//! requests, active checks add safe headers and exposure probes, and deep
//! checks require explicit `allow_deep = true` plus caller opt-in.

use std::io::Read as _;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use reqwest::blocking::Client;
use reqwest::redirect::Policy;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

use crate::VERSION;
use crate::findings::{Finding, FindingDraft, FindingSource, Severity, sort_findings};
use crate::scope::{ProbeClass, RateLimiter, Scope, ScopeDecision, ScopeError};

/// Synthetic browser origin used for CORS reflection probes.
pub const CORS_PROBE_ORIGIN: &str = "https://fsecurity-probe.example";
/// Synthetic external URL used for open redirect probes.
pub const REDIRECT_PROBE_URL: &str = "https://fsecurity-probe.example/";
/// Environment variable naming the baseline authentication header.
pub const BASELINE_HEADER_NAME_ENV: &str = "FSECURITY_BASELINE_HEADER_NAME";
/// Environment variable carrying the baseline authentication header value.
pub const BASELINE_HEADER_VALUE_ENV: &str = "FSECURITY_BASELINE_HEADER_VALUE";

/// Probe engine errors.
#[derive(Debug, Error)]
pub enum ProbeError {
    /// Scope Guard denied the request.
    #[error(transparent)]
    Scope(#[from] ScopeError),
    /// HTTP client construction or request failed.
    #[error("HTTP probe failed: {0}")]
    Http(String),
    /// TLS handshake or certificate inspection failed.
    #[error("TLS probe failed: {0}")]
    Tls(String),
}

impl ProbeError {
    /// Stable machine-readable error code.
    #[must_use]
    pub fn code(&self) -> &str {
        match self {
            Self::Scope(error) => error.code(),
            Self::Http(_) => "http_probe_failed",
            Self::Tls(_) => "tls_probe_failed",
        }
    }

    /// Serialize as `{"code": "...", "message": "..."}`.
    #[must_use]
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({ "code": self.code(), "message": self.to_string() })
    }
}

/// Options for [`probe_http_surface`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProbeOptions {
    /// Enable safe active checks (requires `mode = "active"`).
    pub active: bool,
    /// Enable deep checks (requires `mode = "active"` and `allow_deep = true`).
    pub deep: bool,
    /// Operator-marked protected path for authenticated baseline diffing.
    pub baseline_path: Option<String>,
}

/// Output of a probe run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProbeReport {
    /// Authorized root URL.
    pub url: String,
    /// Matched scope target name.
    pub target: String,
    /// Scope mode at probe time.
    pub mode: crate::scope::ScopeMode,
    /// Highest probe class requested.
    pub probe_class: ProbeClass,
    /// Findings discovered during the probe.
    pub findings: Vec<Finding>,
    /// Observed surface items for the ledger and panels.
    pub surface: Vec<crate::findings::SurfaceItem>,
    /// Names of checks that ran.
    pub checks_run: Vec<String>,
    /// Honest notes about skipped or limited checks.
    pub notes: Vec<String>,
    /// Wall-clock duration in milliseconds.
    pub duration_ms: u128,
}

struct Meta {
    module: &'static str,
    title: &'static str,
    severity: Severity,
    cwe: &'static str,
    owasp: &'static str,
    description: &'static str,
    remediation: &'static str,
}

impl Meta {
    fn draft(
        &self,
        asset: &str,
        location: Option<&str>,
        evidence: String,
        reproduction: Option<String>,
    ) -> FindingDraft {
        FindingDraft {
            title: self.title.to_string(),
            severity: self.severity,
            cvss: None,
            cvss_vector: None,
            cwe: Some(self.cwe.to_string()),
            owasp: Some(self.owasp.to_string()),
            asset: asset.to_string(),
            location: location.map(ToString::to_string),
            module: self.module.to_string(),
            source: FindingSource::Blackbox,
            description: self.description.to_string(),
            evidence,
            reproduction,
            remediation: self.remediation.to_string(),
        }
    }
}

#[derive(Debug, Clone)]
struct Fetched {
    url: String,
    method: String,
    status: u16,
    headers: Vec<(String, String)>,
    content_type: Option<String>,
    length: usize,
    body: String,
    truncated: bool,
}

impl Fetched {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    fn headers(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
            .collect()
    }

    fn has_header(&self, name: &str) -> bool {
        self.header(name).is_some()
    }
}

fn build_client(scope: &Scope, decision: &ScopeDecision) -> Result<Client, ProbeError> {
    let timeout = Duration::from_millis(scope.timeout_ms);
    let mut builder = Client::builder()
        .timeout(timeout)
        .connect_timeout(timeout.min(Duration::from_millis(5_000)))
        .redirect(Policy::none())
        .no_proxy()
        .user_agent(format!(
            "fsecurity/{VERSION} (authorized-security-audit; scope-bound)"
        ))
        .pool_max_idle_per_host(0)
        .danger_accept_invalid_certs(false);
    if decision.host.parse::<IpAddr>().is_err() {
        let sockets = decision.pinned_sockets();
        builder = builder.resolve_to_addrs(&decision.host, &sockets);
    }
    builder
        .build()
        .map_err(|error| ProbeError::Http(format!("client build failed: {error}")))
}

fn method_from_str(method: &str) -> Result<reqwest::Method, ProbeError> {
    reqwest::Method::from_bytes(method.as_bytes())
        .map_err(|error| ProbeError::Http(format!("invalid method `{method}`: {error}")))
}

fn send_authorized(
    scope: &Scope,
    limiter: &RateLimiter,
    raw_url: &str,
    method: &str,
    class: ProbeClass,
    extra_headers: &[(&str, &str)],
) -> Result<(ScopeDecision, Fetched), ProbeError> {
    let decision = scope.authorize(raw_url, method, class)?;
    limiter.acquire(&decision.target, decision.max_rps())?;
    let client = build_client(scope, &decision)?;
    let method_value = method_from_str(&decision.method)?;
    let mut request = client
        .request(method_value.clone(), &decision.url)
        .header("Accept", "*/*")
        .header("Accept-Encoding", "identity");
    for (name, value) in extra_headers {
        request = request.header(*name, *value);
    }
    let mut response = request.send().map_err(|error| {
        ProbeError::Http(format!(
            "{} {} failed: {}",
            decision.method,
            decision.url,
            sanitize_transport_error(&error.to_string())
        ))
    })?;
    let status = response.status().as_u16();
    let response_url = response.url().to_string();
    let headers: Vec<(String, String)> = response
        .headers()
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_string(),
                value.to_str().unwrap_or("<non-utf8>").to_string(),
            )
        })
        .collect();
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(ToString::to_string);
    let declared_length = response
        .headers()
        .get(reqwest::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<usize>().ok());
    let mut buffer = Vec::new();
    let limit = scope.max_body_bytes as u64;
    response
        .by_ref()
        .take(limit)
        .read_to_end(&mut buffer)
        .map_err(|error| ProbeError::Http(format!("reading body failed: {error}")))?;
    let length = declared_length.unwrap_or(buffer.len());
    let truncated = buffer.len() as u64 >= limit && length as u64 > limit;
    let body = String::from_utf8_lossy(&buffer).into_owned();
    let method_name = decision.method.clone();
    Ok((
        decision,
        Fetched {
            url: response_url,
            method: method_name,
            status,
            headers,
            content_type,
            length,
            body,
            truncated,
        },
    ))
}

fn sanitize_transport_error(message: &str) -> String {
    let mut cleaned = message.replace(['\n', '\r'], " ");
    if cleaned.len() > 200 {
        cleaned.truncate(200);
        cleaned.push_str("...");
    }
    cleaned
}

fn origin_with_path(base: &str, path: &str) -> Result<String, ProbeError> {
    let mut url = Url::parse(base).map_err(|error| ProbeError::Http(error.to_string()))?;
    url.set_path(path);
    url.set_query(None);
    url.set_fragment(None);
    Ok(url.to_string())
}

fn extract_title(body: &str) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    let start = lower.find("<title")?;
    let open_end = lower[start..].find('>')? + start + 1;
    let close = lower[open_end..].find("</title")? + open_end;
    let title = body
        .get(open_end..close)?
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if title.is_empty() {
        None
    } else {
        Some(title.chars().take(100).collect())
    }
}

fn emit(findings: &mut Vec<Finding>, draft: FindingDraft, now: &str) {
    if let Ok(finding) = Finding::build(draft, now) {
        findings.push(finding);
    }
}

// ---------------------------------------------------------------------------
// Header, cookie, CORS and error leakage checks
// ---------------------------------------------------------------------------

fn audit_headers(
    fetched: &Fetched,
    asset: &str,
    is_https: bool,
    now: &str,
    findings: &mut Vec<Finding>,
) {
    let reproduction = Some(format!("curl -sSI {}", fetched.url));
    let location = Some("response headers");
    let base_evidence = |detail: &str| {
        format!(
            "{} {} -> {}; {}",
            fetched.method, fetched.url, fetched.status, detail
        )
    };
    if !fetched.has_header("content-security-policy") {
        emit(
            findings,
            Meta {
                module: "http-headers",
                title: "Missing Content-Security-Policy header",
                severity: Severity::Medium,
                cwe: "CWE-693",
                owasp: "A05:2021",
                description: "The response has no Content-Security-Policy header, so injected scripts or external resource loads are not constrained.",
                remediation: "Define a restrictive Content-Security-Policy and roll it out in report-only mode first.",
            }
            .draft(asset, location, base_evidence("header content-security-policy is absent"), reproduction.clone()),
            now,
        );
    } else if let Some(csp) = fetched.header("content-security-policy") {
        let lower = csp.to_ascii_lowercase();
        if lower.contains("unsafe-inline") || lower.contains("unsafe-eval") {
            emit(
                findings,
                Meta {
                    module: "http-csp",
                    title: "Weak Content-Security-Policy directives",
                    severity: Severity::Low,
                    cwe: "CWE-693",
                    owasp: "A05:2021",
                    description: "The Content-Security-Policy permits `unsafe-inline` or `unsafe-eval`, weakening script injection defenses.",
                    remediation: "Replace inline scripts with nonce or hash based policies and remove `unsafe-eval`.",
                }
                .draft(asset, location, base_evidence(&format!("Content-Security-Policy: {}", truncate_text(csp, 180))), reproduction.clone()),
                now,
            );
        }
    }
    if fetched
        .header("x-content-type-options")
        .map(|value| !value.to_ascii_lowercase().contains("nosniff"))
        .unwrap_or(true)
    {
        emit(
            findings,
            Meta {
                module: "http-headers",
                title: "Missing X-Content-Type-Options: nosniff",
                severity: Severity::Low,
                cwe: "CWE-693",
                owasp: "A05:2021",
                description: "Without `X-Content-Type-Options: nosniff`, browsers may MIME-sniff responses into executable types.",
                remediation: "Send `X-Content-Type-Options: nosniff` on every response.",
            }
            .draft(asset, location, base_evidence("header x-content-type-options is missing or not nosniff"), reproduction.clone()),
            now,
        );
    }
    let csp_allows_frames = fetched
        .header("content-security-policy")
        .map(|value| value.to_ascii_lowercase().contains("frame-ancestors"))
        .unwrap_or(false);
    if !fetched.has_header("x-frame-options") && !csp_allows_frames {
        emit(
            findings,
            Meta {
                module: "http-headers",
                title: "Missing clickjacking protection",
                severity: Severity::Medium,
                cwe: "CWE-1021",
                owasp: "A05:2021",
                description: "Neither `X-Frame-Options` nor a CSP `frame-ancestors` directive is present, so the page can be framed by another origin.",
                remediation: "Set `Content-Security-Policy: frame-ancestors 'none'` or `X-Frame-Options: DENY`.",
            }
            .draft(asset, location, base_evidence("x-frame-options absent and no frame-ancestors directive"), reproduction.clone()),
            now,
        );
    }
    if is_https {
        match fetched.header("strict-transport-security") {
            None => emit(
                findings,
                Meta {
                    module: "http-headers",
                    title: "Missing Strict-Transport-Security header",
                    severity: Severity::Medium,
                    cwe: "CWE-319",
                    owasp: "A02:2021",
                    description: "HTTPS responses lack HSTS, allowing downgrade and cookie-hijacking attacks on the first request.",
                    remediation: "Send `Strict-Transport-Security: max-age=31536000; includeSubDomains`.",
                }
                .draft(asset, location, base_evidence("header strict-transport-security is absent"), reproduction.clone()),
                now,
            ),
            Some(hsts) => {
                let max_age = hsts
                    .split(';')
                    .filter_map(|part| part.trim().strip_prefix("max-age="))
                    .filter_map(|value| value.trim().parse::<u64>().ok())
                    .next()
                    .unwrap_or(0);
                if max_age < 15_552_000 {
                    emit(
                        findings,
                        Meta {
                            module: "http-hsts",
                            title: "Weak Strict-Transport-Security max-age",
                            severity: Severity::Low,
                            cwe: "CWE-319",
                            owasp: "A02:2021",
                            description: "The HSTS max-age is below 180 days.",
                            remediation: "Raise max-age to at least 31536000 seconds once HTTPS rollout is verified.",
                        }
                        .draft(asset, location, base_evidence(&format!("Strict-Transport-Security: {}", truncate_text(hsts, 120))), reproduction.clone()),
                        now,
                    );
                }
            }
        }
    }
    if !fetched.has_header("referrer-policy") {
        emit(
            findings,
            Meta {
                module: "http-headers",
                title: "Missing Referrer-Policy header",
                severity: Severity::Low,
                cwe: "CWE-693",
                owasp: "A05:2021",
                description: "Without a Referrer-Policy, full URLs (including tokens in paths or queries) may leak to third parties.",
                remediation: "Send `Referrer-Policy: strict-origin-when-cross-origin` or `no-referrer`.",
            }
            .draft(asset, location, base_evidence("header referrer-policy is absent"), reproduction.clone()),
            now,
        );
    }
    for banner in ["server", "x-powered-by"] {
        if let Some(value) = fetched.header(banner) {
            emit(
                findings,
                Meta {
                    module: "http-info-disclosure",
                    title: "Technology disclosure header present",
                    severity: Severity::Low,
                    cwe: "CWE-200",
                    owasp: "A05:2021",
                    description: "The response advertises server software or framework details that help an attacker match known exploits.",
                    remediation: "Remove or generalize `Server` and `X-Powered-By` headers at the proxy.",
                }
                .draft(
                    asset,
                    location,
                    base_evidence(&format!("{banner}: {}", truncate_text(value, 120))),
                    reproduction.clone(),
                ),
                now,
            );
        }
    }
    let acao = fetched.header("access-control-allow-origin");
    let acac = fetched
        .header("access-control-allow-credentials")
        .map(|value| value.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    if let Some(origin) = acao {
        if origin.trim() == "*" && acac {
            emit(
                findings,
                Meta {
                    module: "cors-misconfig",
                    title: "Permissive CORS policy with credentials",
                    severity: Severity::High,
                    cwe: "CWE-942",
                    owasp: "A05:2021",
                    description: "The response combines a wildcard CORS origin with credentials; reflected-origin variants of this policy let any site read authenticated responses.",
                    remediation: "Echo only explicitly allowlisted origins and never pair them with wildcard configuration.",
                }
                .draft(
                    asset,
                    location,
                    base_evidence("Access-Control-Allow-Origin: *; Access-Control-Allow-Credentials: true"),
                    reproduction.clone(),
                ),
                now,
            );
        } else if origin.trim() == "*" {
            emit(
                findings,
                Meta {
                    module: "cors-misconfig",
                    title: "Wildcard CORS policy",
                    severity: Severity::Low,
                    cwe: "CWE-942",
                    owasp: "A05:2021",
                    description: "Any origin can read unauthenticated responses from this endpoint.",
                    remediation: "Restrict CORS to known origins unless the resource is intentionally public.",
                }
                .draft(asset, location, base_evidence("Access-Control-Allow-Origin: *"), reproduction.clone()),
                now,
            );
        }
    }
    for cookie in fetched.headers("set-cookie") {
        let mut parts = cookie.split(';');
        let name = parts
            .next()
            .and_then(|pair| pair.split_once('='))
            .map(|(name, _)| name.trim().to_string())
            .unwrap_or_else(|| "cookie".to_string());
        let attributes: Vec<String> = parts.map(|part| part.trim().to_ascii_lowercase()).collect();
        let has = |prefix: &str| attributes.iter().any(|attr| attr.starts_with(prefix));
        let evidence = format!(
            "Set-Cookie: {name}=<redacted>; {}",
            attributes
                .iter()
                .filter(|attr| !attr.is_empty() && !attr.contains('='))
                .cloned()
                .collect::<Vec<_>>()
                .join("; ")
        );
        let cookie_location = format!("Set-Cookie: {name}");
        let cookie_repro = Some(format!("curl -sSI {}", fetched.url));
        if !has("httponly") {
            emit(
                findings,
                Meta {
                    module: "cookie-flags",
                    title: "Cookie missing HttpOnly flag",
                    severity: Severity::Medium,
                    cwe: "CWE-1004",
                    owasp: "A05:2021",
                    description: "A cookie is readable from JavaScript, so any XSS can exfiltrate the session.",
                    remediation: "Add `HttpOnly` to every session and authentication cookie.",
                }
                .draft(asset, Some(&cookie_location), evidence.clone(), cookie_repro.clone()),
                now,
            );
        }
        if !has("samesite") {
            emit(
                findings,
                Meta {
                    module: "cookie-flags",
                    title: "Cookie missing SameSite attribute",
                    severity: Severity::Low,
                    cwe: "CWE-1275",
                    owasp: "A05:2021",
                    description: "A cookie without SameSite may be sent on cross-site requests, increasing CSRF exposure.",
                    remediation: "Set `SameSite=Lax` or `SameSite=Strict` on cookies.",
                }
                .draft(asset, Some(&cookie_location), evidence.clone(), cookie_repro.clone()),
                now,
            );
        }
        if is_https && !has("secure") {
            emit(
                findings,
                Meta {
                    module: "cookie-flags",
                    title: "Cookie missing Secure flag",
                    severity: Severity::Medium,
                    cwe: "CWE-614",
                    owasp: "A05:2021",
                    description: "A cookie set over HTTPS without `Secure` can be sent over plaintext HTTP.",
                    remediation: "Add `Secure` to every cookie.",
                }
                .draft(asset, Some(&cookie_location), evidence, cookie_repro),
                now,
            );
        }
    }
}

fn truncate_text(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        let mut output: String = text.chars().take(max.saturating_sub(3)).collect();
        output.push_str("...");
        output
    }
}

fn detect_error_leakage(body: &str) -> Option<&'static str> {
    let lower = body.to_ascii_lowercase();
    const MARKERS: &[(&str, &str)] = &[
        ("traceback (most recent call last)", "Python traceback"),
        ("werkzeug debugger", "Werkzeug debugger"),
        ("stack trace", "stack trace"),
        ("stacktrace", "stack trace"),
        ("sqlstate[", "SQLSTATE error"),
        ("you have an error in your sql syntax", "SQL syntax error"),
        ("fatal error:", "PHP fatal error"),
        ("panic at ", "Rust panic message"),
        ("at java.", "Java stack frame"),
        ("exception in thread", "Java exception"),
    ];
    MARKERS
        .iter()
        .find(|(marker, _)| lower.contains(marker))
        .map(|(_, label)| *label)
}

fn check_error_leakage(
    fetched: &Fetched,
    asset: &str,
    now: &str,
    findings: &mut Vec<Finding>,
) -> Option<&'static str> {
    let marker = detect_error_leakage(&fetched.body)?;
    emit(
        findings,
        Meta {
            module: "error-leakage",
            title: "Error details leaked in response body",
            severity: Severity::Medium,
            cwe: "CWE-209",
            owasp: "A05:2021",
            description: "The response body contains internal error details such as a stack trace or database error, which help map internals and may expose data.",
            remediation: "Return generic error messages and log detailed diagnostics server-side only.",
        }
        .draft(
            asset,
            Some("response body"),
            format!(
                "{} {} -> {}; body contains a {marker}",
                fetched.method, fetched.url, fetched.status
            ),
            Some(format!("curl -sS {}", fetched.url)),
        ),
        now,
    );
    Some(marker)
}

fn cors_reflection(
    scope: &Scope,
    limiter: &RateLimiter,
    url: &str,
    now: &str,
    findings: &mut Vec<Finding>,
) -> Result<String, ProbeError> {
    let (decision, fetched) = send_authorized(
        scope,
        limiter,
        url,
        "GET",
        ProbeClass::Active,
        &[("Origin", CORS_PROBE_ORIGIN)],
    )?;
    let acao = fetched.header("access-control-allow-origin").map(str::trim);
    let acac = fetched
        .header("access-control-allow-credentials")
        .map(|value| value.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let asset = &decision.url;
    let evidence = |allow_origin: &str, credentials: bool| {
        format!(
            "GET {} with Origin: {CORS_PROBE_ORIGIN} -> {}; Access-Control-Allow-Origin: {allow_origin}; Access-Control-Allow-Credentials: {credentials}",
            decision.url, fetched.status
        )
    };
    let reproduction = Some(format!(
        "curl -sSI -H 'Origin: {CORS_PROBE_ORIGIN}' {}",
        decision.url
    ));
    match acao {
        Some(origin) if origin == CORS_PROBE_ORIGIN && acac => {
            emit(
                findings,
                Meta {
                    module: "cors-reflection",
                    title: "Reflected CORS origin with credentials enabled",
                    severity: Severity::High,
                    cwe: "CWE-942",
                    owasp: "A05:2021",
                    description: "The server reflects an arbitrary Origin header and enables credentials, so any website can read authenticated responses from this endpoint.",
                    remediation: "Validate Origin against a strict allowlist and never reflect arbitrary origins with credentials.",
                }
                .draft(asset, Some("CORS response headers"), evidence(origin, true), reproduction),
                now,
            );
            Ok("CORS origin reflected with credentials".to_string())
        }
        Some(origin) if origin == CORS_PROBE_ORIGIN => {
            emit(
                findings,
                Meta {
                    module: "cors-reflection",
                    title: "Reflected CORS origin",
                    severity: Severity::Medium,
                    cwe: "CWE-942",
                    owasp: "A05:2021",
                    description: "The server reflects an arbitrary Origin header in Access-Control-Allow-Origin.",
                    remediation: "Validate Origin against a strict allowlist.",
                }
                .draft(asset, Some("CORS response headers"), evidence(origin, false), reproduction),
                now,
            );
            Ok("CORS origin reflected".to_string())
        }
        Some("*") if acac => {
            emit(
                findings,
                Meta {
                    module: "cors-misconfig",
                    title: "Permissive CORS policy with credentials",
                    severity: Severity::High,
                    cwe: "CWE-942",
                    owasp: "A05:2021",
                    description: "The response combines a wildcard CORS origin with credentials.",
                    remediation: "Never combine wildcard origins with credentials; use an explicit allowlist.",
                }
                .draft(asset, Some("CORS response headers"), evidence("*", true), reproduction),
                now,
            );
            Ok("wildcard CORS with credentials".to_string())
        }
        Some(origin) => Ok(format!(
            "CORS origin not reflected (allow-origin: {})",
            truncate_text(origin, 160)
        )),
        None => Ok("no CORS headers on response".to_string()),
    }
}

/// Standalone active CORS header check for the MCP `check_cors_headers` tool.
///
/// # Errors
///
/// Returns [`ProbeError`] when the Scope Guard denies the URL or the request
/// fails.
pub fn check_cors_headers(
    scope: &Scope,
    limiter: &RateLimiter,
    url: &str,
) -> Result<ProbeReport, ProbeError> {
    let started = Instant::now();
    let decision = scope.authorize(url, "GET", ProbeClass::Active)?;
    let now = jiff::Timestamp::now().to_string();
    let mut findings = Vec::new();
    let mut notes = Vec::new();
    let summary = cors_reflection(scope, limiter, url, &now, &mut findings)?;
    notes.push(summary);
    sort_findings(&mut findings);
    Ok(ProbeReport {
        url: decision.url,
        target: decision.target,
        mode: decision.mode,
        probe_class: ProbeClass::Active,
        findings,
        surface: Vec::new(),
        checks_run: vec!["cors_reflection".to_string()],
        notes,
        duration_ms: started.elapsed().as_millis(),
    })
}

// ---------------------------------------------------------------------------
// Active exposure and deep checks
// ---------------------------------------------------------------------------

fn looks_like_dotenv(body: &str) -> bool {
    let mut assignments = 0;
    for line in body.lines().take(60) {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('<') {
            continue;
        }
        if let Some((key, _)) = trimmed.split_once('=')
            && !key.is_empty()
            && key.len() <= 64
            && key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            && key.bytes().any(|byte| byte.is_ascii_uppercase())
        {
            assignments += 1;
        }
    }
    assignments >= 2
}

fn redacted_dotenv_keys(body: &str) -> String {
    let mut keys = Vec::new();
    for line in body.lines().take(30) {
        let trimmed = line.trim();
        if let Some((key, value)) = trimmed.split_once('=')
            && !key.is_empty()
            && key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            keys.push(format!("{key}=<redacted len={}>", value.len()));
        }
    }
    keys.join(", ")
}

fn run_exposure_probes(
    scope: &Scope,
    limiter: &RateLimiter,
    base_url: &str,
    now: &str,
    findings: &mut Vec<Finding>,
    surface: &mut Vec<crate::findings::SurfaceItem>,
    notes: &mut Vec<String>,
) {
    let candidates = [
        ("/.env", "exposure_dotenv"),
        ("/debug", "exposure_debug"),
        ("/server-status", "exposure_status"),
        ("/actuator/env", "exposure_actuator"),
    ];
    for (path, kind) in candidates {
        let candidate = match origin_with_path(base_url, path) {
            Ok(value) => value,
            Err(error) => {
                notes.push(format!("exposure probe {path} skipped: {error}"));
                continue;
            }
        };
        let (decision, fetched) =
            match send_authorized(scope, limiter, &candidate, "GET", ProbeClass::Active, &[]) {
                Ok(pair) => pair,
                Err(ProbeError::Scope(error)) => {
                    notes.push(format!(
                        "exposure probe {path} skipped by scope: {}",
                        error.code()
                    ));
                    continue;
                }
                Err(error) => {
                    notes.push(format!(
                        "exposure probe {path} failed: {}",
                        truncate_text(&error.to_string(), 160)
                    ));
                    continue;
                }
            };
        if fetched.status != 200 {
            continue;
        }
        let asset = &decision.url;
        let reproduction = Some(format!("curl -sS {}", decision.url));
        let lower = fetched.body.to_ascii_lowercase();
        let mut exposed = false;
        match kind {
            "exposure_dotenv" if looks_like_dotenv(&fetched.body) => {
                exposed = true;
                emit(
                    findings,
                    Meta {
                        module: "exposure-dotenv",
                        title: "Exposed .env file",
                        severity: Severity::High,
                        cwe: "CWE-538",
                        owasp: "A05:2021",
                        description: "A dotenv configuration file is publicly served. It commonly contains database passwords, API keys and signing secrets.",
                        remediation: "Remove the file from the web root, block dotfiles at the proxy and rotate every exposed secret.",
                    }
                    .draft(
                        asset,
                        Some(&format!("GET {path}")),
                        format!(
                            "GET {} -> 200 {} bytes; keys (values redacted): {}",
                            decision.url,
                            fetched.length,
                            truncate_text(&redacted_dotenv_keys(&fetched.body), 260)
                        ),
                        reproduction,
                    ),
                    now,
                );
            }
            "exposure_debug" => {
                let markers = [
                    "traceback",
                    "werkzeug debugger",
                    "stack trace",
                    "debug mode",
                    "xdebug",
                    "whoops",
                ];
                if let Some(marker) = markers.iter().find(|marker| lower.contains(**marker)) {
                    exposed = true;
                    emit(
                        findings,
                        Meta {
                            module: "exposure-debug",
                            title: "Debug endpoint exposes error details",
                            severity: Severity::High,
                            cwe: "CWE-215",
                            owasp: "A05:2021",
                            description: "A debug endpoint returns stack traces or interactive debugger output, exposing internals and sometimes code execution.",
                            remediation: "Disable debug mode in deployed environments and restrict diagnostic endpoints.",
                        }
                        .draft(
                            asset,
                            Some("GET /debug"),
                            format!(
                                "GET {} -> 200 {} bytes; body contains `{marker}`",
                                decision.url,
                                fetched.length
                            ),
                            reproduction,
                        ),
                        now,
                    );
                }
            }
            "exposure_status"
                if lower.contains("server status") || lower.contains("server-status") =>
            {
                exposed = true;
                emit(
                    findings,
                    Meta {
                        module: "exposure-server-status",
                        title: "Server status endpoint exposed",
                        severity: Severity::Medium,
                        cwe: "CWE-200",
                        owasp: "A05:2021",
                        description: "A server status page reveals worker state, recent requests or internal paths.",
                        remediation: "Restrict status endpoints to loopback or authenticated administrators.",
                    }
                    .draft(
                        asset,
                        Some("GET /server-status"),
                        format!("GET {} -> 200; server status page is reachable", decision.url),
                        reproduction,
                    ),
                    now,
                );
            }
            "exposure_actuator"
                if lower.contains("\"propertysources\"")
                    || lower.contains("\"activeprofiles\"") =>
            {
                exposed = true;
                emit(
                    findings,
                    Meta {
                        module: "exposure-actuator",
                        title: "Spring Actuator env endpoint exposed",
                        severity: Severity::High,
                        cwe: "CWE-200",
                        owasp: "A05:2021",
                        description: "Spring Boot Actuator environment data is publicly reachable and often leaks datasource URLs, credentials and configuration.",
                        remediation: "Expose actuator endpoints only on the management port behind authentication.",
                    }
                    .draft(
                        asset,
                        Some("GET /actuator/env"),
                        format!("GET {} -> 200; actuator env JSON is reachable", decision.url),
                        reproduction,
                    ),
                    now,
                );
            }
            _ => {}
        }
        surface.push(crate::findings::SurfaceItem {
            url: decision.url.clone(),
            method: "GET".to_string(),
            status: Some(fetched.status),
            content_type: fetched.content_type.clone(),
            length: Some(fetched.length),
            kind: "exposure".to_string(),
            notes: format!(
                "{path}: {}",
                if exposed {
                    "exposed"
                } else {
                    "reachable, no matched signature"
                }
            ),
            observed_at: now.to_string(),
        });
    }
}

fn open_redirect_probe(
    scope: &Scope,
    limiter: &RateLimiter,
    base_url: &str,
    now: &str,
    findings: &mut Vec<Finding>,
    notes: &mut Vec<String>,
) {
    let Ok(mut candidate) = Url::parse(base_url) else {
        return;
    };
    candidate
        .query_pairs_mut()
        .append_pair("next", REDIRECT_PROBE_URL);
    let candidate = candidate.to_string();
    let (decision, fetched) =
        match send_authorized(scope, limiter, &candidate, "GET", ProbeClass::Deep, &[]) {
            Ok(pair) => pair,
            Err(ProbeError::Scope(error)) => {
                notes.push(format!(
                    "open redirect probe skipped by scope: {}",
                    error.code()
                ));
                return;
            }
            Err(error) => {
                notes.push(format!(
                    "open redirect probe failed: {}",
                    truncate_text(&error.to_string(), 160)
                ));
                return;
            }
        };
    if !(300..400).contains(&fetched.status) {
        notes.push("open redirect probe: no redirect response".to_string());
        return;
    }
    let Some(location) = fetched.header("location") else {
        notes.push("open redirect probe: redirect without Location header".to_string());
        return;
    };
    let Ok(request_url) = Url::parse(&decision.url) else {
        return;
    };
    let Ok(target) = request_url.join(location) else {
        notes.push("open redirect probe: unparseable Location header".to_string());
        return;
    };
    let request_host = request_url.host_str().unwrap_or_default();
    let target_host = target.host_str().unwrap_or_default();
    if matches!(target.scheme(), "http" | "https")
        && !target_host.eq_ignore_ascii_case(request_host)
    {
        emit(
            findings,
            Meta {
                module: "open-redirect",
                title: "Open redirect via next parameter",
                severity: Severity::High,
                cwe: "CWE-601",
                owasp: "A01:2021",
                description: "The endpoint redirects to an attacker-supplied external URL through the `next` parameter, enabling phishing and OAuth token theft.",
                remediation: "Allowlist redirect destinations or require relative paths only.",
            }
            .draft(
                &decision.url,
                Some("query parameter: next"),
                format!(
                    "GET {} -> {}; Location: {} (external host {})",
                    decision.url, fetched.status, truncate_text(location, 160), target_host
                ),
                Some(format!("curl -sSI '{}'", decision.url)),
            ),
            now,
        );
    } else {
        notes.push("open redirect probe: redirect stays on the same host".to_string());
    }
}

fn method_policy_probe(
    scope: &Scope,
    limiter: &RateLimiter,
    base_url: &str,
    now: &str,
    findings: &mut Vec<Finding>,
    notes: &mut Vec<String>,
) {
    let (decision, fetched) =
        match send_authorized(scope, limiter, base_url, "OPTIONS", ProbeClass::Deep, &[]) {
            Ok(pair) => pair,
            Err(ProbeError::Scope(error)) => {
                notes.push(format!(
                    "method policy probe skipped by scope: {}",
                    error.code()
                ));
                return;
            }
            Err(error) => {
                notes.push(format!(
                    "method policy probe failed: {}",
                    truncate_text(&error.to_string(), 160)
                ));
                return;
            }
        };
    let allow = fetched
        .header("allow")
        .unwrap_or_default()
        .to_ascii_uppercase();
    let advertised: Vec<&str> = allow
        .split(',')
        .map(str::trim)
        .filter(|method| !method.is_empty())
        .collect();
    if advertised.is_empty() {
        notes.push("method policy probe: no Allow header advertised".to_string());
        return;
    }
    notes.push(format!(
        "method policy probe: Allow header lists {}",
        advertised.join(", ")
    ));
    if !advertised.contains(&"TRACE") {
        return;
    }
    emit(
        findings,
        Meta {
            module: "method-tampering",
            title: "TRACE method advertised in Allow header",
            severity: Severity::Low,
            cwe: "CWE-693",
            owasp: "A05:2021",
            description: "The server advertises the TRACE method, which has historically enabled Cross-Site Tracing (XST) when combined with script access.",
            remediation: "Disable TRACE at the server or reverse proxy and restrict the Allow header.",
        }
        .draft(
            &decision.url,
            Some("Allow header"),
            format!("OPTIONS {} -> {}; Allow: {}", decision.url, fetched.status, truncate_text(&allow, 160)),
            Some(format!("curl -sSI -X OPTIONS {}", decision.url)),
        ),
        now,
    );
    if scope.methods.contains("TRACE") {
        match send_authorized(scope, limiter, base_url, "TRACE", ProbeClass::Deep, &[]) {
            Ok((trace_decision, trace)) => {
                notes.push(format!(
                    "method policy probe: TRACE returned {}",
                    trace.status
                ));
                if trace.status == 200 {
                    emit(
                        findings,
                        Meta {
                            module: "method-tampering",
                            title: "HTTP TRACE method enabled",
                            severity: Severity::High,
                            cwe: "CWE-693",
                            owasp: "A05:2021",
                            description: "The TRACE method returns 200 and can echo request headers including cookies in Cross-Site Tracing scenarios.",
                            remediation: "Disable TRACE and other unused verbs at the server or proxy.",
                        }
                        .draft(
                            &trace_decision.url,
                            Some("HTTP method: TRACE"),
                            format!("TRACE {} -> 200", trace_decision.url),
                            Some(format!("curl -sS -X TRACE {}", trace_decision.url)),
                        ),
                        now,
                    );
                }
            }
            Err(error) => notes.push(format!(
                "TRACE probe skipped: {}",
                truncate_text(&error.to_string(), 120)
            )),
        }
    }
}

fn word_set(text: &str) -> std::collections::BTreeSet<String> {
    text.split(|ch: char| ch.is_whitespace() || ch == '<' || ch == '>' || ch == '"')
        .filter(|word| !word.is_empty())
        .map(ToString::to_string)
        .collect()
}

/// Jaccard similarity of whitespace/tag-delimited words in two bodies.
#[must_use]
pub fn body_similarity(first: &str, second: &str) -> f64 {
    let left = word_set(first);
    let right = word_set(second);
    if left.is_empty() && right.is_empty() {
        return 1.0;
    }
    let intersection = left.intersection(&right).count() as f64;
    let union = left.union(&right).count() as f64;
    if union == 0.0 {
        1.0
    } else {
        intersection / union
    }
}

/// Compare anonymous and authenticated responses to an operator-marked protected path.
#[allow(clippy::too_many_arguments)]
fn baseline_diff_probe(
    scope: &Scope,
    limiter: &RateLimiter,
    base_url: &str,
    path: &str,
    now: &str,
    findings: &mut Vec<Finding>,
    notes: &mut Vec<String>,
) {
    let candidate = match origin_with_path(base_url, path) {
        Ok(value) => value,
        Err(error) => {
            notes.push(format!("baseline diff skipped: {error}"));
            return;
        }
    };
    let header_name = std::env::var(BASELINE_HEADER_NAME_ENV)
        .ok()
        .filter(|value| !value.trim().is_empty());
    let header_value = std::env::var(BASELINE_HEADER_VALUE_ENV)
        .ok()
        .filter(|value| !value.trim().is_empty());
    let (Some(header_name), Some(header_value)) = (header_name, header_value) else {
        notes.push(format!(
            "baseline diff skipped: set {BASELINE_HEADER_NAME_ENV} and {BASELINE_HEADER_VALUE_ENV} to compare anonymous and authenticated responses"
        ));
        return;
    };
    let valid_name = !header_name.is_empty()
        && header_name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-');
    if !valid_name || header_value.contains(['\r', '\n']) {
        notes.push("baseline diff skipped: invalid baseline header configuration".to_string());
        return;
    }
    let (anonymous_decision, anonymous) =
        match send_authorized(scope, limiter, &candidate, "GET", ProbeClass::Deep, &[]) {
            Ok(pair) => pair,
            Err(ProbeError::Scope(error)) => {
                notes.push(format!("baseline diff skipped by scope: {}", error.code()));
                return;
            }
            Err(error) => {
                notes.push(format!(
                    "baseline diff failed: {}",
                    truncate_text(&error.to_string(), 160)
                ));
                return;
            }
        };
    let (_auth_decision, authenticated) = match send_authorized(
        scope,
        limiter,
        &candidate,
        "GET",
        ProbeClass::Deep,
        &[(&header_name, &header_value)],
    ) {
        Ok(pair) => pair,
        Err(error) => {
            notes.push(format!(
                "baseline diff authenticated request failed: {}",
                truncate_text(&error.to_string(), 160)
            ));
            return;
        }
    };
    let similarity = body_similarity(&anonymous.body, &authenticated.body);
    notes.push(format!(
        "baseline diff {path}: anonymous {} ({} bytes), authenticated {} ({} bytes), similarity {:.2}",
        anonymous.status, anonymous.length, authenticated.status, authenticated.length, similarity
    ));
    if anonymous.status == 200
        && (200..300).contains(&authenticated.status)
        && anonymous.length >= 32
        && similarity >= 0.9
    {
        emit(
            findings,
            Meta {
                module: "auth-baseline",
                title: "Protected resource returns identical content without authentication",
                severity: Severity::High,
                cwe: "CWE-306",
                owasp: "A07:2021",
                description: "An operator-marked protected path responds with the same successful content with and without credentials, indicating a missing or ineffective authorization check.",
                remediation: "Enforce authentication and authorization on the server for the protected path and add a regression test with an anonymous client.",
            }
            .draft(
                &anonymous_decision.url,
                Some("operator-marked protected path"),
                format!(
                    "GET {path} anonymous: {} ({} bytes); with {} header: {} ({} bytes); body similarity {:.2}",
                    anonymous.status, anonymous.length, header_name, authenticated.status, authenticated.length, similarity
                ),
                Some(format!(
                    "{BASELINE_HEADER_NAME_ENV}=<name> {BASELINE_HEADER_VALUE_ENV}=<redacted> fsecurity probe {} --deep --baseline-path {path}",
                    base_url
                )),
            ),
            now,
        );
    }
}

// ---------------------------------------------------------------------------
// TLS hygiene
// ---------------------------------------------------------------------------

/// Parsed summary of an X.509 end-entity certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct X509Summary {
    /// Subject common name.
    pub subject: String,
    /// Issuer common name.
    pub issuer: String,
    /// `notBefore` timestamp (RFC 3339) when parseable.
    pub not_before: Option<String>,
    /// `notAfter` timestamp (RFC 3339) when parseable.
    pub not_after: Option<String>,
    /// Whether issuer and subject DN encodings are identical.
    pub self_issued: bool,
    /// SHA-256 of the DER certificate.
    pub fingerprint_sha256: String,
    /// DER length in bytes.
    pub der_len: usize,
}

/// Output of a TLS hygiene probe.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TlsReport {
    /// Host name.
    pub host: String,
    /// TCP port.
    pub port: u16,
    /// Whether the TLS handshake completed successfully.
    pub handshake_ok: bool,
    /// Certificate verification error when validation failed.
    pub verification_error: Option<String>,
    /// Parsed end-entity certificate.
    pub cert: Option<X509Summary>,
}

#[derive(Debug)]
struct CapturedCert {
    summary: Option<X509Summary>,
    verification_error: Option<String>,
}

#[derive(Debug)]
struct CapturingVerifier {
    inner: Arc<WebPkiServerVerifier>,
    captured: Mutex<CapturedCert>,
}

impl ServerCertVerifier for CapturingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let summary = parse_x509_summary(end_entity.as_ref());
        let result = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        );
        if let Ok(mut captured) = self.captured.lock() {
            captured.summary = summary;
            if let Err(error) = &result {
                captured.verification_error = Some(format!("{error:?}"));
            }
        }
        result
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

fn read_tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *data.first()?;
    let first_length = *data.get(1)?;
    let (length, header_len) = if first_length & 0x80 == 0 {
        (first_length as usize, 2)
    } else {
        let count = (first_length & 0x7f) as usize;
        if count == 0 || count > 4 || data.len() < 2 + count {
            return None;
        }
        let mut length = 0usize;
        for byte in &data[2..2 + count] {
            length = (length << 8) | usize::from(*byte);
        }
        (length, 2 + count)
    };
    let end = header_len.checked_add(length)?;
    let value = data.get(header_len..end)?;
    let rest = data.get(end..)?;
    Some((tag, value, rest))
}

fn parse_children(mut sequence: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let mut children = Vec::new();
    while !sequence.is_empty() {
        let (tag, value, rest) = read_tlv(sequence)?;
        children.push((tag, value));
        sequence = rest;
    }
    Some(children)
}

fn parse_name_cn(name_sequence: &[u8]) -> String {
    let Some(rdns) = parse_children(name_sequence) else {
        return String::new();
    };
    let mut fallback = String::new();
    for (_, set_value) in rdns {
        let Some(attributes) = parse_children(set_value) else {
            continue;
        };
        for (_, attribute_value) in attributes {
            let Some(fields) = parse_children(attribute_value) else {
                continue;
            };
            if fields.len() < 2 {
                continue;
            }
            let oid = fields[0].1;
            let value = String::from_utf8_lossy(fields[1].1).into_owned();
            if oid == [0x55, 0x04, 0x03] {
                return value;
            }
            if oid == [0x55, 0x04, 0x0a] && fallback.is_empty() {
                fallback = value;
            }
        }
    }
    fallback
}

fn parse_cert_time(tag: u8, value: &[u8]) -> Option<jiff::Timestamp> {
    let text = std::str::from_utf8(value).ok()?;
    if !text.ends_with('Z') {
        return None;
    }
    let (year, rest) = match tag {
        0x17 => {
            if text.len() != 13 {
                return None;
            }
            let yy: i32 = text.get(0..2)?.parse().ok()?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, text.get(2..)?)
        }
        0x18 => {
            if text.len() != 15 {
                return None;
            }
            let year: i32 = text.get(0..4)?.parse().ok()?;
            (year, text.get(4..)?)
        }
        _ => return None,
    };
    let rest = rest.strip_suffix('Z')?;
    let month: u32 = rest.get(0..2)?.parse().ok()?;
    let day: u32 = rest.get(2..4)?.parse().ok()?;
    let hour: u32 = rest.get(4..6)?.parse().ok()?;
    let minute: u32 = rest.get(6..8)?.parse().ok()?;
    let second: u32 = rest.get(8..10)?.parse().ok()?;
    let rfc3339 = format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z");
    rfc3339.parse::<jiff::Timestamp>().ok()
}

/// Parse subject, issuer, validity and fingerprint from an X.509 DER certificate.
#[must_use]
pub fn parse_x509_summary(der: &[u8]) -> Option<X509Summary> {
    let (tag, cert_value, _) = read_tlv(der)?;
    if tag != 0x30 {
        return None;
    }
    let cert_children = parse_children(cert_value)?;
    let tbs = cert_children.first()?;
    if tbs.0 != 0x30 {
        return None;
    }
    let fields = parse_children(tbs.1)?;
    let mut index = 0;
    if fields.get(index).map(|field| field.0) == Some(0xA0) {
        index += 1;
    }
    // serialNumber (INTEGER), signature (SEQUENCE)
    if fields.get(index).map(|field| field.0) != Some(0x02) {
        return None;
    }
    index += 2;
    let issuer = fields.get(index)?;
    let validity = fields.get(index + 1)?;
    let subject = fields.get(index + 2)?;
    if issuer.0 != 0x30 || validity.0 != 0x30 || subject.0 != 0x30 {
        return None;
    }
    let validity_fields = parse_children(validity.1)?;
    let not_before = validity_fields
        .first()
        .and_then(|(time_tag, value)| parse_cert_time(*time_tag, value));
    let not_after = validity_fields
        .get(1)
        .and_then(|(time_tag, value)| parse_cert_time(*time_tag, value));
    Some(X509Summary {
        subject: parse_name_cn(subject.1),
        issuer: parse_name_cn(issuer.1),
        not_before: not_before.map(|time| time.to_string()),
        not_after: not_after.map(|time| time.to_string()),
        self_issued: issuer.1 == subject.1,
        fingerprint_sha256: crate::sha256_hex(der),
        der_len: der.len(),
    })
}

#[allow(clippy::too_many_arguments)]
fn tls_findings(
    asset: &str,
    cert: Option<&X509Summary>,
    verification_error: Option<&str>,
    handshake_error: Option<&str>,
    now: jiff::Timestamp,
    findings: &mut Vec<Finding>,
) {
    let now_text = now.to_string();
    let reproduction = Some(format!(
        "openssl s_client -connect {asset} -showcerts </dev/null"
    ));
    let Some(cert) = cert else {
        if let Some(error) = handshake_error {
            emit(
                findings,
                Meta {
                    module: "tls-hygiene",
                    title: "TLS handshake failed",
                    severity: Severity::Medium,
                    cwe: "CWE-295",
                    owasp: "A02:2021",
                    description: "The TLS handshake did not complete, so clients cannot establish a trusted encrypted channel.",
                    remediation: "Verify the listener configuration, certificate chain and supported protocol versions.",
                }
                .draft(
                    asset,
                    Some("TLS handshake"),
                    format!("TLS handshake with {asset} failed: {}", truncate_text(error, 180)),
                    reproduction,
                ),
                &now_text,
            );
        }
        return;
    };
    let fingerprint_evidence = format!(
        "subject={} issuer={} not_before={} not_after={} self_issued={} sha256={}",
        cert.subject,
        cert.issuer,
        cert.not_before.as_deref().unwrap_or("unknown"),
        cert.not_after.as_deref().unwrap_or("unknown"),
        cert.self_issued,
        cert.fingerprint_sha256
    );
    if let Some(error) = verification_error {
        let hostname = error.to_ascii_lowercase().contains("notvalidforname");
        emit(
            findings,
            Meta {
                module: "tls-hygiene",
                title: if hostname {
                    "TLS certificate hostname mismatch"
                } else {
                    "TLS certificate chain failed validation"
                },
                severity: Severity::High,
                cwe: "CWE-295",
                owasp: "A02:2021",
                description: if hostname {
                    "The certificate is not valid for the requested host name, so clients cannot verify they reached the intended server."
                } else {
                    "The certificate chain is not trusted by public roots, allowing man-in-the-middle interception or indicating a misconfigured chain."
                },
                remediation: "Deploy a certificate from a trusted CA that covers the host name and send the full intermediate chain.",
            }
            .draft(
                asset,
                Some("TLS certificate"),
                format!(
                    "verification failed ({error}); {fingerprint_evidence}"
                ),
                reproduction.clone(),
            ),
            &now_text,
        );
    }
    if cert.self_issued {
        emit(
            findings,
            Meta {
                module: "tls-hygiene",
                title: "TLS certificate is self-signed",
                severity: Severity::Medium,
                cwe: "CWE-295",
                owasp: "A02:2021",
                description: "The end-entity certificate is self-issued, so clients cannot anchor trust without out-of-band pinning.",
                remediation: "Use a certificate issued by a trusted CA or distribute the private CA root explicitly.",
            }
            .draft(asset, Some("TLS certificate"), fingerprint_evidence.clone(), reproduction.clone()),
            &now_text,
        );
    }
    if let Some(not_after_text) = &cert.not_after
        && let Ok(not_after) = not_after_text.parse::<jiff::Timestamp>()
    {
        if now > not_after {
            emit(
                findings,
                Meta {
                    module: "tls-hygiene",
                    title: "TLS certificate expired",
                    severity: Severity::High,
                    cwe: "CWE-295",
                    owasp: "A02:2021",
                    description: "The certificate validity period ended, so clients reject the connection or warn users.",
                    remediation: "Renew the certificate and automate renewal with expiry monitoring.",
                }
                .draft(
                    asset,
                    Some("TLS certificate"),
                    format!("not_after={not_after_text}; {fingerprint_evidence}"),
                    reproduction.clone(),
                ),
                &now_text,
            );
        } else if not_after.as_second() - now.as_second() < 30 * 86_400 {
            emit(
                findings,
                Meta {
                    module: "tls-hygiene",
                    title: "TLS certificate expires within 30 days",
                    severity: Severity::Low,
                    cwe: "CWE-295",
                    owasp: "A02:2021",
                    description: "The certificate expires soon and will cause outages if renewal fails.",
                    remediation: "Renew before expiry and alert on certificates expiring within 30 days.",
                }
                .draft(
                    asset,
                    Some("TLS certificate"),
                    format!("not_after={not_after_text}; {fingerprint_evidence}"),
                    reproduction.clone(),
                ),
                &now_text,
            );
        }
    }
    if let Some(not_before_text) = &cert.not_before
        && let Ok(not_before) = not_before_text.parse::<jiff::Timestamp>()
        && now < not_before
    {
        emit(
            findings,
            Meta {
                module: "tls-hygiene",
                title: "TLS certificate not yet valid",
                severity: Severity::Medium,
                cwe: "CWE-295",
                owasp: "A02:2021",
                description: "The certificate `notBefore` is in the future, which can happen with clock skew or a mis-issued certificate.",
                remediation: "Check server and issuer clocks and reissue the certificate.",
            }
            .draft(
                asset,
                Some("TLS certificate"),
                format!("not_before={not_before_text}; {fingerprint_evidence}"),
                reproduction,
            ),
            &now_text,
        );
    }
}

#[allow(deprecated)]
fn tls_handshake_probe(
    decision: &ScopeDecision,
    timeout: Duration,
) -> Result<TlsReport, ProbeError> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let inner = WebPkiServerVerifier::builder(Arc::new(roots))
        .build()
        .map_err(|error| ProbeError::Tls(format!("failed to build verifier: {error}")))?;
    let verifier = Arc::new(CapturingVerifier {
        inner,
        captured: Mutex::new(CapturedCert {
            summary: None,
            verification_error: None,
        }),
    });
    let config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();
    let server_name = ServerName::try_from(decision.host.clone())
        .map_err(|error| ProbeError::Tls(format!("invalid server name: {error}")))?;
    let mut connection = rustls::ClientConnection::new(Arc::new(config), server_name)
        .map_err(|error| ProbeError::Tls(error.to_string()))?;

    let mut stream = None;
    let mut last_error = String::from("no resolved addresses");
    for ip in &decision.resolved {
        let address = SocketAddr::new(*ip, decision.port);
        match TcpStream::connect_timeout(&address, timeout.min(Duration::from_millis(4_000))) {
            Ok(connected) => {
                let _ = connected.set_read_timeout(Some(timeout));
                let _ = connected.set_write_timeout(Some(timeout));
                stream = Some(connected);
                break;
            }
            Err(error) => last_error = error.to_string(),
        }
    }
    let Some(mut stream) = stream else {
        return Ok(TlsReport {
            host: decision.host.clone(),
            port: decision.port,
            handshake_ok: false,
            verification_error: None,
            cert: None,
        }
        .with_note(&last_error));
    };
    let mut handshake_error = None;
    while connection.is_handshaking() {
        match connection.complete_io(&mut stream) {
            Ok(_) => {}
            Err(error) => {
                handshake_error = Some(error.to_string());
                break;
            }
        }
    }
    let captured = verifier
        .captured
        .lock()
        .map(|guard| CapturedCert {
            summary: guard.summary.clone(),
            verification_error: guard.verification_error.clone(),
        })
        .unwrap_or(CapturedCert {
            summary: None,
            verification_error: None,
        });
    let handshake_ok = !connection.is_handshaking() && handshake_error.is_none();
    let verification_error = captured.verification_error.or_else(|| {
        if handshake_ok {
            None
        } else {
            handshake_error.map(|error| truncate_text(&error, 180))
        }
    });
    Ok(TlsReport {
        host: decision.host.clone(),
        port: decision.port,
        handshake_ok,
        verification_error,
        cert: captured.summary,
    })
}

impl TlsReport {
    fn with_note(mut self, note: &str) -> Self {
        self.verification_error = Some(note.to_string());
        self
    }
}

fn host_port_display(host: &str, port: u16) -> String {
    if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn run_tls_probe(
    scope: &Scope,
    decision: &ScopeDecision,
    now: jiff::Timestamp,
    findings: &mut Vec<Finding>,
    surface: &mut Vec<crate::findings::SurfaceItem>,
    notes: &mut Vec<String>,
) {
    let timeout = Duration::from_millis(scope.timeout_ms);
    match tls_handshake_probe(decision, timeout) {
        Ok(report) => {
            let asset = host_port_display(&decision.host, decision.port);
            let now_text = now.to_string();
            let (verification_error, handshake_error) = if report.cert.is_some() {
                (report.verification_error.as_deref(), None)
            } else {
                (None, report.verification_error.as_deref())
            };
            tls_findings(
                &asset,
                report.cert.as_ref(),
                verification_error,
                handshake_error,
                now,
                findings,
            );
            let note = match &report.cert {
                Some(cert) => format!(
                    "TLS handshake {}; subject={}; issuer={}; not_after={}; self_issued={}; sha256={}",
                    if report.handshake_ok {
                        "ok"
                    } else {
                        "failed verification"
                    },
                    cert.subject,
                    cert.issuer,
                    cert.not_after.as_deref().unwrap_or("unknown"),
                    cert.self_issued,
                    &cert.fingerprint_sha256[..16]
                ),
                None => format!(
                    "TLS handshake failed: {}",
                    report
                        .verification_error
                        .as_deref()
                        .unwrap_or("no certificate received")
                ),
            };
            notes.push(note.clone());
            let url = format!("https://{asset}/");
            surface.push(crate::findings::SurfaceItem {
                url,
                method: "TLS".to_string(),
                status: Some(u16::from(report.handshake_ok)),
                content_type: None,
                length: report.cert.as_ref().map(|cert| cert.der_len),
                kind: "tls".to_string(),
                notes: note,
                observed_at: now_text,
            });
        }
        Err(error) => notes.push(format!(
            "TLS probe failed: {}",
            truncate_text(&error.to_string(), 180)
        )),
    }
}

// ---------------------------------------------------------------------------
// Main probe flow
// ---------------------------------------------------------------------------

fn dedup_findings(findings: &mut Vec<Finding>) {
    let mut seen = std::collections::BTreeSet::new();
    findings.retain(|finding| seen.insert(finding.dedup_key.clone()));
    sort_findings(findings);
}

/// Probe an authorized HTTP(S) URL surface.
///
/// Passive checks always run. Active checks require `options.active` and
/// `mode = "active"`. Deep checks require `options.deep`, `mode = "active"`
/// and `allow_deep = true`.
///
/// # Errors
///
/// Returns [`ProbeError::Scope`] before any socket is opened when the target
/// or probe class is not authorized.
pub fn probe_http_surface(
    scope: &Scope,
    limiter: &RateLimiter,
    url: &str,
    options: &ProbeOptions,
) -> Result<ProbeReport, ProbeError> {
    let started = Instant::now();
    let class = if options.deep {
        ProbeClass::Deep
    } else if options.active {
        ProbeClass::Active
    } else {
        ProbeClass::Passive
    };
    let (root_decision, root) = send_authorized(scope, limiter, url, "GET", class, &[])?;
    let now_ts = jiff::Timestamp::now();
    let now = now_ts.to_string();
    let base_url = root_decision.url.clone();
    let mut findings = Vec::new();
    let mut surface = Vec::new();
    let mut checks_run = Vec::new();
    let mut notes = Vec::new();

    let title = extract_title(&root.body);
    surface.push(crate::findings::SurfaceItem {
        url: base_url.clone(),
        method: "GET".to_string(),
        status: Some(root.status),
        content_type: root.content_type.clone(),
        length: Some(root.length),
        kind: "page".to_string(),
        notes: title.clone().unwrap_or_else(|| "-".to_string()),
        observed_at: now.clone(),
    });
    if root.truncated {
        notes.push(format!(
            "response body truncated at {} bytes",
            scope.max_body_bytes
        ));
    }
    let is_https = base_url.starts_with("https://");
    audit_headers(&root, &base_url, is_https, &now, &mut findings);
    checks_run.push("http_headers".to_string());
    checks_run.push("cookies".to_string());
    if let Some(marker) = check_error_leakage(&root, &base_url, &now, &mut findings) {
        notes.push(format!("error leakage marker: {marker}"));
    }
    checks_run.push("error_leakage".to_string());

    // Passive surface discovery.
    for (path, kind) in [
        ("/robots.txt", "robots"),
        ("/sitemap.xml", "sitemap"),
        ("/.well-known/security.txt", "security_txt"),
        ("/openapi.json", "openapi"),
    ] {
        let candidate = match origin_with_path(&base_url, path) {
            Ok(value) => value,
            Err(error) => {
                notes.push(format!("discovery {path} skipped: {error}"));
                continue;
            }
        };
        match send_authorized(scope, limiter, &candidate, "GET", ProbeClass::Passive, &[]) {
            Ok((decision, fetched)) => {
                if fetched.status == 404 || fetched.status == 410 {
                    continue;
                }
                let note = match kind {
                    "robots" => {
                        let disallow = fetched
                            .body
                            .lines()
                            .filter(|line| {
                                line.trim().to_ascii_lowercase().starts_with("disallow:")
                            })
                            .count();
                        format!("robots.txt present; {disallow} disallow rules")
                    }
                    "sitemap" => "sitemap present".to_string(),
                    "security_txt" => "security.txt disclosure policy present".to_string(),
                    "openapi" => "OpenAPI document present".to_string(),
                    other => other.to_string(),
                };
                surface.push(crate::findings::SurfaceItem {
                    url: decision.url.clone(),
                    method: "GET".to_string(),
                    status: Some(fetched.status),
                    content_type: fetched.content_type.clone(),
                    length: Some(fetched.length),
                    kind: kind.to_string(),
                    notes: note.clone(),
                    observed_at: now.clone(),
                });
                notes.push(format!("{path}: {note}"));
            }
            Err(ProbeError::Scope(error)) => {
                notes.push(format!(
                    "discovery {path} skipped by scope: {}",
                    error.code()
                ));
            }
            Err(error) => {
                notes.push(format!(
                    "discovery {path} failed: {}",
                    truncate_text(&error.to_string(), 140)
                ));
            }
        }
    }
    checks_run.push("passive_surface".to_string());

    if is_https {
        run_tls_probe(
            scope,
            &root_decision,
            now_ts,
            &mut findings,
            &mut surface,
            &mut notes,
        );
        checks_run.push("tls_hygiene".to_string());
    } else {
        notes.push("TLS hygiene skipped: target is plain HTTP".to_string());
    }

    if class >= ProbeClass::Active {
        match cors_reflection(scope, limiter, &base_url, &now, &mut findings) {
            Ok(summary) => notes.push(format!("cors reflection: {summary}")),
            Err(error) => notes.push(format!(
                "cors reflection failed: {}",
                truncate_text(&error.to_string(), 140)
            )),
        }
        checks_run.push("cors_reflection".to_string());
        run_exposure_probes(
            scope,
            limiter,
            &base_url,
            &now,
            &mut findings,
            &mut surface,
            &mut notes,
        );
        checks_run.push("active_exposures".to_string());
    }

    if class == ProbeClass::Deep {
        open_redirect_probe(scope, limiter, &base_url, &now, &mut findings, &mut notes);
        checks_run.push("open_redirect".to_string());
        method_policy_probe(scope, limiter, &base_url, &now, &mut findings, &mut notes);
        checks_run.push("method_policy".to_string());
        if let Some(path) = &options.baseline_path {
            baseline_diff_probe(
                scope,
                limiter,
                &base_url,
                path,
                &now,
                &mut findings,
                &mut notes,
            );
            checks_run.push("auth_baseline".to_string());
        }
    }

    dedup_findings(&mut findings);
    Ok(ProbeReport {
        url: base_url,
        target: root_decision.target.clone(),
        mode: root_decision.mode,
        probe_class: class,
        findings,
        surface,
        checks_run,
        notes,
        duration_ms: started.elapsed().as_millis(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Self-signed test certificate generated with OpenSSL for parser tests only.
    // It contains no private key material.
    const TEST_CERT_DER_B64: &str = "MIIDOzCCAiOgAwIBAgIUUQAbPVprZPDi2JHbHPLAnz5fTBAwDQYJKoZIhvcNAQELBQAwLTEXMBUGA1UEAwwOZnNlY3VyaXR5LXRlc3QxEjAQBgNVBAoMCWZzZWN1cml0eTAeFw0yNjEyMjIyMzM1MDJaFw0zNjEyMTkyMzM1MDJaMC0xFzAVBgNVBAMMDmZzZWN1cml0eS10ZXN0MRIwEAYDVQQKDAlmc2VjdXJpdHkwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDDGn5re7psKlgYo/MdXDUFFu9SQ+9P8KOWSes5ix0b523T+7v6m8NzvKzk0Qjf5mNh67dEDVhqAwblaq/L+h5wNPF4p253dBbTBGFcbTWrOifZEO+5aXGleHZ8xsvAyq6/VM9dEOCN2Mivrgi2cp1yekdQGezTIYEc/MmtDIIA8QC6RMT7/LeJ0nbfhKwSdzR12if2/pbP8tRRBbuiuQo+gjuQospdUbSz1TA+x2AlKukYV59XoLv/b4Dy1OYhG55IdK8y2dAAzk7XSbcm+TrcpxMBZgopUjNFjgmKHuYZ15IH6Wa+ukndfFCOrw3GOLb7nHVhFXUZo9FmE299JJMLAgMBAAGjUzBRMB0GA1UdDgQWBBTgB9C+JwC7SBqA9qDpEZsyuVgJIzAfBgNVHSMEGDAWgBTgB9C+JwC7SBqA9qDpEZsyuVgJIzAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQCHTVo3QILDTG2qM9vAUs929NZhe/hhtG0tqGqLEuOAZUwDiAVD5f7kZzEr4/ZddGPr/nJAfyjOOG4nW68KrVeFXurDaPCjVUA/HHFaGJ/h0WhIrEpWONM+TXnrKksdr7cLYIKA+wLmL+YW7/RFJtLuETPqa/Z3YmJTsn/aHdStFSRGIKAeVjcyC4QqOploYSFtNNrUlTjM5UHF9YTTIsgPD4thtq2UPvUweISDSlTvtUZFTUSVmIEOwudiX6Z9f/cpgAq1RnPbLbzpf+4cEBgC6UNRPAiBjJrz8WMdic2OYBANB7bWg+4Pxy0OpnHRAz68wBJDTdWeulFQjhkjOjxz";

    fn decode_base64(input: &str) -> Vec<u8> {
        let mut output = Vec::new();
        let mut buffer = 0u32;
        let mut bits = 0u32;
        for byte in input.bytes() {
            let value = match byte {
                b'A'..=b'Z' => byte - b'A',
                b'a'..=b'z' => byte - b'a' + 26,
                b'0'..=b'9' => byte - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => continue,
            };
            buffer = (buffer << 6) | u32::from(value);
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                output.push(((buffer >> bits) & 0xff) as u8);
            }
        }
        output
    }

    #[test]
    fn parses_x509_der_summary() {
        let der = decode_base64(TEST_CERT_DER_B64);
        let summary = parse_x509_summary(&der).expect("parse certificate");
        assert_eq!(summary.subject, "fsecurity-test");
        assert_eq!(summary.issuer, "fsecurity-test");
        assert!(summary.self_issued);
        assert_eq!(summary.not_before.as_deref(), Some("2026-12-22T23:35:02Z"));
        assert_eq!(summary.not_after.as_deref(), Some("2036-12-19T23:35:02Z"));
        assert_eq!(summary.fingerprint_sha256.len(), 64);
        assert_eq!(summary.der_len, der.len());
        assert!(parse_x509_summary(b"not a certificate").is_none());
    }

    #[test]
    fn tls_findings_flag_self_signed_expired_and_hostname_mismatch() {
        let der = decode_base64(TEST_CERT_DER_B64);
        let cert = parse_x509_summary(&der).expect("cert");
        let mut findings = Vec::new();
        let now: jiff::Timestamp = "2040-01-01T00:00:00Z".parse().expect("ts");
        tls_findings(
            "127.0.0.1:443",
            Some(&cert),
            Some("InvalidCertificate(NotValidForName)"),
            None,
            now,
            &mut findings,
        );
        let titles: Vec<&str> = findings.iter().map(|f| f.title.as_str()).collect();
        assert!(titles.contains(&"TLS certificate expired"), "{titles:?}");
        assert!(
            titles.contains(&"TLS certificate is self-signed"),
            "{titles:?}"
        );
        assert!(
            titles.contains(&"TLS certificate hostname mismatch"),
            "{titles:?}"
        );

        let mut fresh = Vec::new();
        let now_ok: jiff::Timestamp = "2027-01-01T00:00:00Z".parse().expect("ts");
        tls_findings("127.0.0.1:443", Some(&cert), None, None, now_ok, &mut fresh);
        let fresh_titles: Vec<&str> = fresh.iter().map(|f| f.title.as_str()).collect();
        assert_eq!(fresh_titles, vec!["TLS certificate is self-signed"]);
    }

    #[test]
    fn helper_classifiers_behave() {
        assert!(looks_like_dotenv("APP_SECRET=abc\nDB_PASSWORD=def\n"));
        assert!(!looks_like_dotenv("<html><body>hello</body></html>"));
        let keys = redacted_dotenv_keys("APP_SECRET=super-secret-value\nDEBUG=true\n");
        assert!(keys.contains("APP_SECRET=<redacted"));
        assert!(!keys.contains("super-secret-value"));
        assert_eq!(
            detect_error_leakage("Traceback (most recent call last): boom"),
            Some("Python traceback")
        );
        assert_eq!(detect_error_leakage("all good"), None);
        assert!((body_similarity("hello world", "hello world") - 1.0).abs() < f64::EPSILON);
        assert!(body_similarity("hello world", "goodbye moon") < 0.5);
        assert_eq!(
            extract_title("<html><Title>Hello  World</Title></html>").as_deref(),
            Some("Hello World")
        );
    }
}
