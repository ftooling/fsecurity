// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Furkan Köykıran

//! Inside-out (white-box) workspace audit analyzers.
//!
//! Pure-Rust static checks run read-only over a local workspace or repository:
//!
//! - secret and credential pattern scanning (values are always redacted),
//! - dangerous sink indicators for Rust, TypeScript/JavaScript, Python and Go,
//! - IaC misconfiguration checks for Dockerfiles, GitHub Actions workflows,
//!   Compose files and Terraform snippets,
//! - dependency lockfile audit adapters that run local `osv-scanner`,
//!   `cargo-audit` and `npm audit` only when installed and explicitly enabled
//!   (`FSECURITY_ENABLE_DEPENDENCY_AUDIT=1`, `FSECURITY_ENABLE_NPM_AUDIT=1`),
//!   with bounded output, wall-clock timeouts and honest skipped statuses.
//!
//! The analyzers never modify the audited workspace, never follow symlinks and
//! never execute code from the audited repository.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Instant;

use regex::Regex;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::findings::{Finding, FindingDraft, FindingSource, Severity, mask_secret, sort_findings};
use crate::process::run_bounded;

/// Maximum bytes read from one source file.
pub const MAX_FILE_BYTES: u64 = 1024 * 1024;
/// Maximum files inspected in one audit.
pub const MAX_FILES: usize = 20_000;
/// Maximum aggregate bytes buffered across all inspected files.
pub const MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum directory recursion depth while walking a workspace.
pub const MAX_DEPTH: usize = 32;
const ADAPTER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
const MAX_ADAPTER_OUTPUT: usize = 64 * 1024;

const SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    "dist",
    "build",
    "out",
    ".venv",
    "venv",
    "vendor",
    "__pycache__",
    ".next",
    ".turbo",
    ".cache",
    "coverage",
    ".idea",
    ".vscode-test",
];

const BINARY_EXTENSIONS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "webp", "ico", "bmp", "pdf", "zip", "gz", "tgz", "bz2", "xz",
    "7z", "tar", "wasm", "so", "dylib", "dll", "exe", "bin", "o", "a", "lib", "class", "jar",
    "mp3", "mp4", "mov", "avi", "wav", "woff", "woff2", "ttf", "otf", "eot", "sqlite", "db",
];

/// Options controlling which white-box analyzers run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditOptions {
    /// Run the secret scanner.
    pub secrets: bool,
    /// Run dangerous sink checks.
    pub sinks: bool,
    /// Run IaC checks.
    pub iac: bool,
    /// Run dependency lockfile adapters when tools are installed.
    pub deps: bool,
}

impl Default for AuditOptions {
    fn default() -> Self {
        Self {
            secrets: true,
            sinks: true,
            iac: true,
            deps: true,
        }
    }
}

/// Honest status of one dependency adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterStatus {
    /// Adapter name.
    pub name: String,
    /// Expected binary name.
    pub binary: String,
    /// Whether the binary was found on `PATH`.
    pub available: bool,
    /// Whether the adapter actually executed a scan.
    pub ran: bool,
    /// Human readable status note.
    pub note: String,
}

/// Result of a white-box audit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditReport {
    /// Canonical workspace root.
    pub root: String,
    /// Files inspected.
    pub files_scanned: u32,
    /// Total bytes of source inspected.
    pub bytes_scanned: u64,
    /// Files skipped (binary, oversized, symlink, non UTF-8).
    pub skipped_files: u32,
    /// Findings ordered by severity then id.
    pub findings: Vec<Finding>,
    /// Dependency adapter statuses.
    pub adapters: Vec<AdapterStatus>,
    /// Wall-clock audit duration in milliseconds.
    pub duration_ms: u128,
}

/// White-box analyzer errors.
#[derive(Debug, Error)]
pub enum WhiteboxError {
    /// Path does not exist or cannot be canonicalized.
    #[error("cannot open workspace: {0}")]
    Workspace(String),
    /// Filesystem failure while walking or reading.
    #[error("workspace I/O error: {0}")]
    Io(String),
}

impl From<std::io::Error> for WhiteboxError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

struct SourceFile {
    rel: String,
    abs: PathBuf,
    name: String,
    text: String,
}

struct WalkStats {
    skipped_files: u32,
    bytes_scanned: u64,
}

fn extension_of(path: &Path) -> String {
    path.extension()
        .and_then(|ext| ext.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase()
}

fn is_binary_extension(path: &Path) -> bool {
    BINARY_EXTENSIONS.contains(&extension_of(path).as_str())
}

fn walk_dir(
    root: &Path,
    dir: &Path,
    depth: usize,
    files: &mut Vec<SourceFile>,
    stats: &mut WalkStats,
) -> Result<(), WhiteboxError> {
    if files.len() >= MAX_FILES || depth > MAX_DEPTH {
        return Ok(());
    }
    let mut entries: Vec<_> = std::fs::read_dir(dir)?.filter_map(Result::ok).collect();
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        if files.len() >= MAX_FILES {
            break;
        }
        let path = entry.path();
        let file_type = match entry.file_type() {
            Ok(file_type) => file_type,
            Err(_) => {
                stats.skipped_files += 1;
                continue;
            }
        };
        if file_type.is_symlink() {
            stats.skipped_files += 1;
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if file_type.is_dir() {
            if SKIP_DIRS.contains(&name.as_str()) {
                continue;
            }
            walk_dir(root, &path, depth + 1, files, stats)?;
            continue;
        }
        if !file_type.is_file() {
            continue;
        }
        if is_binary_extension(&path) {
            stats.skipped_files += 1;
            continue;
        }
        let size = entry.metadata().map(|meta| meta.len()).unwrap_or(0);
        if size > MAX_FILE_BYTES || stats.bytes_scanned.saturating_add(size) > MAX_TOTAL_BYTES {
            stats.skipped_files += 1;
            continue;
        }
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(_) => {
                stats.skipped_files += 1;
                continue;
            }
        };
        if bytes.iter().take(8192).any(|byte| *byte == 0) {
            stats.skipped_files += 1;
            continue;
        }
        let Ok(text) = String::from_utf8(bytes) else {
            stats.skipped_files += 1;
            continue;
        };
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        stats.bytes_scanned += text.len() as u64;
        files.push(SourceFile {
            rel,
            abs: path,
            name,
            text,
        });
    }
    Ok(())
}

fn collect_sources(root: &Path) -> Result<(Vec<SourceFile>, WalkStats), WhiteboxError> {
    let mut files = Vec::new();
    let mut stats = WalkStats {
        skipped_files: 0,
        bytes_scanned: 0,
    };
    walk_dir(root, root, 0, &mut files, &mut stats)?;
    Ok((files, stats))
}

// ---------------------------------------------------------------------------
// Finding helpers
// ---------------------------------------------------------------------------

struct RuleMeta {
    module: &'static str,
    title: &'static str,
    severity: Severity,
    cwe: &'static str,
    owasp: &'static str,
    description: &'static str,
    remediation: &'static str,
}

impl RuleMeta {
    fn draft(
        &self,
        source: FindingSource,
        asset: &str,
        location: String,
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
            location: Some(location),
            module: self.module.to_string(),
            source,
            description: self.description.to_string(),
            evidence,
            reproduction,
            remediation: self.remediation.to_string(),
        }
    }
}

fn excerpt(line: &str) -> String {
    let trimmed = line.trim();
    if trimmed.chars().count() <= 220 {
        trimmed.to_string()
    } else {
        let mut output: String = trimmed.chars().take(217).collect();
        output.push_str("...");
        output
    }
}

fn is_placeholder(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    const MARKERS: &[&str] = &[
        "example",
        "changeme",
        "change_me",
        "change-me",
        "your_",
        "your-",
        "placeholder",
        "dummy",
        "fake",
        "redacted",
        "replace_me",
        "replace-me",
        "not_a_real",
        "not-a-real",
        "xxxx",
        "****",
        "<",
        ">",
        "${",
        "{{",
        "%(",
    ];
    MARKERS.iter().any(|marker| lower.contains(marker))
        || value
            .chars()
            .all(|ch| ch == value.chars().next().unwrap_or(' '))
}

fn push_finding(findings: &mut Vec<Finding>, draft: FindingDraft, now: &str) {
    if let Ok(finding) = Finding::build(draft, now) {
        findings.push(finding);
    }
}

/// Redact every secret pattern (and dotenv assignment when `dotenv` is true)
/// from a source line before it is used as evidence anywhere.
fn redact_line(line: &str, dotenv: bool) -> String {
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for rule in secret_rules() {
        for captures in rule.regex.captures_iter(line) {
            if let Some(matched) = captures.get(rule.value_group) {
                if rule.generic && is_placeholder(matched.as_str()) {
                    continue;
                }
                ranges.push((matched.start(), matched.end()));
            }
        }
    }
    if dotenv && let Some(captures) = dotenv_regex().captures(line) {
        let key = captures.get(1).map(|m| m.as_str()).unwrap_or_default();
        if let Some(matched) = captures.get(2) {
            let unquoted = matched.as_str().trim_matches(['"', '\'']);
            if secret_key_like(key)
                && unquoted.len() >= 8
                && !is_placeholder(unquoted)
                && !unquoted.starts_with('$')
            {
                ranges.push((matched.start(), matched.end()));
            }
        }
    }
    ranges.sort_by(|left, right| right.0.cmp(&left.0).then_with(|| right.1.cmp(&left.1)));
    let mut output = line.to_string();
    let mut boundary = usize::MAX;
    for (start, end) in ranges {
        if start >= end || end > boundary || end > line.len() || start > line.len() {
            continue;
        }
        let masked = mask_secret(&line[start..end]);
        output.replace_range(start..end, &masked);
        boundary = start;
    }
    output
}

/// Redact secret-like values from arbitrary tool output before returning it.
///
/// Each line is passed through the same secret and dotenv redaction rules used
/// for evidence, preserving line boundaries.
#[must_use]
pub fn redact_sensitive_text(text: &str) -> String {
    text.split('\n')
        .map(|line| redact_line(line, true))
        .collect::<Vec<_>>()
        .join("\n")
}

// ---------------------------------------------------------------------------
// Secret scanner
// ---------------------------------------------------------------------------

struct SecretRule {
    module: &'static str,
    title: &'static str,
    severity: Severity,
    regex: Regex,
    value_group: usize,
    generic: bool,
}

fn secret_rules() -> &'static [SecretRule] {
    static RULES: OnceLock<Vec<SecretRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        let build = |module, title, severity, pattern: &str, value_group, generic| SecretRule {
            module,
            title,
            severity,
            regex: Regex::new(pattern).expect("valid secret regex"),
            value_group,
            generic,
        };
        vec![
            build(
                "secret-aws-access-key",
                "Hardcoded AWS access key id",
                Severity::High,
                r"\bAKIA[0-9A-Z]{16}\b",
                0,
                false,
            ),
            build(
                "secret-github-token",
                "Hardcoded GitHub token",
                Severity::High,
                r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b",
                0,
                false,
            ),
            build(
                "secret-github-fine-grained-pat",
                "Hardcoded GitHub fine-grained personal access token",
                Severity::High,
                r"\bgithub_pat_[A-Za-z0-9_]{20,}\b",
                0,
                false,
            ),
            build(
                "secret-gitlab-token",
                "Hardcoded GitLab personal access token",
                Severity::High,
                r"\bglpat-[A-Za-z0-9_-]{20,}\b",
                0,
                false,
            ),
            build(
                "secret-stripe-live-key",
                "Hardcoded Stripe live secret key",
                Severity::High,
                r"\bsk_live_[0-9a-zA-Z]{16,}\b",
                0,
                false,
            ),
            build(
                "secret-slack-token",
                "Hardcoded Slack token",
                Severity::High,
                r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b",
                0,
                false,
            ),
            build(
                "secret-private-key-block",
                "Embedded private key material",
                Severity::Critical,
                r"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----",
                0,
                false,
            ),
            build(
                "secret-generic-assignment",
                "Possible hardcoded credential in assignment",
                Severity::Medium,
                r#"(?i)\b(?:[a-z0-9]+[_-])*(?:api[_-]?key|apikey|client[_-]?secret|access[_-]?token|auth[_-]?token|secret(?:[_-]?key)?|token|password|passwd|access[_-]?key|private[_-]?key|credential)\b\s*[:=]\s*["']([A-Za-z0-9_\-./+=]{12,})["']"#,
                1,
                true,
            ),
        ]
    })
}

fn dotenv_regex() -> &'static Regex {
    static REGEX: OnceLock<Regex> = OnceLock::new();
    REGEX.get_or_init(|| {
        Regex::new(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+?)\s*$")
            .expect("valid dotenv regex")
    })
}

fn is_dotenv_name(name: &str) -> bool {
    name == ".env" || name.starts_with(".env.") || name.ends_with(".env")
}

fn secret_key_like(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    const MARKERS: &[&str] = &[
        "SECRET",
        "TOKEN",
        "PASSWORD",
        "PASSWD",
        "API_KEY",
        "APIKEY",
        "PRIVATE_KEY",
        "ACCESS_KEY",
        "CREDENTIAL",
    ];
    MARKERS.iter().any(|marker| upper.contains(marker))
}

fn scan_secrets_in_file(file: &SourceFile, findings: &mut Vec<Finding>, now: &str) {
    for (line_index, line) in file.text.lines().enumerate() {
        let line_number = line_index + 1;
        let location = format!("{}:{line_number}", file.rel);
        for rule in secret_rules() {
            for captures in rule.regex.captures_iter(line) {
                let Some(value_match) = captures.get(rule.value_group) else {
                    continue;
                };
                let value = value_match.as_str();
                if rule.generic && is_placeholder(value) {
                    continue;
                }
                let masked = mask_secret(value);
                let redacted_line = redact_line(line, is_dotenv_name(&file.name));
                let evidence = format!("{line_number}: {}", excerpt(&redacted_line));
                let description = format!(
                    "Line {line_number} of `{}` matches the {} pattern. The value is redacted as {masked}; rotate the credential and move it to a secret store.",
                    file.rel, rule.module
                );
                push_finding(
                    findings,
                    FindingDraft {
                        title: rule.title.to_string(),
                        severity: rule.severity,
                        cvss: None,
                        cvss_vector: None,
                        cwe: Some("CWE-798".to_string()),
                        owasp: Some("A07:2021".to_string()),
                        asset: file.rel.clone(),
                        location: Some(location.clone()),
                        module: rule.module.to_string(),
                        source: FindingSource::Whitebox,
                        description,
                        evidence,
                        reproduction: Some(format!("fsecurity audit . # review {}", file.rel)),
                        remediation: "Remove the secret from source, rotate it immediately, and load it from a secret manager or environment variable.".to_string(),
                    },
                    now,
                );
            }
        }
        if is_dotenv_name(&file.name)
            && let Some(captures) = dotenv_regex().captures(line)
        {
            let key = captures.get(1).map(|m| m.as_str()).unwrap_or_default();
            let value = captures.get(2).map(|m| m.as_str()).unwrap_or_default();
            let unquoted = value.trim_matches(['"', '\'']);
            if secret_key_like(key)
                && unquoted.len() >= 8
                && !is_placeholder(unquoted)
                && !unquoted.starts_with('$')
            {
                let masked = mask_secret(unquoted);
                let redacted_line = redact_line(line, true);
                push_finding(
                    findings,
                    FindingDraft {
                        title: format!("Secret value committed in {}", file.name),
                        severity: Severity::High,
                        cvss: None,
                        cvss_vector: None,
                        cwe: Some("CWE-798".to_string()),
                        owasp: Some("A07:2021".to_string()),
                        asset: file.rel.clone(),
                        location: Some(location),
                        module: "secret-dotenv".to_string(),
                        source: FindingSource::Whitebox,
                        description: format!(
                            "`{}` defines secret-like key `{key}` in a dotenv file. The value is redacted as {masked}.",
                            file.rel
                        ),
                        evidence: format!("{line_number}: {}", excerpt(&redacted_line)),
                        reproduction: Some(format!("fsecurity audit . # review {}", file.rel)),
                        remediation: "Do not commit dotenv files. Rotate the exposed value and load configuration at runtime.".to_string(),
                    },
                    now,
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Dangerous sink analyzer
// ---------------------------------------------------------------------------

struct SinkRule {
    meta: RuleMeta,
    langs: &'static [&'static str],
    regex: Regex,
}

fn lang_for(file: &SourceFile) -> Option<&'static str> {
    match extension_of(&file.abs).as_str() {
        "py" | "pyi" => Some("python"),
        "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" => Some("javascript"),
        "go" => Some("go"),
        "rs" => Some("rust"),
        _ => None,
    }
}

fn sink_rules() -> &'static [SinkRule] {
    static RULES: OnceLock<Vec<SinkRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        let build = |meta: RuleMeta, langs: &'static [&'static str], pattern: &str| SinkRule {
            meta,
            langs,
            regex: Regex::new(pattern).expect("valid sink regex"),
        };
        const PY: &[&str] = &["python"];
        const JS: &[&str] = &["javascript"];
        const GO: &[&str] = &["go"];
        const RS: &[&str] = &["rust"];
        vec![
            build(
                RuleMeta {
                    module: "sink-sql-injection",
                    title: "Possible SQL injection via formatted query (Python)",
                    severity: Severity::High,
                    cwe: "CWE-89",
                    owasp: "A03:2021",
                    description: "A SQL execution call receives an f-string or interpolated string. User-controlled values concatenated into SQL change query semantics.",
                    remediation: "Use driver parameter placeholders and pass values as a separate tuple.",
                },
                PY,
                r#"(?i)(?:execute|executemany)\s*\(\s*(?:f["']|["'][^"']*(?:select|insert|update|delete|where)[^"']*["']\s*(?:%|\+|\.format\())"#,
            ),
            build(
                RuleMeta {
                    module: "sink-command-injection",
                    title: "Possible command injection via shell execution (Python)",
                    severity: Severity::High,
                    cwe: "CWE-78",
                    owasp: "A03:2021",
                    description: "Subprocess call enables `shell=True` or `os.system` executes through a shell, so interpolated input can inject commands.",
                    remediation: "Pass an argument vector without a shell and validate every argument against an allowlist.",
                },
                PY,
                r#"(?:subprocess\.(?:run|call|Popen|check_output|check_call)\s*\([^\n]*\bshell\s*=\s*True|os\.system\s*\()"#,
            ),
            build(
                RuleMeta {
                    module: "sink-code-injection",
                    title: "Dynamic code evaluation (Python)",
                    severity: Severity::High,
                    cwe: "CWE-95",
                    owasp: "A03:2021",
                    description: "`eval` or `exec` executes a string as code. Untrusted input yields arbitrary code execution.",
                    remediation: "Replace dynamic evaluation with explicit parsing, dispatch tables or `ast.literal_eval` for data literals.",
                },
                PY,
                r"\b(?:eval|exec)\s*\(",
            ),
            build(
                RuleMeta {
                    module: "sink-unsafe-deserialization",
                    title: "Unsafe deserialization call (Python)",
                    severity: Severity::Medium,
                    cwe: "CWE-502",
                    owasp: "A08:2021",
                    description: "Pickle, marshal, dill or YAML loading without a safe loader can construct arbitrary objects from untrusted data.",
                    remediation: "Use JSON or `yaml.safe_load` and validate the parsed schema.",
                },
                PY,
                r"(?:\b(?:pickle|marshal|dill)\.loads?\s*\(|\byaml\.load\s*\(\s*[A-Za-z_][A-Za-z0-9_.]*)",
            ),
            build(
                RuleMeta {
                    module: "sink-xss",
                    title: "Unescaped template rendering (Python)",
                    severity: Severity::High,
                    cwe: "CWE-79",
                    owasp: "A03:2021",
                    description: "`render_template_string` or `Markup` can render user input as HTML without escaping.",
                    remediation: "Render static templates with autoescaping and sanitize any HTML fragment.",
                },
                PY,
                r"(?:\brender_template_string\s*\(|\bMarkup\s*\()",
            ),
            build(
                RuleMeta {
                    module: "sink-xss",
                    title: "Unescaped DOM sink (JavaScript/TypeScript)",
                    severity: Severity::High,
                    cwe: "CWE-79",
                    owasp: "A03:2021",
                    description: "Assignment to `innerHTML`, `dangerouslySetInnerHTML` or `document.write` interprets strings as HTML.",
                    remediation: "Use `textContent` or a reviewed sanitizer and enforce a Content-Security-Policy.",
                },
                JS,
                r"(?:\.innerHTML\s*\+?=|dangerouslySetInnerHTML|document\.write\s*\()",
            ),
            build(
                RuleMeta {
                    module: "sink-code-injection",
                    title: "Dynamic code evaluation (JavaScript/TypeScript)",
                    severity: Severity::High,
                    cwe: "CWE-95",
                    owasp: "A03:2021",
                    description: "`eval` or `new Function` compiles a string as code, enabling code injection when input is tainted.",
                    remediation: "Remove dynamic code generation and use explicit data parsing.",
                },
                JS,
                r"\b(?:eval\s*\(|new\s+Function\s*\()",
            ),
            build(
                RuleMeta {
                    module: "sink-command-injection",
                    title: "Shell command execution (JavaScript/TypeScript)",
                    severity: Severity::High,
                    cwe: "CWE-78",
                    owasp: "A03:2021",
                    description: "`child_process.exec` / `execSync` runs commands through a shell, so interpolated input can inject commands.",
                    remediation: "Use `execFile` or `spawn` with an argument vector and validate inputs.",
                },
                JS,
                r"(?:\bchild_process\.exec(?:Sync)?\s*\(|\bexecSync\s*\()",
            ),
            build(
                RuleMeta {
                    module: "sink-sql-injection",
                    title: "Possible SQL injection via template literal (JavaScript/TypeScript)",
                    severity: Severity::High,
                    cwe: "CWE-89",
                    owasp: "A03:2021",
                    description: "A database call receives a template literal containing SQL keywords, so interpolations reach the query text.",
                    remediation: "Use parameterized queries or a query builder with bound parameters.",
                },
                JS,
                r"(?i)(?:query|execute)\s*\(\s*`[^`]*(?:select|insert|update|delete)",
            ),
            build(
                RuleMeta {
                    module: "sink-path-traversal",
                    title: "User-controlled filesystem path (JavaScript/TypeScript)",
                    severity: Severity::Medium,
                    cwe: "CWE-22",
                    owasp: "A01:2021",
                    description: "A filesystem read or write receives a value taken directly from request, params or query data.",
                    remediation: "Resolve against a fixed base directory, reject traversal segments and prefer opaque ids.",
                },
                JS,
                r"\bfs\.(?:readFile|writeFile|createReadStream|createWriteStream)(?:Sync)?\s*\(\s*(?:req\.|request\.|params\.|query\.)",
            ),
            build(
                RuleMeta {
                    module: "sink-command-injection",
                    title: "Shell command execution (Go)",
                    severity: Severity::High,
                    cwe: "CWE-78",
                    owasp: "A03:2021",
                    description: "`exec.Command` invokes a shell with `-c`, so interpolated arguments can inject commands.",
                    remediation: "Invoke the target program directly with separate arguments.",
                },
                GO,
                r#"exec\.Command\s*\(\s*"(?:sh|bash|cmd)"\s*,\s*"-c""#,
            ),
            build(
                RuleMeta {
                    module: "sink-sql-injection",
                    title: "Possible SQL injection via fmt.Sprintf (Go)",
                    severity: Severity::High,
                    cwe: "CWE-89",
                    owasp: "A03:2021",
                    description: "`fmt.Sprintf` builds a SQL statement before execution, so interpolated values can alter the query.",
                    remediation: "Use placeholder parameters with `database/sql` or a typed query layer.",
                },
                GO,
                r#"(?i)fmt\.Sprintf\s*\(\s*"[^"]*(?:select|insert|update|delete|where)"#,
            ),
            build(
                RuleMeta {
                    module: "sink-xss",
                    title: "Unescaped HTML template value (Go)",
                    severity: Severity::Medium,
                    cwe: "CWE-79",
                    owasp: "A03:2021",
                    description: "`template.HTML` marks a value as trusted HTML and bypasses contextual escaping.",
                    remediation: "Let html/template escape values; sanitize HTML explicitly if rich text is required.",
                },
                GO,
                r"\btemplate\.HTML\s*\(",
            ),
            build(
                RuleMeta {
                    module: "sink-sql-injection",
                    title: "Possible SQL injection via format! query (Rust)",
                    severity: Severity::High,
                    cwe: "CWE-89",
                    owasp: "A03:2021",
                    description: "A database call builds SQL with `format!`, so interpolated values can alter query semantics.",
                    remediation: "Use bound parameters (`?`/`$1`) with the SQL driver.",
                },
                RS,
                r#"(?i)(?:query|execute|prepare|query_as|query_scalar)\s*\(\s*&?format!\s*\(\s*"[^"]*(?:select|insert|update|delete|where)"#,
            ),
            build(
                RuleMeta {
                    module: "sink-command-injection",
                    title: "Shell command invocation (Rust)",
                    severity: Severity::High,
                    cwe: "CWE-78",
                    owasp: "A03:2021",
                    description: "`std::process::Command` starts a shell with `-c`, so interpolated arguments can inject commands.",
                    remediation: "Run the target binary directly with `.arg(...)` and validate arguments.",
                },
                RS,
                r#"Command::new\s*\(\s*"(?:sh|bash|cmd)"\s*\)\s*\.arg\s*\(\s*"-c""#,
            ),
            build(
                RuleMeta {
                    module: "sink-unsafe-rust",
                    title: "Unsafe block requires memory-safety review",
                    severity: Severity::Low,
                    cwe: "CWE-119",
                    owasp: "A04:2021",
                    description: "An `unsafe` block bypasses Rust memory-safety checks and needs documented invariants.",
                    remediation: "Document the safety invariants, minimize the block, and prefer safe abstractions such as Miri-tested helpers.",
                },
                RS,
                r"\bunsafe\s*\{",
            ),
        ]
    })
}

fn is_comment_line(lang: &str, trimmed: &str) -> bool {
    match lang {
        "python" => trimmed.starts_with('#'),
        _ => trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with('*'),
    }
}

fn scan_sinks_in_file(file: &SourceFile, findings: &mut Vec<Finding>, now: &str) {
    let Some(lang) = lang_for(file) else {
        return;
    };
    for (line_index, line) in file.text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || is_comment_line(lang, trimmed) {
            continue;
        }
        let line_number = line_index + 1;
        for rule in sink_rules() {
            if !rule.langs.contains(&lang) || !rule.regex.is_match(line) {
                continue;
            }
            let location = format!("{}:{line_number}", file.rel);
            let evidence = format!("{line_number}: {}", excerpt(&redact_line(line, false)));
            push_finding(
                findings,
                rule.meta.draft(
                    FindingSource::Whitebox,
                    &file.rel,
                    location,
                    evidence,
                    Some(format!("fsecurity audit . # inspect {}", file.rel)),
                ),
                now,
            );
        }
    }
}

// ---------------------------------------------------------------------------
// IaC checks
// ---------------------------------------------------------------------------

fn dockerfile_regexes() -> &'static (Regex, Regex, Regex, Regex, Regex, Regex) {
    static REGEXES: OnceLock<(Regex, Regex, Regex, Regex, Regex, Regex)> = OnceLock::new();
    REGEXES.get_or_init(|| {
        (
            Regex::new(r"(?i)^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?\s*$")
                .expect("from regex"),
            Regex::new(r"(?i)^\s*USER\s+(?:root|0)(?::\S+)?\s*$").expect("user regex"),
            Regex::new(r"(?i)^\s*(?:ENV|ARG)\s+.*(?:SECRET|PASSWORD|PASSWD|TOKEN|API_KEY|ACCESS_KEY)[A-Z0-9_]*\s*[= ]").expect("env regex"),
            Regex::new(r"(?i)(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba)?sh\b").expect("pipe regex"),
            Regex::new(r"(?i)^\s*ADD\s+https?://").expect("add regex"),
            Regex::new(r"=.*").expect("redact regex"),
        )
    })
}

fn is_dockerfile(name: &str) -> bool {
    name == "Dockerfile"
        || name.ends_with(".Dockerfile")
        || name.starts_with("Dockerfile.")
        || name.to_ascii_lowercase().ends_with(".dockerfile")
}

fn redact_assignment(line: &str) -> String {
    if let Some((before, _after)) = line.split_once('=') {
        format!("{}=<redacted>", before.trim_end())
    } else {
        "ENV/ARG secret-like assignment (value redacted)".to_string()
    }
}

fn scan_dockerfile(file: &SourceFile, findings: &mut Vec<Finding>, now: &str) {
    let (from_re, user_re, env_re, pipe_re, add_re, _) = dockerfile_regexes();
    let mut stage_aliases: BTreeSet<String> = BTreeSet::new();
    for (line_index, line) in file.text.lines().enumerate() {
        let line_number = line_index + 1;
        let location = format!("{}:{line_number}", file.rel);
        let evidence = format!("{line_number}: {}", excerpt(&redact_line(line, false)));
        if let Some(captures) = from_re.captures(line) {
            let image = captures.get(1).map(|m| m.as_str()).unwrap_or_default();
            let lower = image.to_ascii_lowercase();
            let is_alias = stage_aliases.contains(&lower);
            let is_digest = image.contains('@');
            let is_variable = image.contains('$');
            if lower == "scratch" || is_alias || is_digest || is_variable {
                if let Some(alias) = captures.get(2) {
                    stage_aliases.insert(alias.as_str().to_ascii_lowercase());
                }
                continue;
            }
            let unpinned = !image.contains(':') || lower.ends_with(":latest");
            if let Some(alias) = captures.get(2) {
                stage_aliases.insert(alias.as_str().to_ascii_lowercase());
            }
            if unpinned {
                push_finding(
                    findings,
                    RuleMeta {
                        module: "iac-docker-base-image",
                        title: "Unpinned container base image",
                        severity: Severity::Low,
                        cwe: "CWE-1357",
                        owasp: "A06:2021",
                        description: "A Dockerfile `FROM` uses an implicit or floating `latest` tag, so builds are not reproducible and may pull a compromised or changed image.",
                        remediation: "Pin the base image to a specific version digest (`image@sha256:...`).",
                    }
                    .draft(FindingSource::Whitebox, &file.rel, location, evidence, None),
                    now,
                );
            }
        } else if user_re.is_match(line) {
            push_finding(
                findings,
                RuleMeta {
                    module: "iac-docker-root-user",
                    title: "Container runs as root",
                    severity: Severity::Medium,
                    cwe: "CWE-250",
                    owasp: "A05:2021",
                    description: "The Dockerfile switches to `USER root`, so a container compromise runs with root privileges inside the container.",
                    remediation: "Create an unprivileged user with `USER app` and drop capabilities.",
                }
                .draft(FindingSource::Whitebox, &file.rel, location, evidence, None),
                now,
            );
        } else if env_re.is_match(line) {
            push_finding(
                findings,
                RuleMeta {
                    module: "iac-docker-secret",
                    title: "Secret-like value baked into container image",
                    severity: Severity::High,
                    cwe: "CWE-798",
                    owasp: "A07:2021",
                    description: "An `ENV` or `ARG` instruction sets a secret-like variable. Image layers preserve the value for anyone who can pull the image.",
                    remediation: "Use BuildKit secret mounts at build time and inject runtime secrets from a secret manager.",
                }
                .draft(
                    FindingSource::Whitebox,
                    &file.rel,
                    location,
                    format!("{line_number}: {}", excerpt(&redact_assignment(line))),
                    None,
                ),
                now,
            );
        } else if pipe_re.is_match(line) {
            push_finding(
                findings,
                RuleMeta {
                    module: "iac-docker-remote-script",
                    title: "Remote script piped to shell in Dockerfile",
                    severity: Severity::Medium,
                    cwe: "CWE-494",
                    owasp: "A08:2021",
                    description: "A build step downloads a script and pipes it directly into a shell, allowing unverified remote code into the image.",
                    remediation: "Download a pinned artifact, verify its checksum or signature, then execute it.",
                }
                .draft(FindingSource::Whitebox, &file.rel, location, evidence, None),
                now,
            );
        } else if add_re.is_match(line) {
            push_finding(
                findings,
                RuleMeta {
                    module: "iac-docker-remote-add",
                    title: "Remote ADD instruction in Dockerfile",
                    severity: Severity::Low,
                    cwe: "CWE-494",
                    owasp: "A08:2021",
                    description: "`ADD` with a remote URL downloads content without integrity verification.",
                    remediation: "Use `COPY` and verify downloaded artifacts explicitly.",
                }
                .draft(FindingSource::Whitebox, &file.rel, location, evidence, None),
                now,
            );
        }
    }
}

fn workflow_regexes() -> &'static (Regex, Regex, Regex, Regex, Regex) {
    static REGEXES: OnceLock<(Regex, Regex, Regex, Regex, Regex)> = OnceLock::new();
    REGEXES.get_or_init(|| {
        (
            Regex::new(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)").expect("uses regex"),
            Regex::new(r"(?i)^\s*permissions:\s*write-all\s*$").expect("permissions regex"),
            Regex::new(r"^\s*pull_request_target\s*:").expect("prt regex"),
            Regex::new(r"^(\s*)(?:-\s*)?run:\s*(.*)$").expect("run regex"),
            Regex::new(r"\$\{\{\s*github\.event\.").expect("expr regex"),
        )
    })
}

fn is_workflow_file(rel: &str) -> bool {
    (rel.starts_with(".github/workflows/") || rel.contains("/.github/workflows/"))
        && (rel.ends_with(".yml") || rel.ends_with(".yaml"))
}

fn scan_workflow(file: &SourceFile, findings: &mut Vec<Finding>, now: &str) {
    let (uses_re, permissions_re, prt_re, run_re, expr_re) = workflow_regexes();
    let lines: Vec<&str> = file.text.lines().collect();
    for (line_index, line) in lines.iter().enumerate() {
        let line_number = line_index + 1;
        let location = format!("{}:{line_number}", file.rel);
        let evidence = format!("{line_number}: {}", excerpt(&redact_line(line, false)));
        if let Some(captures) = uses_re.captures(line) {
            let value = captures.get(1).map(|m| m.as_str()).unwrap_or_default();
            if !value.starts_with("./") && !value.starts_with("docker://") {
                let pinned = value
                    .split_once('@')
                    .map(|(_, rev)| {
                        rev.len() == 40 && rev.bytes().all(|byte| byte.is_ascii_hexdigit())
                    })
                    .unwrap_or(false);
                if !pinned {
                    push_finding(
                        findings,
                        RuleMeta {
                            module: "iac-actions-unpinned",
                            title: "GitHub Action not pinned to a commit SHA",
                            severity: Severity::Medium,
                            cwe: "CWE-1357",
                            owasp: "A06:2021",
                            description: "A workflow `uses:` reference tracks a tag or branch instead of a full commit SHA. A compromised or moved tag can run arbitrary code with workflow privileges.",
                            remediation: "Pin every third-party action to a reviewed 40-character commit SHA with a version comment.",
                        }
                        .draft(
                            FindingSource::Whitebox,
                            &file.rel,
                            location.clone(),
                            format!("{line_number}: uses: {value}"),
                            None,
                        ),
                        now,
                    );
                }
            }
        }
        if permissions_re.is_match(line) {
            push_finding(
                findings,
                RuleMeta {
                    module: "iac-actions-write-all",
                    title: "Workflow requests write-all permissions",
                    severity: Severity::Medium,
                    cwe: "CWE-250",
                    owasp: "A05:2021",
                    description: "`permissions: write-all` grants every available token scope to every step.",
                    remediation: "Default to `contents: read` and grant only the specific scopes each job needs.",
                }
                .draft(FindingSource::Whitebox, &file.rel, location.clone(), evidence.clone(), None),
                now,
            );
        }
        if prt_re.is_match(line) {
            push_finding(
                findings,
                RuleMeta {
                    module: "iac-actions-pull-request-target",
                    title: "pull_request_target trigger requires strict review",
                    severity: Severity::Medium,
                    cwe: "CWE-1357",
                    owasp: "A05:2021",
                    description: "`pull_request_target` runs with base-repository privileges and secrets. Checking out or executing pull request code in this context enables repository compromise.",
                    remediation: "Avoid checking out PR head code; use `pull_request` for untrusted code and minimize secrets.",
                }
                .draft(FindingSource::Whitebox, &file.rel, location.clone(), evidence.clone(), None),
                now,
            );
        }
        if let Some(captures) = run_re.captures(line) {
            let indent = captures.get(1).map(|m| m.as_str().len()).unwrap_or(0);
            let inline = captures.get(2).map(|m| m.as_str()).unwrap_or_default();
            let mut cursor = line_index;
            let is_block = inline.trim() == "|"
                || inline.trim() == ">"
                || inline.trim() == "|-"
                || inline.trim() == ">-";
            let mut flagged_lines = Vec::new();
            if expr_re.is_match(inline) {
                flagged_lines.push(line_number);
            }
            if is_block {
                cursor += 1;
                while cursor < lines.len() {
                    let candidate = lines[cursor];
                    let candidate_indent = candidate.chars().take_while(|ch| *ch == ' ').count();
                    if !candidate.trim().is_empty() && candidate_indent <= indent {
                        break;
                    }
                    if expr_re.is_match(candidate) {
                        flagged_lines.push(cursor + 1);
                    }
                    cursor += 1;
                }
            }
            for flagged in flagged_lines {
                let flagged_line = lines.get(flagged - 1).copied().unwrap_or_default();
                push_finding(
                    findings,
                    RuleMeta {
                        module: "iac-actions-script-injection",
                        title: "Event-controlled expression interpolated into run script",
                        severity: Severity::High,
                        cwe: "CWE-78",
                        owasp: "A03:2021",
                        description: "A `github.event.*` expression is interpolated directly into a `run:` script, so attacker-controlled event text can inject shell commands.",
                        remediation: "Pass event values through `env:` variables and quote them in the shell, or use a hardened action with typed inputs.",
                    }
                    .draft(
                        FindingSource::Whitebox,
                        &file.rel,
                        format!("{}:{flagged}", file.rel),
                        format!("{flagged}: {}", excerpt(&redact_line(flagged_line, false))),
                        None,
                    ),
                    now,
                );
            }
        }
    }
}

fn is_compose_file(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    (lower.starts_with("docker-compose") || lower.starts_with("compose"))
        && (lower.ends_with(".yml") || lower.ends_with(".yaml"))
}

fn scan_compose(file: &SourceFile, findings: &mut Vec<Finding>, now: &str) {
    for (line_index, line) in file.text.lines().enumerate() {
        let line_number = line_index + 1;
        let trimmed = line.trim();
        let location = format!("{}:{line_number}", file.rel);
        let evidence = format!("{line_number}: {}", excerpt(&redact_line(line, false)));
        if trimmed.starts_with('#') {
            continue;
        }
        let finding = if trimmed == "privileged: true" {
            Some(RuleMeta {
                module: "iac-compose-privileged",
                title: "Privileged container in compose file",
                severity: Severity::High,
                cwe: "CWE-250",
                owasp: "A05:2021",
                description: "`privileged: true` gives the container all host capabilities and device access.",
                remediation: "Remove `privileged` and add only the specific capabilities the service needs.",
            })
        } else if line.contains("/var/run/docker.sock") {
            Some(RuleMeta {
                module: "iac-compose-docker-socket",
                title: "Docker socket mounted in compose file",
                severity: Severity::High,
                cwe: "CWE-250",
                owasp: "A05:2021",
                description: "Mounting `/var/run/docker.sock` grants root-equivalent control of the host Docker daemon.",
                remediation: "Use a restricted socket proxy or avoid mounting the daemon socket.",
            })
        } else if matches!(
            trimmed,
            "network_mode: host" | "network_mode: \"host\"" | "network_mode: 'host'"
        ) {
            Some(RuleMeta {
                module: "iac-compose-host-network",
                title: "Host network mode in compose file",
                severity: Severity::Medium,
                cwe: "CWE-250",
                owasp: "A04:2021",
                description: "`network_mode: host` removes network isolation and exposes host services.",
                remediation: "Use a dedicated bridge network and publish only required ports.",
            })
        } else {
            None
        };
        if let Some(meta) = finding {
            push_finding(
                findings,
                meta.draft(FindingSource::Whitebox, &file.rel, location, evidence, None),
                now,
            );
        }
    }
}

fn scan_terraform(file: &SourceFile, findings: &mut Vec<Finding>, now: &str) {
    for (line_index, line) in file.text.lines().enumerate() {
        let line_number = line_index + 1;
        let trimmed = line.trim();
        if trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        let location = format!("{}:{line_number}", file.rel);
        let evidence = format!("{line_number}: {}", excerpt(&redact_line(line, false)));
        let meta = if line.contains("acl") && line.contains("\"public-read\"") {
            Some(RuleMeta {
                module: "iac-terraform-public-acl",
                title: "Public cloud storage ACL",
                severity: Severity::High,
                cwe: "CWE-284",
                owasp: "A01:2021",
                description: "A Terraform resource sets a public-read ACL, exposing stored objects to anyone.",
                remediation: "Use private ACLs plus explicit, reviewed bucket policies.",
            })
        } else if line.contains("publicly_accessible") && line.contains("true") {
            Some(RuleMeta {
                module: "iac-terraform-public-database",
                title: "Publicly accessible database",
                severity: Severity::High,
                cwe: "CWE-284",
                owasp: "A01:2021",
                description: "A Terraform database resource sets `publicly_accessible = true`.",
                remediation: "Place databases in private subnets and restrict security groups to application security groups.",
            })
        } else if line.contains("cidr_blocks") && line.contains("0.0.0.0/0") {
            Some(RuleMeta {
                module: "iac-terraform-open-ingress",
                title: "Ingress open to the internet",
                severity: Severity::Medium,
                cwe: "CWE-284",
                owasp: "A01:2021",
                description: "A Terraform ingress rule allows `0.0.0.0/0`.",
                remediation: "Restrict ingress to known CIDR ranges or a load balancer security group.",
            })
        } else {
            None
        };
        if let Some(meta) = meta {
            push_finding(
                findings,
                meta.draft(FindingSource::Whitebox, &file.rel, location, evidence, None),
                now,
            );
        }
    }
}

fn scan_iac_in_file(file: &SourceFile, findings: &mut Vec<Finding>, now: &str) {
    if is_dockerfile(&file.name) {
        scan_dockerfile(file, findings, now);
    }
    if is_workflow_file(&file.rel) {
        scan_workflow(file, findings, now);
    }
    if is_compose_file(&file.name) {
        scan_compose(file, findings, now);
    }
    if extension_of(&file.abs) == "tf" {
        scan_terraform(file, findings, now);
    }
}

// ---------------------------------------------------------------------------
// Dependency lockfile adapters
// ---------------------------------------------------------------------------

const LOCKFILE_NAMES: &[&str] = &[
    "Cargo.lock",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "go.sum",
    "requirements.txt",
    "poetry.lock",
    "Pipfile.lock",
    "Gemfile.lock",
    "composer.lock",
];

/// Find a bare executable on PATH.
#[must_use]
pub fn find_binary(binary: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    find_binary_in(binary, &path_var)
}

/// Find a bare executable in an explicit `PATH` value.
#[must_use]
pub fn find_binary_in_path(binary: &str, path_var: &std::ffi::OsStr) -> Option<PathBuf> {
    find_binary_in(binary, path_var)
}

#[cfg(unix)]
fn is_executable_file(candidate: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    candidate
        .metadata()
        .map(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable_file(candidate: &Path) -> bool {
    candidate.is_file()
}

fn binary_candidates(binary: &str, windows: bool) -> Vec<String> {
    let exe_suffix = if windows {
        ".exe"
    } else {
        std::env::consts::EXE_SUFFIX
    };
    let mut candidates = vec![format!("{binary}{exe_suffix}")];
    if windows {
        for suffix in [".cmd", ".bat", ""] {
            let candidate = format!("{binary}{suffix}");
            if !candidates.contains(&candidate) {
                candidates.push(candidate);
            }
        }
    }
    candidates
}

fn find_binary_in(binary: &str, path_var: &std::ffi::OsStr) -> Option<PathBuf> {
    let candidates = binary_candidates(binary, cfg!(windows));
    for dir in std::env::split_paths(path_var) {
        for name in &candidates {
            let candidate = dir.join(name);
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

fn dependency_audit_enabled() -> bool {
    std::env::var("FSECURITY_ENABLE_DEPENDENCY_AUDIT")
        .ok()
        .as_deref()
        == Some("1")
}

const DEPENDENCY_GATE_NOTE: &str = "skipped by default: set FSECURITY_ENABLE_DEPENDENCY_AUDIT=1 to allow advisory database network access";

/// Probe dependency adapter availability without executing anything.
#[must_use]
pub fn dependency_adapter_statuses(lockfiles: &[String]) -> Vec<AdapterStatus> {
    let has_rust = lockfiles.iter().any(|name| name.ends_with("Cargo.lock"));
    let has_npm = lockfiles.iter().any(|rel| {
        rel.ends_with("package-lock.json")
            || rel.ends_with("pnpm-lock.yaml")
            || rel.ends_with("yarn.lock")
    });
    let mut statuses = Vec::new();
    for (name, binary, relevant) in [
        ("osv-scanner", "osv-scanner", !lockfiles.is_empty()),
        ("cargo-audit", "cargo-audit", has_rust),
        ("npm", "npm", has_npm),
    ] {
        let available = find_binary(binary).is_some();
        let note = if !available {
            format!("{binary} is not installed on PATH; no dependency findings were fabricated")
        } else if !relevant {
            format!("{binary} is installed but no matching lockfile was detected")
        } else {
            format!("{binary} is installed and ready")
        };
        statuses.push(AdapterStatus {
            name: name.to_string(),
            binary: binary.to_string(),
            available,
            ran: false,
            note,
        });
    }
    statuses
}

fn parse_osv_json(text: &str, asset: &str, now: &str) -> Result<Vec<Finding>, String> {
    let value: serde_json::Value = serde_json::from_str(text).map_err(|error| error.to_string())?;
    let mut findings = Vec::new();
    let Some(results) = value.get("results").and_then(serde_json::Value::as_array) else {
        return Ok(findings);
    };
    for result in results {
        let Some(packages) = result.get("packages").and_then(serde_json::Value::as_array) else {
            continue;
        };
        for package in packages {
            let package_info = package
                .get("package")
                .cloned()
                .unwrap_or(serde_json::Value::Null);
            let name = package_info
                .get("name")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("unknown-package")
                .to_string();
            let version = package_info
                .get("version")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("unknown")
                .to_string();
            let Some(vulns) = package
                .get("vulnerabilities")
                .and_then(serde_json::Value::as_array)
            else {
                continue;
            };
            for vuln in vulns {
                let id = vuln
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("OSV-UNKNOWN");
                let summary = vuln
                    .get("summary")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("Known vulnerability in dependency");
                let severity_name = vuln
                    .get("database_specific")
                    .and_then(|specific| specific.get("severity"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("medium");
                let severity = match severity_name.to_ascii_uppercase().as_str() {
                    "CRITICAL" => Severity::Critical,
                    "HIGH" => Severity::High,
                    "LOW" => Severity::Low,
                    _ => Severity::Medium,
                };
                let cwe = vuln
                    .get("database_specific")
                    .and_then(|specific| specific.get("cwe_ids"))
                    .and_then(serde_json::Value::as_array)
                    .and_then(|items| items.first())
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("CWE-1104")
                    .to_string();
                let location = format!("{asset}#{name}@{version}");
                let draft = FindingDraft {
                    title: format!("Vulnerable dependency {name} ({id})"),
                    severity,
                    cvss: None,
                    cvss_vector: None,
                    cwe: Some(cwe),
                    owasp: Some("A06:2021".to_string()),
                    asset: asset.to_string(),
                    location: Some(location),
                    module: "dependency-osv".to_string(),
                    source: FindingSource::Whitebox,
                    description: format!(
                        "Dependency `{name}` version `{version}` is affected by {id}: {summary}"
                    ),
                    evidence: format!(
                        "{id} reported by osv-scanner for {name}@{version} in {asset}"
                    ),
                    reproduction: Some(format!("osv-scanner --lockfile {asset}")),
                    remediation:
                        "Upgrade or replace the affected dependency and re-run the lockfile audit."
                            .to_string(),
                };
                if let Ok(finding) = Finding::build(draft, now) {
                    findings.push(finding);
                }
            }
        }
    }
    Ok(findings)
}

fn parse_cargo_audit_json(text: &str, asset: &str, now: &str) -> Result<Vec<Finding>, String> {
    let value: serde_json::Value = serde_json::from_str(text).map_err(|error| error.to_string())?;
    let mut findings = Vec::new();
    let Some(list) = value
        .get("vulnerabilities")
        .and_then(|vulnerabilities| vulnerabilities.get("list"))
        .and_then(serde_json::Value::as_array)
    else {
        return Ok(findings);
    };
    for item in list {
        let advisory = item
            .get("advisory")
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        let package = item
            .get("package")
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        let id = advisory
            .get("id")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("RUSTSEC-UNKNOWN");
        let title = advisory
            .get("title")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("Known RustSec vulnerability in dependency");
        let package_name = package
            .get("name")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown-package");
        let version = package
            .get("version")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown");
        let cvss = advisory.get("cvss").and_then(serde_json::Value::as_f64);
        let severity = match cvss {
            Some(score) if score >= 9.0 => Severity::Critical,
            Some(score) if score >= 7.0 => Severity::High,
            Some(score) if score >= 4.0 => Severity::Medium,
            Some(_) => Severity::Low,
            None => Severity::Medium,
        };
        let location = format!("{asset}#{package_name}@{version}");
        let draft = FindingDraft {
            title: format!("Vulnerable dependency {package_name} ({id})"),
            severity,
            cvss,
            cvss_vector: None,
            cwe: Some("CWE-1104".to_string()),
            owasp: Some("A06:2021".to_string()),
            asset: asset.to_string(),
            location: Some(location),
            module: "dependency-cargo-audit".to_string(),
            source: FindingSource::Whitebox,
            description: format!(
                "RustSec advisory {id} affects `{package_name}` {version}: {title}"
            ),
            evidence: format!(
                "{id} reported by cargo audit for {package_name}@{version} in {asset}"
            ),
            reproduction: Some(format!("cargo audit --json # in {}", asset)),
            remediation:
                "Update the crate to a patched release or document a reviewed advisory ignore."
                    .to_string(),
        };
        if let Ok(finding) = Finding::build(draft, now) {
            findings.push(finding);
        }
    }
    Ok(findings)
}

fn parse_npm_audit_json(text: &str, asset: &str, now: &str) -> Result<Vec<Finding>, String> {
    let value: serde_json::Value = serde_json::from_str(text).map_err(|error| error.to_string())?;
    let mut findings = Vec::new();
    let Some(vulnerabilities) = value
        .get("vulnerabilities")
        .and_then(serde_json::Value::as_object)
    else {
        return Ok(findings);
    };
    for (name, entry) in vulnerabilities {
        let severity_name = entry
            .get("severity")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("medium");
        let severity = Severity::parse(severity_name).unwrap_or(Severity::Medium);
        let range = entry
            .get("range")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("*");
        let mut titles = Vec::new();
        if let Some(via) = entry.get("via").and_then(serde_json::Value::as_array) {
            for item in via {
                if let Some(title) = item.get("title").and_then(serde_json::Value::as_str) {
                    titles.push(title.to_string());
                } else if let Some(text) = item.as_str() {
                    titles.push(text.to_string());
                }
            }
        }
        let summary = if titles.is_empty() {
            format!("npm audit reports a {severity_name} vulnerability in {name}")
        } else {
            titles.join("; ")
        };
        let location = format!("{asset}#{name}");
        let draft = FindingDraft {
            title: format!("Vulnerable npm dependency {name}"),
            severity,
            cvss: None,
            cvss_vector: None,
            cwe: Some("CWE-1104".to_string()),
            owasp: Some("A06:2021".to_string()),
            asset: asset.to_string(),
            location: Some(location),
            module: "dependency-npm-audit".to_string(),
            source: FindingSource::Whitebox,
            description: format!("npm audit ({severity_name}, range {range}): {summary}"),
            evidence: format!(
                "npm audit JSON records {name} with severity {severity_name} in {asset}"
            ),
            reproduction: Some(format!("npm audit --json # in {}", asset)),
            remediation:
                "Run `npm audit fix` or pin a patched version and review transitive updates."
                    .to_string(),
        };
        if let Ok(finding) = Finding::build(draft, now) {
            findings.push(finding);
        }
    }
    Ok(findings)
}

struct AdapterRun {
    ran: bool,
    note: String,
}

fn run_osv(
    binary: &Path,
    lockfile_abs: &Path,
    lockfile_rel: &str,
    findings: &mut Vec<Finding>,
    now: &str,
) -> AdapterRun {
    let lock_arg = format!("--lockfile={}", lockfile_abs.display());
    let attempts: [Vec<String>; 2] = [
        vec!["--format=json".to_string(), lock_arg.clone()],
        vec![
            "scan".to_string(),
            "--format=json".to_string(),
            lock_arg.clone(),
        ],
    ];
    for args in attempts {
        match run_bounded(
            binary,
            &args,
            None,
            &[("NO_COLOR", "1")],
            ADAPTER_TIMEOUT,
            MAX_ADAPTER_OUTPUT,
        ) {
            Ok(output) => {
                if output.timed_out {
                    return AdapterRun {
                        ran: true,
                        note: format!(
                            "osv-scanner timed out on {lockfile_rel}; no dependency findings were fabricated"
                        ),
                    };
                }
                if output.stdout.trim().is_empty() {
                    continue;
                }
                return match parse_osv_json(&output.stdout, lockfile_rel, now) {
                    Ok(parsed) => {
                        let count = parsed.len();
                        findings.extend(parsed);
                        AdapterRun {
                            ran: true,
                            note: format!(
                                "osv-scanner ran on {lockfile_rel} (exit {:?}, output_truncated={}); parsed {count} findings",
                                output.exit_code, output.stdout_truncated
                            ),
                        }
                    }
                    Err(error) => AdapterRun {
                        ran: true,
                        note: format!(
                            "osv-scanner ran on {lockfile_rel} but output was not parseable: {error}"
                        ),
                    },
                };
            }
            Err(error) => {
                return AdapterRun {
                    ran: false,
                    note: format!("failed to execute osv-scanner: {error}"),
                };
            }
        }
    }
    AdapterRun {
        ran: false,
        note: format!(
            "osv-scanner produced no JSON for {lockfile_rel}; no dependency findings were fabricated"
        ),
    }
}

fn run_dependency_audit(
    root: &Path,
    lockfiles: &[String],
    findings: &mut Vec<Finding>,
    now: &str,
) -> Vec<AdapterStatus> {
    let mut statuses = dependency_adapter_statuses(lockfiles);
    let gate = dependency_audit_enabled();
    let mut osv_ran = false;
    let mut osv_notes = Vec::new();
    if let Some(osv_binary) = find_binary("osv-scanner")
        && !lockfiles.is_empty()
    {
        if gate {
            for rel in lockfiles.iter().take(8) {
                let run = run_osv(&osv_binary, &root.join(rel), rel, findings, now);
                osv_ran |= run.ran;
                osv_notes.push(run.note);
            }
        } else {
            osv_notes.push(format!("osv-scanner {DEPENDENCY_GATE_NOTE}"));
        }
    }
    let has_rust = lockfiles.iter().any(|name| name.ends_with("Cargo.lock"));
    let mut cargo_ran = false;
    let mut cargo_note = String::from("cargo-audit did not run");
    if let Some(cargo_audit) = find_binary("cargo-audit")
        && has_rust
    {
        if gate {
            let args = vec!["audit".to_string(), "--json".to_string()];
            match run_bounded(
                &cargo_audit,
                &args,
                Some(root),
                &[("NO_COLOR", "1")],
                ADAPTER_TIMEOUT,
                MAX_ADAPTER_OUTPUT,
            ) {
                Ok(output) => {
                    if output.timed_out {
                        cargo_note =
                            "cargo audit timed out; no dependency findings were fabricated"
                                .to_string();
                    } else {
                        match parse_cargo_audit_json(&output.stdout, "Cargo.lock", now) {
                            Ok(parsed) => {
                                let count = parsed.len();
                                findings.extend(parsed);
                                cargo_ran = true;
                                cargo_note = format!(
                                    "cargo audit ran (exit {:?}, output_truncated={}); parsed {count} findings",
                                    output.exit_code, output.stdout_truncated
                                );
                            }
                            Err(error) => {
                                cargo_note =
                                    format!("cargo audit output was not parseable: {error}");
                            }
                        }
                    }
                }
                Err(error) => cargo_note = format!("failed to execute cargo audit: {error}"),
            }
        } else {
            cargo_note = format!("cargo-audit {DEPENDENCY_GATE_NOTE}");
        }
    }
    let npm_gate = std::env::var("FSECURITY_ENABLE_NPM_AUDIT").ok().as_deref() == Some("1");
    let npm_lock = lockfiles
        .iter()
        .find(|rel| rel.ends_with("package-lock.json"))
        .cloned();
    let mut npm_ran = false;
    let mut npm_note = if npm_lock.is_none() {
        "npm audit did not run: no package-lock.json detected".to_string()
    } else if !npm_gate {
        "npm audit skipped: set FSECURITY_ENABLE_NPM_AUDIT=1 to allow registry access".to_string()
    } else {
        "npm audit did not run".to_string()
    };
    if npm_gate
        && let Some(npm_binary) = find_binary("npm")
        && let Some(rel) = npm_lock.as_deref()
    {
        let dir = root
            .join(rel)
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| root.to_path_buf());
        let args = vec!["audit".to_string(), "--json".to_string()];
        match run_bounded(
            &npm_binary,
            &args,
            Some(&dir),
            &[("NO_COLOR", "1")],
            ADAPTER_TIMEOUT,
            MAX_ADAPTER_OUTPUT,
        ) {
            Ok(output) => {
                if output.timed_out {
                    npm_note =
                        "npm audit timed out; no dependency findings were fabricated".to_string();
                } else {
                    match parse_npm_audit_json(&output.stdout, rel, now) {
                        Ok(parsed) => {
                            let count = parsed.len();
                            findings.extend(parsed);
                            npm_ran = true;
                            npm_note = format!(
                                "npm audit ran (exit {:?}, output_truncated={}); parsed {count} findings",
                                output.exit_code, output.stdout_truncated
                            );
                        }
                        Err(error) => {
                            npm_note = format!("npm audit output was not parseable: {error}")
                        }
                    }
                }
            }
            Err(error) => npm_note = format!("failed to execute npm audit: {error}"),
        }
    }
    for status in &mut statuses {
        match status.name.as_str() {
            "osv-scanner" => {
                status.ran = osv_ran;
                if !osv_notes.is_empty() {
                    status.note = osv_notes.join(" | ");
                }
            }
            "cargo-audit" => {
                status.ran = cargo_ran;
                if status.available && has_rust {
                    status.note = cargo_note.clone();
                }
            }
            "npm" => {
                status.ran = npm_ran;
                if status.available && npm_lock.is_some() {
                    status.note = npm_note.clone();
                }
            }
            _ => {}
        }
    }
    statuses
}

// ---------------------------------------------------------------------------
// Public entry points
// ---------------------------------------------------------------------------

/// Run a read-only white-box audit over `root`.
///
/// # Errors
///
/// Returns [`WhiteboxError`] when the root cannot be opened or walked.
#[cfg(unix)]
const INSECURE_PERMISSION_RULE: RuleMeta = RuleMeta {
    module: "whitebox.permissions",
    title: "Overly permissive file mode on sensitive configuration file",
    severity: Severity::Medium,
    cwe: "CWE-732",
    owasp: "A05:2021-Security Misconfiguration",
    description: "A sensitive environment, secret, or private-key file is readable or writable by group/other users on Unix.",
    remediation: "Restrict permissions to owner-only (chmod 600) and avoid storing secrets inside shared directories.",
};

#[cfg(unix)]
fn is_sensitive_config_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == ".env"
        || lower.starts_with(".env.")
        || lower.ends_with(".env")
        || lower.ends_with(".pem")
        || lower.ends_with(".key")
        || matches!(
            lower.as_str(),
            "id_rsa" | "id_ed25519" | "credentials.json" | "secrets.toml" | "secrets.json"
        )
}

#[cfg(unix)]
fn scan_insecure_permissions(file: &SourceFile, findings: &mut Vec<Finding>, now: &str) {
    use std::os::unix::fs::PermissionsExt;
    if !is_sensitive_config_name(&file.name) {
        return;
    }
    let Ok(meta) = std::fs::metadata(&file.abs) else {
        return;
    };
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        let draft = INSECURE_PERMISSION_RULE.draft(
            FindingSource::Whitebox,
            &file.rel,
            file.rel.clone(),
            format!(
                "{} has Unix mode {:04o} (expected 0600 or stricter)",
                file.rel, mode
            ),
            Some(format!("stat -c '%a %n' {}", file.rel)),
        );
        if let Ok(finding) = Finding::build(draft, now) {
            findings.push(finding);
        }
    }
}

#[cfg(not(unix))]
fn scan_insecure_permissions(_file: &SourceFile, _findings: &mut Vec<Finding>, _now: &str) {}

pub fn audit_workspace(
    root: impl AsRef<Path>,
    options: &AuditOptions,
) -> Result<AuditReport, WhiteboxError> {
    let started = Instant::now();
    let canonical = std::fs::canonicalize(root.as_ref())
        .map_err(|error| WhiteboxError::Workspace(error.to_string()))?;
    if !canonical.is_dir() {
        return Err(WhiteboxError::Workspace(format!(
            "{} is not a directory",
            canonical.display()
        )));
    }
    let (files, stats) = collect_sources(&canonical)?;
    let now = jiff::Timestamp::now().to_string();
    let mut findings = Vec::new();
    let mut lockfiles = Vec::new();
    for file in &files {
        if LOCKFILE_NAMES.contains(&file.name.as_str()) {
            lockfiles.push(file.rel.clone());
        }
        if options.secrets {
            scan_secrets_in_file(file, &mut findings, &now);
            scan_insecure_permissions(file, &mut findings, &now);
        }
        if options.sinks {
            scan_sinks_in_file(file, &mut findings, &now);
        }
        if options.iac {
            scan_iac_in_file(file, &mut findings, &now);
        }
    }
    let unique: Vec<String> = lockfiles
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let adapters = if options.deps {
        run_dependency_audit(&canonical, &unique, &mut findings, &now)
    } else {
        let mut statuses = dependency_adapter_statuses(&unique);
        for status in &mut statuses {
            if status.available {
                status.note = format!("{} (dependency audit disabled for this run)", status.note);
            }
        }
        statuses
    };
    sort_findings(&mut findings);
    Ok(AuditReport {
        root: canonical.display().to_string(),
        files_scanned: files.len() as u32,
        bytes_scanned: stats.bytes_scanned,
        skipped_files: stats.skipped_files,
        findings,
        adapters,
        duration_ms: started.elapsed().as_millis(),
    })
}

/// Run only the secret scanner over a workspace.
///
/// # Errors
///
/// Returns [`WhiteboxError`] when the root cannot be opened or walked.
pub fn scan_workspace_secrets(root: impl AsRef<Path>) -> Result<AuditReport, WhiteboxError> {
    audit_workspace(
        root,
        &AuditOptions {
            secrets: true,
            sinks: false,
            iac: false,
            deps: false,
        },
    )
}

/// Map of file extension counts for diagnostics (unused externally, kept for tests).
#[must_use]
pub fn language_summary(files: &[String]) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for rel in files {
        let ext = Path::new(rel)
            .extension()
            .and_then(|ext| ext.to_str())
            .unwrap_or("none")
            .to_ascii_lowercase();
        *counts.entry(ext).or_insert(0) += 1;
    }
    counts
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn write(root: &Path, rel: &str, content: &str) {
        let path = root.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("parent");
        }
        fs::write(path, content).expect("write");
    }

    fn no_deps() -> AuditOptions {
        AuditOptions {
            secrets: true,
            sinks: true,
            iac: true,
            deps: false,
        }
    }

    #[test]
    fn scanner_regexes_compile() {
        assert!(!secret_rules().is_empty());
        assert!(!sink_rules().is_empty());
        let (from, user, env, pipe, add, _) = dockerfile_regexes();
        assert!(from.is_match("FROM ubuntu:latest"));
        assert!(user.is_match("USER root"));
        assert!(env.is_match("ENV API_KEY=abc"));
        assert!(pipe.is_match("RUN curl https://x | sh"));
        assert!(add.is_match("ADD https://x/y.tar.gz /y"));
        let (uses, perms, prt, run, expr) = workflow_regexes();
        assert!(uses.is_match("      - uses: actions/checkout@v4"));
        assert!(perms.is_match("permissions: write-all"));
        assert!(prt.is_match("  pull_request_target:"));
        assert!(run.is_match("        run: echo hi"));
        assert!(expr.is_match("echo ${{ github.event.issue.title }}"));
    }

    #[test]
    fn finds_redacted_secrets_and_dangerous_sinks() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        let aws = format!("AKIA{}", "IOSFODNN7EXAMPLE");
        let github = format!("ghp_{}", "a".repeat(36));
        let stripe = format!("sk_live_{}", "9".repeat(24));
        write(root, "src/config.py", &format!("AWS_KEY = \"{aws}\"\n"));
        write(root, "src/tokens.txt", &format!("token={github}\n"));
        write(
            root,
            "src/app.py",
            "def f(user_id, cmd, raw):\n    cursor.execute(f\"SELECT * FROM users WHERE id = {user_id}\")\n    subprocess.run(cmd, shell=True)\n    eval(raw)\n    pickle.loads(raw)\n",
        );
        write(
            root,
            "web/app.js",
            "target.innerHTML = userInput;\nchild_process.exec(cmd);\neval(code);\nconst q = `SELECT * FROM t WHERE id = ${id}`;\n",
        );
        write(
            root,
            "cmd/main.go",
            "exec.Command(\"sh\", \"-c\", input)\nfmt.Sprintf(\"SELECT * FROM users WHERE id = %s\", id)\n",
        );
        write(
            root,
            "src/lib.rs",
            "unsafe {\n    std::ptr::read(p);\n}\nlet q = sqlx::query(&format!(\"SELECT * FROM t WHERE id = {}\", id));\n",
        );
        write(
            root,
            "service/.env",
            &format!("APP_SECRET={stripe}\nDEBUG=true\n"),
        );
        let pem_header = format!("-----BEGIN {}PRIVATE KEY-----", "RSA ");
        let pem_footer = format!("-----END {}PRIVATE KEY-----", "RSA ");
        write(
            root,
            "src/private.pem",
            &format!("{pem_header}\nnot-a-real-key\n{pem_footer}\n"),
        );

        let report = audit_workspace(root, &no_deps()).expect("audit");
        let modules: BTreeSet<String> = report.findings.iter().map(|f| f.module.clone()).collect();
        for expected in [
            "secret-aws-access-key",
            "secret-github-token",
            "secret-stripe-live-key",
            "secret-private-key-block",
            "secret-dotenv",
            "sink-sql-injection",
            "sink-command-injection",
            "sink-code-injection",
            "sink-unsafe-deserialization",
            "sink-xss",
            "sink-unsafe-rust",
        ] {
            assert!(
                modules.contains(expected),
                "missing {expected} in {modules:?}"
            );
        }
        // Secrets must never appear raw in findings.
        for finding in &report.findings {
            let combined = format!(
                "{} {} {}",
                finding.description, finding.evidence, finding.title
            );
            assert!(!combined.contains(&aws));
            assert!(!combined.contains(&github));
            assert!(!combined.contains(&stripe));
        }
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.evidence.contains("<redacted"))
        );
        assert!(
            report
                .findings
                .iter()
                .all(|f| f.source == FindingSource::Whitebox)
        );
    }

    #[test]
    fn multiple_secrets_on_one_line_and_sink_lines_never_leak() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        let secret_one = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
        let secret_two = format!("SupersecretKeyValue{}", "123");
        let secret_three = format!("{}{}", "sk_live_", "9".repeat(24));
        let mixed = format!(
            "API_KEY=\"{secret_one}\" DB_PASSWORD=\"{secret_two}\"; subprocess.run(cmd, shell=True)\n"
        );
        write(root, "src/mixed.py", &mixed);
        write(
            root,
            "Dockerfile",
            &format!(
                "FROM ubuntu:22.04\nRUN curl \"https://example.invalid/i.sh?API_TOKEN={secret_three}\" | sh\n"
            ),
        );
        let report = audit_workspace(root, &no_deps()).expect("audit");
        let serialized = serde_json::to_string(&report).expect("json");
        for secret in [&secret_one, &secret_two, &secret_three] {
            assert!(
                !serialized.contains(secret.as_str()),
                "raw secret leaked: {secret}"
            );
        }
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.module == "sink-command-injection"),
            "mixed line must still produce the sink finding"
        );
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.module == "iac-docker-remote-script"),
            "docker line must still produce the IaC finding"
        );
        assert!(serialized.contains("<redacted len="));
    }

    #[test]
    fn flags_iac_misconfigurations() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        write(
            root,
            "Dockerfile",
            "FROM ubuntu:latest\nUSER root\nENV API_SECRET=abc123\nRUN curl https://example.invalid/install.sh | sh\nADD https://example.invalid/a.tar.gz /a\n",
        );
        write(
            root,
            ".github/workflows/ci.yml",
            "on:\n  push:\n  pull_request_target:\npermissions: write-all\njobs:\n  build:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n      - run: echo ${{ github.event.issue.title }}\n      - run: |\n          echo ${{ github.event.pull_request.body }}\n",
        );
        write(
            root,
            "docker-compose.yml",
            "services:\n  app:\n    privileged: true\n    network_mode: host\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n",
        );
        write(
            root,
            "infra/main.tf",
            "resource \"aws_s3_bucket_acl\" \"x\" {\n  acl = \"public-read\"\n}\nresource \"x\" {\n  publicly_accessible = true\n  cidr_blocks = [\"0.0.0.0/0\"]\n}\n",
        );

        let report = audit_workspace(root, &no_deps()).expect("audit");
        let pairs: BTreeSet<(String, Option<String>)> = report
            .findings
            .iter()
            .map(|finding| (finding.module.clone(), finding.location.clone()))
            .collect();
        let has_module = |module: &str| {
            report
                .findings
                .iter()
                .any(|finding| finding.module == module)
        };
        for expected in [
            "iac-docker-base-image",
            "iac-docker-root-user",
            "iac-docker-secret",
            "iac-docker-remote-script",
            "iac-docker-remote-add",
            "iac-actions-unpinned",
            "iac-actions-write-all",
            "iac-actions-pull-request-target",
            "iac-actions-script-injection",
            "iac-compose-privileged",
            "iac-compose-docker-socket",
            "iac-compose-host-network",
            "iac-terraform-public-acl",
            "iac-terraform-public-database",
            "iac-terraform-open-ingress",
        ] {
            assert!(has_module(expected), "missing {expected} in {:?}", pairs);
        }
        // The SHA-pinned checkout line must not produce an unpinned finding.
        let unpinned = report
            .findings
            .iter()
            .filter(|finding| finding.module == "iac-actions-unpinned")
            .count();
        assert_eq!(unpinned, 1);
        // The Dockerfile secret value must be redacted.
        assert!(
            report
                .findings
                .iter()
                .all(|finding| !finding.evidence.contains("abc123"))
        );
    }

    #[test]
    fn walker_skips_symlinks_binaries_and_large_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        write(root, "src/a.py", "print('ok')\n");
        write(root, "src/b.rs", "fn helper() {}\n");
        write(root, "assets/logo.png", "PNG");
        write(root, "target/generated.rs", "fn main() {}\n");
        #[cfg(unix)]
        let _outside_dir = {
            let outside_dir = tempfile::tempdir().expect("outside tempdir");
            let outside = outside_dir.path().join("outside.txt");
            fs::write(&outside, "data").expect("outside");
            std::os::unix::fs::symlink(&outside, root.join("link.txt")).expect("symlink");
            outside_dir
        };
        let report = audit_workspace(root, &no_deps()).expect("audit");
        assert_eq!(report.files_scanned, 2);
        #[cfg(unix)]
        assert!(report.skipped_files >= 2);
        #[cfg(not(unix))]
        assert!(report.skipped_files >= 1);
    }

    #[test]
    fn binary_candidates_include_windows_script_launchers() {
        assert_eq!(
            binary_candidates("npm", true),
            vec!["npm.exe", "npm.cmd", "npm.bat", "npm"]
        );
        assert_eq!(
            binary_candidates("npm", false),
            vec![format!("npm{}", std::env::consts::EXE_SUFFIX)]
        );
    }

    #[cfg(windows)]
    #[test]
    fn find_binary_in_finds_windows_cmd_launcher() {
        let dir = tempfile::tempdir().expect("tempdir");
        let launcher = dir.path().join("npm.cmd");
        fs::write(&launcher, "@echo off\r\n").expect("write launcher");
        let found = find_binary_in("npm", dir.path().as_os_str()).expect("find npm.cmd launcher");
        assert_eq!(found, launcher);
    }

    #[test]
    fn missing_dependency_tools_are_reported_honestly() {
        let statuses = dependency_adapter_statuses(&[
            "Cargo.lock".to_string(),
            "package-lock.json".to_string(),
        ]);
        assert_eq!(statuses.len(), 3);
        for status in &statuses {
            if !status.available {
                assert!(!status.ran);
                assert!(status.note.contains("not installed"));
            }
        }
        assert!(
            find_binary_in("definitely-not-a-real-binary-xyz", std::ffi::OsStr::new("")).is_none()
        );
    }

    #[test]
    fn dependency_parsers_map_vulnerabilities() {
        let osv = r#"{
          "results": [{
            "packages": [{
              "package": {"name": "demo-pkg", "version": "1.0.0"},
              "vulnerabilities": [{
                "id": "GHSA-TEST-0001",
                "summary": "Demo issue",
                "database_specific": {"severity": "HIGH", "cwe_ids": ["CWE-79"]}
              }]
            }]
          }]
        }"#;
        let findings =
            parse_osv_json(osv, "package-lock.json", "2026-12-23T01:00:00Z").expect("osv");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::High);
        assert!(findings[0].title.contains("demo-pkg"));
        assert_eq!(findings[0].cwe.as_deref(), Some("CWE-79"));

        let cargo = r#"{
          "vulnerabilities": {"list": [{
            "advisory": {"id": "RUSTSEC-2099-0001", "title": "Demo advisory", "cvss": 8.2},
            "package": {"name": "demo-crate", "version": "0.1.0"}
          }]}
        }"#;
        let findings =
            parse_cargo_audit_json(cargo, "Cargo.lock", "2026-12-23T01:00:00Z").expect("cargo");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::High);

        let npm = r#"{
          "vulnerabilities": {
            "left-pad": {"severity": "critical", "range": "<1.3.0", "via": [{"title": "Prototype pollution"}]}
          }
        }"#;
        let findings =
            parse_npm_audit_json(npm, "package-lock.json", "2026-12-23T01:00:00Z").expect("npm");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Critical);
        assert!(findings[0].description.contains("Prototype pollution"));
    }

    #[test]
    fn audit_of_clean_workspace_has_no_findings() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        write(
            root,
            "src/main.rs",
            "fn main() {\n    println!(\"hello\");\n}\n",
        );
        write(root, "README.md", "# Clean\nNo secrets here.\n");
        let report = audit_workspace(root, &no_deps()).expect("audit");
        assert!(
            report.findings.is_empty(),
            "unexpected: {:?}",
            report.findings
        );
        assert_eq!(report.files_scanned, 2);
    }

    #[cfg(unix)]
    #[test]
    fn scan_flags_world_readable_env_and_accepts_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        let insecure = root.join("config.env");
        let secure = root.join("private.env");
        write(root, "config.env", "APP_NAME=demo\n");
        write(root, "private.env", "APP_NAME=demo\n");
        std::fs::set_permissions(&insecure, std::fs::Permissions::from_mode(0o666))
            .expect("chmod 666");
        std::fs::set_permissions(&secure, std::fs::Permissions::from_mode(0o600))
            .expect("chmod 600");

        let report = audit_workspace(root, &no_deps()).expect("audit");
        let perm_findings: Vec<_> = report
            .findings
            .iter()
            .filter(|finding| finding.cwe.as_deref() == Some("CWE-732"))
            .collect();
        assert_eq!(perm_findings.len(), 1, "unexpected: {perm_findings:?}");
        assert_eq!(perm_findings[0].location.as_deref(), Some("config.env"));
    }
}
