// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Furkan Köykıran

//! Core engine for `fsecurity`: fail-closed Scope Guard, evidence ledger,
//! white-box workspace analyzers, scope-bound black-box probes and reports.

pub mod blackbox;
pub mod findings;
pub mod panel;
pub(crate) mod process;
pub mod report;
pub mod scope;
pub mod tools;
pub mod whitebox;

pub use blackbox::{
    CORS_PROBE_ORIGIN, ProbeError, ProbeOptions, ProbeReport, TlsReport, X509Summary,
    body_similarity, check_cors_headers, parse_x509_summary, probe_http_surface,
};

pub use findings::{
    Finding, FindingDraft, FindingFilter, FindingSource, Ledger, LedgerError, Severity,
    SurfaceItem, UpsertOutcome,
};
pub use panel::{
    ActionBar, Badge, KeyValueEntry, KeyValuePanel, LogLevel, LogLine, LogStreamPanel,
    MAX_PANEL_BYTES, PANEL_SCHEMA_VERSION, PanelAction, PanelError, PanelSnapshot, StatusItem,
    StatusLedgerPanel, TablePanel, Tone,
};
pub use report::{ReportFormat, export_report};
pub use scope::{IpClass, ProbeClass, RateLimiter, Scope, ScopeDecision, ScopeError, ScopeMode};
pub use tools::{
    ExternalError, ExternalOptions, ExternalPlan, ExternalRun, ExternalTool, plan_external,
    run_external,
};
pub use whitebox::{
    AdapterStatus, AuditOptions, AuditReport, WhiteboxError, audit_workspace,
    dependency_adapter_statuses, find_binary, redact_sensitive_text, scan_workspace_secrets,
};

/// Crate identifier used by diagnostics.
pub const CRATE_NAME: &str = "fsecurity-core";
/// Version re-exported for reports and server identity.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Lowercase hexadecimal SHA-256 of arbitrary bytes.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    let mut output = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

/// Write bytes to `path` without following a final symbolic link.
///
/// On Unix the file is opened with `O_NOFOLLOW`, so a symlink at the final
/// component fails instead of writing to its target.
///
/// # Errors
///
/// Returns the underlying [`std::io::Error`] when opening or writing fails.
pub fn write_file_nofollow(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.flush()
}
