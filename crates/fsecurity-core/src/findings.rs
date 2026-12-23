// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Furkan Köykıran

//! Finding model, evidence ledger (SQLite + append-only JSONL) and helpers.
//!
//! Every finding has a deterministic dedup key derived from
//! `module|asset|location|title` and a proof hash over its description,
//! evidence and reproduction. Persisting the same dedup key again increments
//! `occurrences` and keeps the original id and `first_seen` timestamp.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::sha256_hex;

/// Maximum evidence text stored per finding (bytes).
pub const MAX_EVIDENCE_BYTES: usize = 64 * 1024;

/// Finding severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Critical impact (CVSS 9.0-10.0).
    Critical,
    /// High impact (CVSS 7.0-8.9).
    High,
    /// Medium impact (CVSS 4.0-6.9).
    Medium,
    /// Low impact (CVSS 0.1-3.9).
    Low,
    /// Informational observation.
    Info,
}

impl Severity {
    /// Wire name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Info => "info",
        }
    }

    /// Parse a severity name case-insensitively.
    ///
    /// # Errors
    ///
    /// Returns an error message for unknown levels.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "critical" => Ok(Self::Critical),
            "high" => Ok(Self::High),
            "medium" => Ok(Self::Medium),
            "low" => Ok(Self::Low),
            "info" | "informational" => Ok(Self::Info),
            other => Err(format!(
                "invalid severity `{other}` (expected critical|high|medium|low|info)"
            )),
        }
    }

    /// Sort rank, higher is more severe.
    #[must_use]
    pub fn rank(self) -> u8 {
        match self {
            Self::Critical => 4,
            Self::High => 3,
            Self::Medium => 2,
            Self::Low => 1,
            Self::Info => 0,
        }
    }

    /// SARIF 2.1.0 result level.
    #[must_use]
    pub fn sarif_level(self) -> &'static str {
        match self {
            Self::Critical | Self::High => "error",
            Self::Medium => "warning",
            Self::Low | Self::Info => "note",
        }
    }

    /// All severities from most to least severe.
    #[must_use]
    pub fn all() -> [Self; 5] {
        [
            Self::Critical,
            Self::High,
            Self::Medium,
            Self::Low,
            Self::Info,
        ]
    }
}

/// Where a finding originated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FindingSource {
    /// White-box workspace analyzer.
    Whitebox,
    /// Black-box network probe.
    Blackbox,
    /// Manually recorded by the operator or agent after verification.
    Manual,
}

impl FindingSource {
    /// Wire name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Whitebox => "whitebox",
            Self::Blackbox => "blackbox",
            Self::Manual => "manual",
        }
    }

    /// Parse a source name case-insensitively.
    ///
    /// # Errors
    ///
    /// Returns an error message for unknown sources.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "whitebox" => Ok(Self::Whitebox),
            "blackbox" => Ok(Self::Blackbox),
            "manual" => Ok(Self::Manual),
            other => Err(format!(
                "invalid source `{other}` (expected whitebox|blackbox|manual)"
            )),
        }
    }
}

/// Structured finding stored in the ledger and exported in reports.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    /// Stable human-facing id derived from `dedup_key`.
    pub id: String,
    /// Full SHA-256 dedup key.
    pub dedup_key: String,
    /// Short finding title.
    pub title: String,
    /// Severity.
    pub severity: Severity,
    /// Optional numeric CVSS score (0.0-10.0).
    pub cvss: Option<f64>,
    /// Optional CVSS vector string.
    pub cvss_vector: Option<String>,
    /// Optional CWE identifier, for example `CWE-89`.
    pub cwe: Option<String>,
    /// Optional OWASP Top 10 mapping, for example `A03:2021`.
    pub owasp: Option<String>,
    /// Affected asset: URL or workspace-relative file path.
    pub asset: String,
    /// Optional location detail (`file:line` or endpoint).
    pub location: Option<String>,
    /// Analyzer or probe module name.
    pub module: String,
    /// Finding source.
    pub source: FindingSource,
    /// What was found and why it matters.
    pub description: String,
    /// Redacted evidence text (request/response excerpt, matched pattern).
    pub evidence: String,
    /// Optional reproduction command or request.
    pub reproduction: Option<String>,
    /// Remediation guidance.
    pub remediation: String,
    /// SHA-256 of description + evidence + reproduction.
    pub proof_hash: String,
    /// First observation timestamp (RFC 3339).
    pub first_seen: String,
    /// Latest observation timestamp (RFC 3339).
    pub last_seen: String,
    /// Number of times this dedup key has been recorded.
    pub occurrences: u32,
}

/// Input for [`Finding::build`].
#[derive(Debug, Clone)]
pub struct FindingDraft {
    /// Short finding title.
    pub title: String,
    /// Severity.
    pub severity: Severity,
    /// Optional numeric CVSS score.
    pub cvss: Option<f64>,
    /// Optional CVSS vector.
    pub cvss_vector: Option<String>,
    /// Optional CWE identifier.
    pub cwe: Option<String>,
    /// Optional OWASP mapping.
    pub owasp: Option<String>,
    /// Affected asset.
    pub asset: String,
    /// Optional location detail.
    pub location: Option<String>,
    /// Analyzer or probe module name.
    pub module: String,
    /// Finding source.
    pub source: FindingSource,
    /// Description.
    pub description: String,
    /// Redacted evidence.
    pub evidence: String,
    /// Optional reproduction.
    pub reproduction: Option<String>,
    /// Remediation guidance.
    pub remediation: String,
}

/// Deterministic dedup key over module, asset, location and title.
#[must_use]
pub fn dedup_key(module: &str, asset: &str, location: Option<&str>, title: &str) -> String {
    let normalize = |value: &str| {
        value
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase()
    };
    let asset = asset.replace('\\', "/");
    let canonical = format!(
        "{}\n{}\n{}\n{}",
        normalize(module),
        normalize(&asset),
        normalize(location.unwrap_or("")),
        normalize(title)
    );
    sha256_hex(canonical.as_bytes())
}

/// Deterministic proof hash over description, evidence and reproduction.
#[must_use]
pub fn proof_hash(description: &str, evidence: &str, reproduction: Option<&str>) -> String {
    let canonical = format!(
        "{}\n{}\n{}",
        description.trim(),
        evidence.trim(),
        reproduction.unwrap_or("").trim()
    );
    sha256_hex(canonical.as_bytes())
}

/// Mask a secret so it never enters logs or reports.
///
/// Only the byte length is revealed; no hash prefix is published, so low
/// entropy values cannot be confirmed through offline brute force.
#[must_use]
pub fn mask_secret(secret: &str) -> String {
    format!("<redacted len={}>", secret.len())
}

fn check_field_len(value: &str, field: &str, max: usize) -> Result<(), String> {
    if value.len() > max {
        Err(format!("finding {field} exceeds {max} bytes"))
    } else {
        Ok(())
    }
}

impl Finding {
    /// Build a finding with deterministic dedup key, id and proof hash.
    ///
    /// # Errors
    ///
    /// Returns an error message when required fields are empty or CVSS is out
    /// of range.
    pub fn build(draft: FindingDraft, now: &str) -> Result<Self, String> {
        if draft.title.trim().is_empty() {
            return Err("finding title must not be empty".to_string());
        }
        if draft.asset.trim().is_empty() {
            return Err("finding asset must not be empty".to_string());
        }
        if draft.module.trim().is_empty() {
            return Err("finding module must not be empty".to_string());
        }
        if draft.description.trim().is_empty() {
            return Err("finding description must not be empty".to_string());
        }
        if let Some(cvss) = draft.cvss
            && (!cvss.is_finite() || !(0.0..=10.0).contains(&cvss))
        {
            return Err("cvss must be between 0.0 and 10.0".to_string());
        }
        check_field_len(&draft.title, "title", 300)?;
        check_field_len(&draft.asset, "asset", 2048)?;
        check_field_len(&draft.module, "module", 128)?;
        check_field_len(&draft.description, "description", 16 * 1024)?;
        check_field_len(&draft.remediation, "remediation", 16 * 1024)?;
        if let Some(location) = &draft.location {
            check_field_len(location, "location", 512)?;
        }
        if let Some(reproduction) = &draft.reproduction {
            check_field_len(reproduction, "reproduction", 16 * 1024)?;
        }
        if let Some(cwe) = &draft.cwe {
            check_field_len(cwe, "cwe", 32)?;
        }
        if let Some(owasp) = &draft.owasp {
            check_field_len(owasp, "owasp", 64)?;
        }
        if let Some(vector) = &draft.cvss_vector {
            check_field_len(vector, "cvss_vector", 128)?;
        }
        let mut evidence = draft.evidence;
        if evidence.len() > MAX_EVIDENCE_BYTES {
            let mut boundary = MAX_EVIDENCE_BYTES;
            while !evidence.is_char_boundary(boundary) {
                boundary -= 1;
            }
            evidence.truncate(boundary);
            evidence.push_str("\n[evidence truncated]");
        }
        let dedup = dedup_key(
            &draft.module,
            &draft.asset,
            draft.location.as_deref(),
            &draft.title,
        );
        let id = format!("FSEC-{}", dedup[..12].to_ascii_uppercase());
        let hash = proof_hash(&draft.description, &evidence, draft.reproduction.as_deref());
        Ok(Self {
            id,
            dedup_key: dedup,
            title: draft.title.trim().to_string(),
            severity: draft.severity,
            cvss: draft.cvss,
            cvss_vector: draft.cvss_vector,
            cwe: draft.cwe,
            owasp: draft.owasp,
            asset: draft.asset.trim().replace('\\', "/"),
            location: draft.location,
            module: draft.module.trim().to_string(),
            source: draft.source,
            description: draft.description.trim().to_string(),
            evidence,
            reproduction: draft.reproduction,
            remediation: draft.remediation.trim().to_string(),
            proof_hash: hash,
            first_seen: now.to_string(),
            last_seen: now.to_string(),
            occurrences: 1,
        })
    }
}

/// Filter for [`Ledger::list`].
#[derive(Debug, Clone, Default)]
pub struct FindingFilter {
    /// Only this severity.
    pub severity: Option<Severity>,
    /// Only this source.
    pub source: Option<FindingSource>,
    /// Only this module.
    pub module: Option<String>,
    /// Maximum rows.
    pub limit: Option<usize>,
}

/// Result of inserting or updating a finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpsertOutcome {
    /// Stable finding id.
    pub id: String,
    /// Full dedup key.
    pub dedup_key: String,
    /// True when the finding did not exist before.
    pub created: bool,
    /// Occurrence count after the upsert.
    pub occurrences: u32,
    /// Proof hash after the upsert.
    pub proof_hash: String,
}

/// Observed HTTP surface entry stored for panels and reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SurfaceItem {
    /// Observed URL.
    pub url: String,
    /// HTTP method used (or planned for non-fetched discovery entries).
    pub method: String,
    /// HTTP status code when observed.
    pub status: Option<u16>,
    /// Content type header when present.
    pub content_type: Option<String>,
    /// Response body length in bytes when observed.
    pub length: Option<usize>,
    /// Surface kind: `page`, `robots`, `sitemap`, `security_txt`, `openapi`, `exposure`, `tls`.
    pub kind: String,
    /// Short note.
    pub notes: String,
    /// Observation timestamp (RFC 3339).
    pub observed_at: String,
}

/// Evidence ledger errors.
#[derive(Debug, Error)]
pub enum LedgerError {
    /// Filesystem failure.
    #[error("ledger I/O error: {0}")]
    Io(String),
    /// SQLite failure.
    #[error("ledger database error: {0}")]
    Sqlite(String),
    /// JSON failure.
    #[error("ledger JSON error: {0}")]
    Json(String),
}

impl From<rusqlite::Error> for LedgerError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error.to_string())
    }
}

impl From<std::io::Error> for LedgerError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

/// SQLite finding and surface ledger with an append-only JSONL mirror.
///
/// The SQLite database is canonical; `evidence.jsonl` next to it receives one
/// JSON event per upsert for immutable audit trails.
#[derive(Debug)]
pub struct Ledger {
    connection: Connection,
    jsonl_path: PathBuf,
    sqlite_path: PathBuf,
}

fn is_locked_error(error: &rusqlite::Error) -> bool {
    matches!(
        error,
        rusqlite::Error::SqliteFailure(details, _)
            if matches!(
                details.code,
                rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
            )
    )
}

fn retry_locked<T>(
    mut operation: impl FnMut() -> Result<T, rusqlite::Error>,
) -> Result<T, rusqlite::Error> {
    let mut attempts = 0u32;
    loop {
        match operation() {
            Ok(value) => return Ok(value),
            Err(error) if attempts < 40 && is_locked_error(&error) => {
                attempts += 1;
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(error) => return Err(error),
        }
    }
}

impl Ledger {
    /// Open or create a ledger at `path`.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError`] when parent directories or the database cannot
    /// be created.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, LedgerError> {
        let sqlite_path = path.as_ref().to_path_buf();
        if let Some(parent) = sqlite_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let connection = Connection::open(&sqlite_path)?;
        // Set the busy handler before switching journal mode so concurrent
        // MCP connections wait for the WAL transition instead of failing.
        connection.busy_timeout(std::time::Duration::from_secs(30))?;
        retry_locked(|| {
            let journal_mode: String =
                connection.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
            if !journal_mode.eq_ignore_ascii_case("wal") {
                connection.execute_batch("PRAGMA journal_mode = WAL;")?;
            }
            Ok(())
        })?;
        retry_locked(|| {
            connection.execute_batch(
                "PRAGMA synchronous = NORMAL;
             CREATE TABLE IF NOT EXISTS findings (
               dedup_key TEXT PRIMARY KEY,
               id TEXT NOT NULL,
               title TEXT NOT NULL,
               severity TEXT NOT NULL,
               cvss REAL,
               cvss_vector TEXT,
               cwe TEXT,
               owasp TEXT,
               asset TEXT NOT NULL,
               location TEXT,
               module TEXT NOT NULL,
               source TEXT NOT NULL,
               description TEXT NOT NULL,
               evidence TEXT NOT NULL,
               reproduction TEXT,
               remediation TEXT NOT NULL,
               proof_hash TEXT NOT NULL,
               first_seen TEXT NOT NULL,
               last_seen TEXT NOT NULL,
               occurrences INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS surface (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               url TEXT NOT NULL,
               method TEXT NOT NULL,
               status INTEGER,
               content_type TEXT,
               length INTEGER,
               kind TEXT NOT NULL,
               notes TEXT NOT NULL,
               observed_at TEXT NOT NULL,
               UNIQUE(url, method, kind)
             );",
            )
        })?;
        let jsonl_path = sqlite_path
            .parent()
            .map(|parent| parent.join("evidence.jsonl"))
            .unwrap_or_else(|| PathBuf::from("evidence.jsonl"));
        Ok(Self {
            connection,
            jsonl_path,
            sqlite_path,
        })
    }

    /// Canonical SQLite path.
    #[must_use]
    pub fn sqlite_path(&self) -> &Path {
        &self.sqlite_path
    }

    /// Append-only JSONL mirror path.
    #[must_use]
    pub fn jsonl_path(&self) -> &Path {
        &self.jsonl_path
    }

    /// Insert a finding or update the existing record with the same dedup key.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError`] on database or append failures.
    pub fn upsert(&mut self, finding: &Finding) -> Result<UpsertOutcome, LedgerError> {
        // BEGIN IMMEDIATE serializes concurrent writers so occurrence counts
        // cannot race between separate MCP connections.
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<(String, u32)> = transaction
            .query_row(
                "SELECT id, occurrences FROM findings WHERE dedup_key = ?1",
                params![finding.dedup_key],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let outcome = if let Some((id, occurrences)) = existing {
            let occurrences = occurrences + 1;
            transaction.execute(
                "UPDATE findings SET title=?2, severity=?3, cvss=?4, cvss_vector=?5, cwe=?6, owasp=?7,
                 asset=?8, location=?9, module=?10, source=?11, description=?12, evidence=?13,
                 reproduction=?14, remediation=?15, proof_hash=?16, last_seen=?17, occurrences=?18
                 WHERE dedup_key=?1",
                params![
                    finding.dedup_key,
                    finding.title,
                    finding.severity.as_str(),
                    finding.cvss,
                    finding.cvss_vector,
                    finding.cwe,
                    finding.owasp,
                    finding.asset,
                    finding.location,
                    finding.module,
                    finding.source.as_str(),
                    finding.description,
                    finding.evidence,
                    finding.reproduction,
                    finding.remediation,
                    finding.proof_hash,
                    finding.last_seen,
                    occurrences,
                ],
            )?;
            UpsertOutcome {
                id,
                dedup_key: finding.dedup_key.clone(),
                created: false,
                occurrences,
                proof_hash: finding.proof_hash.clone(),
            }
        } else {
            transaction.execute(
                "INSERT INTO findings (dedup_key, id, title, severity, cvss, cvss_vector, cwe, owasp,
                 asset, location, module, source, description, evidence, reproduction, remediation,
                 proof_hash, first_seen, last_seen, occurrences)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20)",
                params![
                    finding.dedup_key,
                    finding.id,
                    finding.title,
                    finding.severity.as_str(),
                    finding.cvss,
                    finding.cvss_vector,
                    finding.cwe,
                    finding.owasp,
                    finding.asset,
                    finding.location,
                    finding.module,
                    finding.source.as_str(),
                    finding.description,
                    finding.evidence,
                    finding.reproduction,
                    finding.remediation,
                    finding.proof_hash,
                    finding.first_seen,
                    finding.last_seen,
                    finding.occurrences,
                ],
            )?;
            UpsertOutcome {
                id: finding.id.clone(),
                dedup_key: finding.dedup_key.clone(),
                created: true,
                occurrences: finding.occurrences,
                proof_hash: finding.proof_hash.clone(),
            }
        };
        transaction.commit()?;
        let event = serde_json::json!({
            "event": if outcome.created { "upsert" } else { "update" },
            "id": outcome.id,
            "dedup_key": outcome.dedup_key,
            "occurrences": outcome.occurrences,
            "proof_hash": outcome.proof_hash,
            "finding": finding,
        });
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.jsonl_path)?;
        use std::io::Write as _;
        writeln!(
            file,
            "{}",
            serde_json::to_string(&event).map_err(|error| LedgerError::Json(error.to_string()))?
        )?;
        Ok(outcome)
    }

    /// List findings ordered by severity (most severe first) then id.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError`] on query or decode failures.
    pub fn list(&self, filter: &FindingFilter) -> Result<Vec<Finding>, LedgerError> {
        let mut statement = self.connection.prepare(
            "SELECT dedup_key, id, title, severity, cvss, cvss_vector, cwe, owasp, asset, location,
             module, source, description, evidence, reproduction, remediation, proof_hash,
             first_seen, last_seen, occurrences FROM findings",
        )?;
        let rows = statement.query_map([], |row| {
            let severity_raw: String = row.get(3)?;
            let source_raw: String = row.get(11)?;
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                severity_raw,
                row.get::<_, Option<f64>>(4)?,
                row.get::<_, Option<String>>(5)?,
                row.get::<_, Option<String>>(6)?,
                row.get::<_, Option<String>>(7)?,
                row.get::<_, String>(8)?,
                row.get::<_, Option<String>>(9)?,
                row.get::<_, String>(10)?,
                source_raw,
                row.get::<_, String>(12)?,
                row.get::<_, String>(13)?,
                row.get::<_, Option<String>>(14)?,
                row.get::<_, String>(15)?,
                row.get::<_, String>(16)?,
                row.get::<_, String>(17)?,
                row.get::<_, String>(18)?,
                row.get::<_, u32>(19)?,
            ))
        })?;
        let mut findings = Vec::new();
        for row in rows {
            let (
                dedup_key,
                id,
                title,
                severity_raw,
                cvss,
                cvss_vector,
                cwe,
                owasp,
                asset,
                location,
                module,
                source_raw,
                description,
                evidence,
                reproduction,
                remediation,
                proof,
                first_seen,
                last_seen,
                occurrences,
            ) = row?;
            let severity = Severity::parse(&severity_raw).map_err(LedgerError::Json)?;
            let source = FindingSource::parse(&source_raw).map_err(LedgerError::Json)?;
            let finding = Finding {
                id,
                dedup_key,
                title,
                severity,
                cvss,
                cvss_vector,
                cwe,
                owasp,
                asset,
                location,
                module,
                source,
                description,
                evidence,
                reproduction,
                remediation,
                proof_hash: proof,
                first_seen,
                last_seen,
                occurrences,
            };
            if let Some(wanted) = filter.severity
                && finding.severity != wanted
            {
                continue;
            }
            if let Some(wanted) = filter.source
                && finding.source != wanted
            {
                continue;
            }
            if let Some(wanted) = &filter.module
                && finding.module != *wanted
            {
                continue;
            }
            findings.push(finding);
        }
        sort_findings(&mut findings);
        if let Some(limit) = filter.limit {
            findings.truncate(limit);
        }
        Ok(findings)
    }

    /// Count findings per severity.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError`] on query failures.
    pub fn severity_counts(&self) -> Result<BTreeMap<Severity, u32>, LedgerError> {
        let mut counts = BTreeMap::new();
        for severity in Severity::all() {
            counts.insert(severity, 0);
        }
        let mut statement = self
            .connection
            .prepare("SELECT severity, COUNT(*) FROM findings GROUP BY severity")?;
        let rows = statement.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, u32>(1)?))
        })?;
        for row in rows {
            let (severity_raw, count) = row?;
            if let Ok(severity) = Severity::parse(&severity_raw) {
                counts.insert(severity, count);
            }
        }
        Ok(counts)
    }

    /// Record or refresh an observed surface item.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError`] on database failures.
    pub fn record_surface(&mut self, item: &SurfaceItem) -> Result<(), LedgerError> {
        self.connection.execute(
            "INSERT INTO surface (url, method, status, content_type, length, kind, notes, observed_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8)
             ON CONFLICT(url, method, kind) DO UPDATE SET
               status=excluded.status, content_type=excluded.content_type, length=excluded.length,
               notes=excluded.notes, observed_at=excluded.observed_at",
            params![
                item.url,
                item.method,
                item.status,
                item.content_type,
                item.length.map(|value| value as i64),
                item.kind,
                item.notes,
                item.observed_at,
            ],
        )?;
        Ok(())
    }

    /// List observed surface items in insertion order.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError`] on query failures.
    pub fn list_surface(&self) -> Result<Vec<SurfaceItem>, LedgerError> {
        let mut statement = self.connection.prepare(
            "SELECT url, method, status, content_type, length, kind, notes, observed_at FROM surface ORDER BY id ASC",
        )?;
        let rows = statement.query_map([], |row| {
            Ok(SurfaceItem {
                url: row.get(0)?,
                method: row.get(1)?,
                status: row.get::<_, Option<i64>>(2)?.map(|value| value as u16),
                content_type: row.get(3)?,
                length: row.get::<_, Option<i64>>(4)?.map(|value| value as usize),
                kind: row.get(5)?,
                notes: row.get(6)?,
                observed_at: row.get(7)?,
            })
        })?;
        let mut items = Vec::new();
        for row in rows {
            items.push(row?);
        }
        Ok(items)
    }
}

/// Sort findings deterministically: most severe first, then id ascending.
pub fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|left, right| {
        right
            .severity
            .rank()
            .cmp(&left.severity.rank())
            .then_with(|| left.id.cmp(&right.id))
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn draft(module: &str, title: &str, asset: &str, location: Option<&str>) -> FindingDraft {
        FindingDraft {
            title: title.to_string(),
            severity: Severity::High,
            cvss: Some(8.1),
            cvss_vector: Some("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N".to_string()),
            cwe: Some("CWE-89".to_string()),
            owasp: Some("A03:2021".to_string()),
            asset: asset.to_string(),
            location: location.map(ToString::to_string),
            module: module.to_string(),
            source: FindingSource::Whitebox,
            description: "Unsanitized input reaches a query.".to_string(),
            evidence: "src/app.py:12: cursor.execute(f\"SELECT ...\")".to_string(),
            reproduction: Some("fsecurity audit .".to_string()),
            remediation: "Use parameterized queries.".to_string(),
        }
    }

    #[test]
    fn dedup_key_and_proof_hash_are_deterministic() {
        let first = Finding::build(
            draft(
                "sink-sql",
                "SQL injection",
                "src/app.py",
                Some("src/app.py:12"),
            ),
            "2026-12-23T01:00:00Z",
        )
        .expect("finding");
        let second = Finding::build(
            draft(
                "sink-sql",
                "SQL  injection",
                "src/app.py",
                Some("src/app.py:12"),
            ),
            "2026-12-23T02:00:00Z",
        )
        .expect("finding");
        assert_eq!(first.dedup_key, second.dedup_key);
        assert_eq!(first.id, second.id);
        assert_eq!(first.proof_hash, second.proof_hash);
        assert!(first.id.starts_with("FSEC-"));
        let mut changed = draft(
            "sink-sql",
            "SQL injection",
            "src/app.py",
            Some("src/app.py:12"),
        );
        changed.evidence.push_str(" more");
        let third = Finding::build(changed, "2026-12-23T02:00:00Z").expect("finding");
        assert_ne!(first.proof_hash, third.proof_hash);
        assert_eq!(first.dedup_key, third.dedup_key);
    }

    #[test]
    fn ledger_deduplicates_and_mirrors_jsonl() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = dir.path().join("state").join("ledger.sqlite");
        let mut ledger = Ledger::open(&db).expect("open");
        let finding = Finding::build(
            draft("sink-sql", "SQL injection", "src/app.py", None),
            "2026-12-23T01:00:00Z",
        )
        .expect("finding");
        let first = ledger.upsert(&finding).expect("upsert");
        assert!(first.created);
        assert_eq!(first.occurrences, 1);
        let mut later = finding.clone();
        later.last_seen = "2026-12-23T03:00:00Z".to_string();
        let second = ledger.upsert(&later).expect("upsert again");
        assert!(!second.created);
        assert_eq!(second.occurrences, 2);
        assert_eq!(second.id, first.id);
        let listed = ledger.list(&FindingFilter::default()).expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].occurrences, 2);
        assert_eq!(listed[0].first_seen, "2026-12-23T01:00:00Z");
        assert_eq!(listed[0].last_seen, "2026-12-23T03:00:00Z");
        let jsonl = std::fs::read_to_string(ledger.jsonl_path()).expect("jsonl");
        assert_eq!(jsonl.lines().count(), 2);
        assert!(
            jsonl
                .lines()
                .next()
                .expect("line")
                .contains("\"event\":\"upsert\"")
        );
    }

    #[test]
    fn severity_filter_and_masking_work() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut ledger = Ledger::open(dir.path().join("ledger.sqlite")).expect("open");
        let low = Finding::build(
            FindingDraft {
                severity: Severity::Low,
                title: "Missing header".to_string(),
                module: "http-headers".to_string(),
                asset: "http://127.0.0.1:8080/".to_string(),
                source: FindingSource::Blackbox,
                ..draft("x", "x", "x", None)
            },
            "2026-12-23T01:00:00Z",
        )
        .expect("low");
        ledger
            .upsert(
                &Finding::build(
                    draft("sink-sql", "SQL injection", "src/app.py", None),
                    "2026-12-23T01:00:00Z",
                )
                .expect("high"),
            )
            .expect("upsert");
        ledger.upsert(&low).expect("upsert");
        let only_low = ledger
            .list(&FindingFilter {
                severity: Some(Severity::Low),
                ..FindingFilter::default()
            })
            .expect("list");
        assert_eq!(only_low.len(), 1);
        assert_eq!(only_low[0].title, "Missing header");
        let all = ledger.list(&FindingFilter::default()).expect("list");
        assert_eq!(all[0].severity, Severity::High);
        assert_eq!(all[1].severity, Severity::Low);
        let fake = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
        let masked = mask_secret(&fake);
        assert!(!masked.contains(&fake));
        assert!(masked.contains("len=20"));
        assert!(!masked.contains("sha256"));
    }

    #[test]
    fn concurrent_upserts_do_not_lose_occurrences() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = dir.path().join("ledger.sqlite");
        let finding = Finding::build(
            draft("sink-sql", "SQL injection", "src/app.py", None),
            "2026-12-23T01:00:00Z",
        )
        .expect("finding");
        let mut handles = Vec::new();
        for _ in 0..2 {
            let db = db.clone();
            let finding = finding.clone();
            handles.push(std::thread::spawn(move || {
                let mut ledger = Ledger::open(&db).expect("open");
                for _ in 0..10 {
                    ledger.upsert(&finding).expect("upsert");
                }
            }));
        }
        for handle in handles {
            handle.join().expect("join");
        }
        let ledger = Ledger::open(&db).expect("open");
        let listed = ledger.list(&FindingFilter::default()).expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].occurrences, 20);
    }

    #[test]
    fn oversized_manual_fields_are_rejected() {
        let mut oversized = draft("manual", "Manual", "asset", None);
        oversized.title = "x".repeat(400);
        assert!(Finding::build(oversized, "2026-12-23T01:00:00Z").is_err());
        let mut oversized = draft("manual", "Manual", "asset", None);
        oversized.module = "m".repeat(200);
        assert!(Finding::build(oversized, "2026-12-23T01:00:00Z").is_err());
    }

    #[test]
    fn surface_items_upsert() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut ledger = Ledger::open(dir.path().join("ledger.sqlite")).expect("open");
        let item = SurfaceItem {
            url: "http://127.0.0.1:8080/robots.txt".to_string(),
            method: "GET".to_string(),
            status: Some(200),
            content_type: Some("text/plain".to_string()),
            length: Some(42),
            kind: "robots".to_string(),
            notes: "disallow rules found".to_string(),
            observed_at: "2026-12-23T01:00:00Z".to_string(),
        };
        ledger.record_surface(&item).expect("record");
        let mut updated = item.clone();
        updated.status = Some(404);
        ledger.record_surface(&updated).expect("record again");
        let items = ledger.list_surface().expect("list");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].status, Some(404));
    }
}
