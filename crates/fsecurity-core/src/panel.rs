// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Furkan Köykıran

//! Declarative UI panel wire contract (schema version 1, shared with fcode).
//!
//! `panel_snapshot` MCP tool results and `fcode` panel renderers exchange
//! exactly these five JSON shapes:
//!
//! - `status_ledger`: `{"schema_version":1,"kind":"status_ledger","badge":{"label":"...","tone":"..."},"items":[{"label":"...","value":"...","tone":"..."}]}`
//! - `key_value`: `{"schema_version":1,"kind":"key_value","entries":[{"key":"...","value":"..."}]}`
//! - `table`: `{"schema_version":1,"kind":"table","columns":["..."],"rows":[["..."]],"empty_text":"..."}`
//! - `log_stream`: `{"schema_version":1,"kind":"log_stream","lines":[{"ts":"...","level":"...","text":"..."}]}`
//! - `action_bar`: `{"schema_version":1,"kind":"action_bar","actions":[{"id":"...","label":"...","command":"...","args":["..."]}]}`
//!
//! Every snapshot must stay within [`MAX_PANEL_BYTES`] (256 KiB) when encoded.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Current panel wire schema version.
pub const PANEL_SCHEMA_VERSION: u32 = 1;
/// Hard cap on a serialized panel snapshot in bytes (256 KiB).
pub const MAX_PANEL_BYTES: usize = 256 * 1024;

/// Semantic tone for badges and ledger items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tone {
    /// Neutral state without semantic weight.
    Neutral,
    /// Product accent highlight.
    Accent,
    /// Healthy or allowed state.
    Ok,
    /// Attention needed.
    Warn,
    /// Blocked, denied, or critical state.
    Danger,
}

/// Log line severity for `log_stream` panels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    /// Informational entry.
    Info,
    /// Warning entry.
    Warn,
    /// Error entry.
    Error,
}

/// Compact state badge rendered in a top bar or panel header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Badge {
    /// Short badge text.
    pub label: String,
    /// Semantic tone.
    pub tone: Tone,
}

/// One label/value status row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusItem {
    /// Row label.
    pub label: String,
    /// Row value.
    pub value: String,
    /// Semantic tone.
    pub tone: Tone,
}

/// Payload of a `status_ledger` panel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusLedgerPanel {
    /// Wire schema version.
    pub schema_version: u32,
    /// State badge.
    pub badge: Badge,
    /// Ledger rows.
    pub items: Vec<StatusItem>,
}

/// One key/value entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyValueEntry {
    /// Entry key.
    pub key: String,
    /// Entry value.
    pub value: String,
}

/// Payload of a `key_value` panel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyValuePanel {
    /// Wire schema version.
    pub schema_version: u32,
    /// Entries in display order.
    pub entries: Vec<KeyValueEntry>,
}

/// Payload of a `table` panel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TablePanel {
    /// Wire schema version.
    pub schema_version: u32,
    /// Column headers.
    pub columns: Vec<String>,
    /// Rows; every row must have exactly `columns.len()` cells.
    pub rows: Vec<Vec<String>>,
    /// Text shown when `rows` is empty.
    pub empty_text: String,
}

/// One log line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogLine {
    /// RFC 3339 timestamp.
    pub ts: String,
    /// Severity level.
    pub level: LogLevel,
    /// Line text.
    pub text: String,
}

/// Payload of a `log_stream` panel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogStreamPanel {
    /// Wire schema version.
    pub schema_version: u32,
    /// Lines in chronological order.
    pub lines: Vec<LogLine>,
}

/// One operator action button.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PanelAction {
    /// Stable action identifier.
    pub id: String,
    /// Button label.
    pub label: String,
    /// Bare executable name (no path separators).
    pub command: String,
    /// Argument vector passed verbatim without a shell.
    pub args: Vec<String>,
}

/// Payload of an `action_bar` panel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionBar {
    /// Wire schema version.
    pub schema_version: u32,
    /// Actions in display order.
    pub actions: Vec<PanelAction>,
}

/// Any panel snapshot accepted by the shared contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PanelSnapshot {
    /// Status ledger panel (`status_ledger`).
    StatusLedger {
        /// Wire schema version.
        schema_version: u32,
        /// State badge.
        badge: Badge,
        /// Ledger rows.
        items: Vec<StatusItem>,
    },
    /// Key/value panel (`key_value`).
    KeyValue {
        /// Wire schema version.
        schema_version: u32,
        /// Entries in display order.
        entries: Vec<KeyValueEntry>,
    },
    /// Table panel (`table`).
    Table {
        /// Wire schema version.
        schema_version: u32,
        /// Column headers.
        columns: Vec<String>,
        /// Rows.
        rows: Vec<Vec<String>>,
        /// Empty-state text.
        empty_text: String,
    },
    /// Log stream panel (`log_stream`).
    LogStream {
        /// Wire schema version.
        schema_version: u32,
        /// Log lines.
        lines: Vec<LogLine>,
    },
    /// Action bar panel (`action_bar`).
    ActionBar {
        /// Wire schema version.
        schema_version: u32,
        /// Action buttons.
        actions: Vec<PanelAction>,
    },
}

/// Panel validation and encoding errors.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PanelError {
    /// The payload used an unsupported `schema_version`.
    #[error("unsupported panel schema_version {0}")]
    SchemaVersion(u32),
    /// A table row width did not match the column count.
    #[error("table row {row} has {found} cells, expected {expected}")]
    RowWidth {
        /// Zero-based row index.
        row: usize,
        /// Header count.
        expected: usize,
        /// Actual cell count.
        found: usize,
    },
    /// A required label, key, command or identifier was empty.
    #[error("empty {field}")]
    EmptyField {
        /// Name of the offending field.
        field: &'static str,
    },
    /// An action used an executable with path separators or traversal.
    #[error("unsafe action command `{0}`")]
    UnsafeCommand(String),
    /// Encoding failed.
    #[error("panel encoding failed: {0}")]
    Encode(String),
    /// The encoded snapshot exceeded [`MAX_PANEL_BYTES`].
    #[error("panel snapshot is {bytes} bytes, limit is {limit} bytes")]
    TooLarge {
        /// Serialized byte length.
        bytes: usize,
        /// Allowed byte length.
        limit: usize,
    },
}

impl PanelSnapshot {
    /// Construct a `status_ledger` snapshot.
    #[must_use]
    pub fn status_ledger(badge: Badge, items: Vec<StatusItem>) -> Self {
        Self::StatusLedger {
            schema_version: PANEL_SCHEMA_VERSION,
            badge,
            items,
        }
    }

    /// Construct a `key_value` snapshot.
    #[must_use]
    pub fn key_value(entries: Vec<KeyValueEntry>) -> Self {
        Self::KeyValue {
            schema_version: PANEL_SCHEMA_VERSION,
            entries,
        }
    }

    /// Construct a `table` snapshot.
    #[must_use]
    pub fn table(
        columns: Vec<String>,
        rows: Vec<Vec<String>>,
        empty_text: impl Into<String>,
    ) -> Self {
        Self::Table {
            schema_version: PANEL_SCHEMA_VERSION,
            columns,
            rows,
            empty_text: empty_text.into(),
        }
    }

    /// Construct a `log_stream` snapshot.
    #[must_use]
    pub fn log_stream(lines: Vec<LogLine>) -> Self {
        Self::LogStream {
            schema_version: PANEL_SCHEMA_VERSION,
            lines,
        }
    }

    /// Construct an `action_bar` snapshot.
    #[must_use]
    pub fn action_bar(actions: Vec<PanelAction>) -> Self {
        Self::ActionBar {
            schema_version: PANEL_SCHEMA_VERSION,
            actions,
        }
    }

    /// Stable wire name of the panel kind.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::StatusLedger { .. } => "status_ledger",
            Self::KeyValue { .. } => "key_value",
            Self::Table { .. } => "table",
            Self::LogStream { .. } => "log_stream",
            Self::ActionBar { .. } => "action_bar",
        }
    }

    /// Validate schema version, non-empty required fields and row widths.
    ///
    /// # Errors
    ///
    /// Returns [`PanelError`] describing the first violated rule.
    pub fn validate(&self) -> Result<(), PanelError> {
        let version = match self {
            Self::StatusLedger { schema_version, .. }
            | Self::KeyValue { schema_version, .. }
            | Self::Table { schema_version, .. }
            | Self::LogStream { schema_version, .. }
            | Self::ActionBar { schema_version, .. } => *schema_version,
        };
        if version != PANEL_SCHEMA_VERSION {
            return Err(PanelError::SchemaVersion(version));
        }
        match self {
            Self::StatusLedger { badge, items, .. } => {
                if badge.label.trim().is_empty() {
                    return Err(PanelError::EmptyField {
                        field: "badge.label",
                    });
                }
                for item in items {
                    if item.label.trim().is_empty() {
                        return Err(PanelError::EmptyField {
                            field: "items.label",
                        });
                    }
                }
            }
            Self::KeyValue { entries, .. } => {
                for entry in entries {
                    if entry.key.trim().is_empty() {
                        return Err(PanelError::EmptyField {
                            field: "entries.key",
                        });
                    }
                }
            }
            Self::Table { columns, rows, .. } => {
                if columns.is_empty() || columns.iter().any(|column| column.trim().is_empty()) {
                    return Err(PanelError::EmptyField { field: "columns" });
                }
                for (row_index, row) in rows.iter().enumerate() {
                    if row.len() != columns.len() {
                        return Err(PanelError::RowWidth {
                            row: row_index,
                            expected: columns.len(),
                            found: row.len(),
                        });
                    }
                }
            }
            Self::LogStream { lines, .. } => {
                for line in lines {
                    if line.text.trim().is_empty() {
                        return Err(PanelError::EmptyField {
                            field: "lines.text",
                        });
                    }
                }
            }
            Self::ActionBar { actions, .. } => {
                for action in actions {
                    if action.id.trim().is_empty() {
                        return Err(PanelError::EmptyField {
                            field: "actions.id",
                        });
                    }
                    if action.label.trim().is_empty() {
                        return Err(PanelError::EmptyField {
                            field: "actions.label",
                        });
                    }
                    if action.command.trim().is_empty()
                        || action.command.contains('/')
                        || action.command.contains('\\')
                        || action.command.contains("..")
                    {
                        return Err(PanelError::UnsafeCommand(action.command.clone()));
                    }
                }
            }
        }
        Ok(())
    }

    /// Validate and encode the snapshot as bounded JSON text.
    ///
    /// # Errors
    ///
    /// Returns [`PanelError::TooLarge`] when the encoded JSON exceeds
    /// [`MAX_PANEL_BYTES`], or another [`PanelError`] for invalid payloads.
    pub fn to_json_string_bounded(&self) -> Result<String, PanelError> {
        self.validate()?;
        let encoded =
            serde_json::to_string(self).map_err(|error| PanelError::Encode(error.to_string()))?;
        if encoded.len() > MAX_PANEL_BYTES {
            return Err(PanelError::TooLarge {
                bytes: encoded.len(),
                limit: MAX_PANEL_BYTES,
            });
        }
        Ok(encoded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_badge() -> Badge {
        Badge {
            label: "Scope: 2 targets".to_string(),
            tone: Tone::Ok,
        }
    }

    #[test]
    fn status_ledger_matches_wire_contract() {
        let snapshot = PanelSnapshot::status_ledger(
            sample_badge(),
            vec![StatusItem {
                label: "Mode".to_string(),
                value: "active".to_string(),
                tone: Tone::Accent,
            }],
        );
        let value: serde_json::Value =
            serde_json::from_str(&snapshot.to_json_string_bounded().expect("encode"))
                .expect("json");
        assert_eq!(value["schema_version"], 1);
        assert_eq!(value["kind"], "status_ledger");
        assert_eq!(value["badge"]["label"], "Scope: 2 targets");
        assert_eq!(value["badge"]["tone"], "ok");
        assert_eq!(value["items"][0]["label"], "Mode");
        assert_eq!(value["items"][0]["tone"], "accent");
    }

    #[test]
    fn all_five_kinds_round_trip() {
        let snapshots = vec![
            PanelSnapshot::status_ledger(sample_badge(), vec![]),
            PanelSnapshot::key_value(vec![KeyValueEntry {
                key: "slug".to_string(),
                value: "fsecurity".to_string(),
            }]),
            PanelSnapshot::table(
                vec!["A".to_string(), "B".to_string()],
                vec![vec!["1".to_string(), "2".to_string()]],
                "nothing here",
            ),
            PanelSnapshot::log_stream(vec![LogLine {
                ts: "2026-01-01T00:00:00Z".to_string(),
                level: LogLevel::Info,
                text: "started".to_string(),
            }]),
            PanelSnapshot::action_bar(vec![PanelAction {
                id: "run".to_string(),
                label: "Run".to_string(),
                command: "fsecurity".to_string(),
                args: vec!["--version".to_string()],
            }]),
        ];
        for snapshot in snapshots {
            let encoded = snapshot.to_json_string_bounded().expect("encode");
            let decoded: PanelSnapshot = serde_json::from_str(&encoded).expect("decode");
            assert_eq!(decoded, snapshot);
        }
    }

    #[test]
    fn table_row_width_and_unsafe_action_are_rejected() {
        let bad_table = PanelSnapshot::table(vec!["A".to_string()], vec![vec![]], "empty");
        assert!(matches!(
            bad_table.validate(),
            Err(PanelError::RowWidth { .. })
        ));

        let bad_action = PanelSnapshot::action_bar(vec![PanelAction {
            id: "x".to_string(),
            label: "X".to_string(),
            command: "../evil".to_string(),
            args: vec![],
        }]);
        assert!(matches!(
            bad_action.validate(),
            Err(PanelError::UnsafeCommand(_))
        ));
    }

    #[test]
    fn oversized_snapshot_is_rejected() {
        let big = "x".repeat(MAX_PANEL_BYTES);
        let snapshot = PanelSnapshot::key_value(vec![KeyValueEntry {
            key: "blob".to_string(),
            value: big,
        }]);
        assert!(matches!(
            snapshot.to_json_string_bounded(),
            Err(PanelError::TooLarge { .. })
        ));
    }
}
