// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Furkan Köykıran

//! Native stdio MCP server for `fsecurity`.
//!
//! Ten typed tools expose the Scope Guard, white-box workspace audit, secret
//! scanner, scope-bound HTTP probes, finding ledger, deterministic report
//! exporters and declarative `fcode` UI panel snapshots. Every tool schema is
//! locked by SHA-256 in `schema-lock.json`; the server refuses to start when a
//! schema drifts.

pub mod schema_lock;
pub mod server;
pub mod tools;

pub use fsecurity_core as core;
pub use rmcp::model::Tool;
pub use schema_lock::{SCHEMA_LOCK_JSON, SchemaLockFile, render_lock, schema_sha256};
pub use server::{FsecurityMcpServer, serve_stdio};
pub use tools::{SERVER_NAME, SERVER_VERSION, ServerContext, ToolError, ToolSpec, tool_specs};

/// Usage instructions advertised during MCP `initialize`.
pub const SERVER_INSTRUCTIONS: &str = "Scope-bound security workbench for authorized testing. Passive probes work in passive mode; active and deep probes require explicit scope mode flags and fail closed before any socket is opened. Workspace audits are read-only on the target; findings go to the local evidence ledger and exports stay inside the configured workspace root.";
