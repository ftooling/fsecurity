// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Furkan Köykıran

//! Schema-lock verification test for the fsecurity MCP server.

use fsecurity_mcp::schema_lock::validate_schema_lock;
use fsecurity_mcp::{
    FsecurityMcpServer, SCHEMA_LOCK_JSON, SchemaLockFile, render_lock, tool_specs,
};
use serde_json::Value;

#[test]
fn checked_in_schema_lock_matches_registry() {
    let lock = SchemaLockFile::embedded().expect("embedded lock parses");
    let specs = tool_specs();
    validate_schema_lock(&specs, &lock).expect("checked-in lock must match every tool schema");
    assert_eq!(
        render_lock(&specs).trim_end(),
        SCHEMA_LOCK_JSON.trim_end(),
        "regenerate schema-lock.json with `cargo run -p fsecurity-mcp -- --print-schema-lock` and review the diff"
    );
    assert_eq!(lock.tools.len(), 11);
}

#[test]
fn every_tool_schema_is_an_object_and_server_validates() {
    let dir = tempfile::tempdir().expect("tempdir");
    let server =
        FsecurityMcpServer::from_paths(Some(dir.path().to_path_buf()), None, None).expect("server");
    server.validate().expect("registry validates");
    for spec in tool_specs() {
        let schema = spec.schema();
        assert_eq!(
            schema.get("type").and_then(Value::as_str),
            Some("object"),
            "{}",
            spec.name
        );
        assert_eq!(
            schema.get("additionalProperties").and_then(Value::as_bool),
            Some(false),
            "{} must reject unknown arguments",
            spec.name
        );
        let definition = spec.definition();
        assert!(definition.description.is_some());
    }
}

#[test]
fn external_tool_schema_exposes_ffuf_wordlist() {
    let spec = tool_specs()
        .into_iter()
        .find(|spec| spec.name == "external_tool")
        .expect("external_tool spec");
    let schema = spec.schema();
    assert_eq!(
        schema["properties"]["wordlist"]["type"].as_str(),
        Some("string")
    );
}
