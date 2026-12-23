// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Furkan Köykıran

//! SHA-256 schema lock for MCP tool contracts.
//!
//! Every tool schema is hashed over canonical JSON (sorted object keys). The
//! checked-in `schema-lock.json` is the reviewed contract: a refactor or
//! dependency update that silently widens a tool schema fails closed until
//! the lock is regenerated and reviewed.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// Current lock format version.
pub const SCHEMA_LOCK_VERSION: u32 = 1;
/// Checked-in tool schema hashes.
pub const SCHEMA_LOCK_JSON: &str = include_str!("../schema-lock.json");

/// The checked-in lock file shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaLockFile {
    /// Lock format version.
    pub lock_version: u32,
    /// Tool name to lowercase SHA-256 hex digest.
    pub tools: BTreeMap<String, String>,
}

impl SchemaLockFile {
    /// Parse the embedded manifest.
    ///
    /// # Errors
    ///
    /// Returns an error string when the manifest is invalid JSON or uses an
    /// unsupported format version.
    pub fn embedded() -> Result<Self, String> {
        let lock: Self = serde_json::from_str(SCHEMA_LOCK_JSON)
            .map_err(|error| format!("schema lock is invalid: {error}"))?;
        if lock.lock_version != SCHEMA_LOCK_VERSION {
            return Err(format!(
                "schema lock version {} is unsupported",
                lock.lock_version
            ));
        }
        Ok(lock)
    }
}

/// Recursively sort object keys so hashes do not depend on map ordering.
#[must_use]
pub fn canonical_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut sorted = Map::new();
            for key in keys {
                sorted.insert(key.clone(), canonical_json(&map[key]));
            }
            Value::Object(sorted)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonical_json).collect()),
        other => other.clone(),
    }
}

/// Canonical lowercase SHA-256 of one tool JSON schema.
#[must_use]
pub fn schema_sha256(schema: &Map<String, Value>) -> String {
    let bytes = serde_json::to_vec(&canonical_json(&Value::Object(schema.clone())))
        .expect("JSON schema values always serialize");
    let digest = Sha256::digest(bytes);
    let mut output = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

/// Validate that every registered schema has exactly the locked hash.
///
/// # Errors
///
/// Returns an error string on a missing, extra, or mismatched tool entry.
pub fn validate_schema_lock(
    specs: &[crate::tools::ToolSpec],
    lock: &SchemaLockFile,
) -> Result<(), String> {
    if specs.len() != lock.tools.len() {
        return Err(format!(
            "schema lock has {} tools but {} are registered",
            lock.tools.len(),
            specs.len()
        ));
    }
    for spec in specs {
        let expected = lock
            .tools
            .get(spec.name)
            .ok_or_else(|| format!("tool `{}` is missing from the schema lock", spec.name))?;
        let actual = schema_sha256(&spec.schema());
        if actual != *expected {
            return Err(format!(
                "tool `{}` schema hash mismatch: locked {expected}, got {actual}",
                spec.name
            ));
        }
    }
    Ok(())
}

/// Render the current lock manifest with a trailing newline.
#[must_use]
pub fn render_lock(specs: &[crate::tools::ToolSpec]) -> String {
    let mut tools = BTreeMap::new();
    for spec in specs {
        tools.insert(spec.name.to_string(), schema_sha256(&spec.schema()));
    }
    let lock = SchemaLockFile {
        lock_version: SCHEMA_LOCK_VERSION,
        tools,
    };
    let mut rendered =
        serde_json::to_string_pretty(&lock).expect("schema lock values always serialize");
    rendered.push('\n');
    rendered
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_json_sorts_nested_keys() {
        let a = serde_json::json!({"b": 1, "a": {"z": true, "y": [2, {"d": 1, "c": 2}]}});
        let b = serde_json::json!({"a": {"y": [2, {"c": 2, "d": 1}], "z": true}, "b": 1});
        assert_eq!(canonical_json(&a), canonical_json(&b));
        let sorted = serde_json::to_string(&canonical_json(&a)).expect("encode");
        assert!(sorted.starts_with("{\"a\":"));
    }

    #[test]
    fn known_hash_is_stable() {
        let schema = serde_json::json!({"type": "object", "additionalProperties": false});
        let map = schema.as_object().expect("object").clone();
        let first = schema_sha256(&map);
        let second = schema_sha256(&map);
        assert_eq!(first, second);
        assert_eq!(first.len(), 64);
        assert!(first.bytes().all(|byte| byte.is_ascii_hexdigit()));
    }
}
