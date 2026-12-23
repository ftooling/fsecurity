// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Furkan Köykıran

//! Contract test for the fsecurity `fcode-plugin.toml` v2 Vertical Pack.
//!
//! Mirrors the fcode v1.0.6 host validator allowlists
//! (`crates/fcode-plugin/src/manifest.rs`) and the runtime panel resolution
//! rules (`crates/fcode-daemon/src/verticals.rs`): capability gates, slots,
//! permission profiles, refresh triggers, one source per panel, declared
//! command sources with arguments carried in `[[commands]]`, and action
//! commands resolving to declared commands.

use std::collections::BTreeSet;
use std::path::Path;

use serde_json::Value;
use toml::Value as Toml;

const PLUGIN_TOML: &str = include_str!("../../../plugin/fcode-plugin.toml");
const CONTRACT_DOC: &str = include_str!("../../../docs/VERTICAL_PACK_V2.md");

const ALLOWED_CAPABILITIES: &[&str] = &[
    "process",
    "files",
    "network",
    "tools.register",
    "commands.register",
    "middleware.tool",
    "ui.settings",
    "ui.panels",
    "vertical.mode",
    "automation.trigger",
    "mcp.bridge",
];
const ALLOWED_SLOTS: &[&str] = &["sidebar", "inspector", "topbar_badge", "workbench_tab"];
const ALLOWED_KINDS: &[&str] = &[
    "status_ledger",
    "key_value",
    "table",
    "log_stream",
    "action_bar",
];
const ALLOWED_REFRESH_ON: &[&str] = &["session_start", "turn_end", "manual"];
const ALLOWED_PERMISSION_PROFILES: &[&str] = &["ask", "plan", "auto-edit", "swarm-auto"];

fn table<'a>(value: &'a Toml, key: &str, context: &str) -> &'a Toml {
    value
        .get(key)
        .filter(|entry| entry.is_table())
        .unwrap_or_else(|| panic!("{context}: missing table `{key}`"))
}

fn array<'a>(value: &'a Toml, key: &str, context: &str) -> &'a Vec<Toml> {
    value
        .get(key)
        .and_then(Toml::as_array)
        .unwrap_or_else(|| panic!("{context}: missing array `{key}`"))
}

fn text<'a>(value: &'a Toml, key: &str, context: &str) -> &'a str {
    value
        .get(key)
        .and_then(Toml::as_str)
        .unwrap_or_else(|| panic!("{context}: missing string `{key}`"))
}

fn optional_text<'a>(value: &'a Toml, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Toml::as_str)
}

fn bare_executable(name: &str) -> bool {
    !name.is_empty() && !name.contains('/') && !name.contains('\\') && !name.contains("..")
}

fn valid_symbol(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn valid_action_command(value: &str) -> bool {
    let command = value.trim().trim_start_matches('/');
    !command.is_empty()
        && command.len() <= 64
        && command
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

#[test]
fn plugin_manifest_satisfies_fcode_host_v2_contract() {
    let manifest: Toml = toml::from_str(PLUGIN_TOML).expect("plugin manifest parses");
    assert_eq!(text(&manifest, "name", "root"), "fsecurity");
    assert_eq!(text(&manifest, "version", "root"), "0.1.0");
    assert_eq!(
        manifest.get("schema_version").and_then(Toml::as_integer),
        Some(2)
    );
    let provide = array(&manifest, "provide", "root");
    assert_eq!(provide.len(), 1);
    assert_eq!(provide[0].as_str(), Some("fsecurity"));

    // Capability allowlist and required gates.
    let capabilities: BTreeSet<&str> = array(&manifest, "capabilities", "root")
        .iter()
        .filter_map(Toml::as_str)
        .collect();
    for capability in &capabilities {
        assert!(
            ALLOWED_CAPABILITIES.contains(capability),
            "unknown capability {capability}"
        );
    }
    for required in [
        "commands.register",
        "process",
        "ui.panels",
        "vertical.mode",
        "mcp.bridge",
        "tools.register",
        "middleware.tool",
    ] {
        assert!(
            capabilities.contains(required),
            "missing capability {required}"
        );
    }

    // Vertical identity and brand tokens.
    let vertical = table(&manifest, "vertical", "root");
    assert_eq!(text(vertical, "id", "vertical"), "fsecurity");
    assert_eq!(text(vertical, "display_name", "vertical"), "fsecurity");
    assert_eq!(text(vertical, "playful_name", "vertical"), "f*cksecurity");
    assert_eq!(text(vertical, "accent_hex", "vertical"), "#F59E0B");
    assert_eq!(text(vertical, "accent_ink_dark", "vertical"), "#FBB43B");
    assert_eq!(text(vertical, "accent_ink_light", "vertical"), "#B45309");
    let default_mode = text(vertical, "default_mode", "vertical");
    assert_eq!(default_mode, "sec-audit");
    assert!(text(vertical, "tagline", "vertical").len() > 10);

    let plugin_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../plugin");
    let prompt_file = text(vertical, "system_prompt_file", "vertical");
    assert!(
        plugin_dir.join(prompt_file).is_file(),
        "missing {prompt_file}"
    );

    // Modes: /hack, /bounty and /sec-audit with host-allowlisted fields.
    let modes = array(&manifest, "modes", "root");
    let mode_ids: Vec<&str> = modes.iter().map(|mode| text(mode, "id", "mode")).collect();
    let slash_commands: Vec<&str> = modes
        .iter()
        .map(|mode| text(mode, "slash_command", "mode"))
        .collect();
    let permission_profiles: Vec<&str> = modes
        .iter()
        .map(|mode| text(mode, "permission_profile", "mode"))
        .collect();
    assert_eq!(mode_ids, vec!["sec-audit", "hack", "bounty"]);
    assert_eq!(slash_commands, vec!["/sec-audit", "/hack", "/bounty"]);
    assert_eq!(permission_profiles, vec!["plan", "ask", "ask"]);
    assert!(
        mode_ids.contains(&default_mode),
        "default_mode must be a declared mode"
    );
    for mode in modes {
        let id = text(mode, "id", "mode");
        let profile = text(mode, "permission_profile", id);
        assert!(
            ALLOWED_PERMISSION_PROFILES.contains(&profile),
            "{id}: {profile}"
        );
        let slash = text(mode, "slash_command", id);
        assert!(
            slash.starts_with('/') && valid_symbol(&slash[1..], 48),
            "{id}: {slash}"
        );
        assert!(!text(mode, "label", id).is_empty());
        let append = text(mode, "system_prompt_append", id);
        assert!(!append.is_empty() && append.len() <= 32 * 1024);
        for capability in array(mode, "required_capabilities", id) {
            let capability = capability.as_str().expect("capability string");
            assert!(
                ALLOWED_CAPABILITIES.contains(&capability),
                "{id}: unknown required capability {capability}"
            );
            assert!(
                capabilities.contains(capability),
                "{id}: required capability {capability} is not declared in top-level capabilities"
            );
        }
    }
    for prompt in ["hack.md", "bounty.md", "sec-audit.md"] {
        assert!(
            plugin_dir.join("prompts").join(prompt).is_file(),
            "missing prompt {prompt}"
        );
    }

    // Commands: unique valid names, bare executables, declared command set.
    let commands = array(&manifest, "commands", "root");
    assert!(!commands.is_empty());
    let mut command_names = BTreeSet::new();
    for command in commands {
        let name = text(command, "name", "command");
        assert!(valid_symbol(name, 48), "invalid command name {name}");
        assert!(command_names.insert(name), "duplicate command name {name}");
        let executable = text(command, "executable", name);
        assert!(
            bare_executable(executable),
            "unsafe command executable {executable}"
        );
        assert_eq!(executable, "fsecurity");
        assert!(!array(command, "args", name).is_empty());
    }
    for panel_command in [
        "panel-scope-guard",
        "panel-findings",
        "panel-attack-surface",
        "export-md",
        "export-sarif",
        "export-h1",
    ] {
        assert!(
            command_names.contains(panel_command),
            "missing command {panel_command}"
        );
    }

    // Tools: bare executables and object parameter schemas.
    let tools = array(&manifest, "tools", "root");
    assert!(!tools.is_empty());
    for tool in tools {
        let name = text(tool, "name", "tool");
        assert!(bare_executable(text(tool, "executable", name)));
        let parameters = tool
            .get("parameters")
            .and_then(Toml::as_table)
            .unwrap_or_else(|| panic!("{name}: missing parameters"));
        assert_eq!(
            parameters.get("type").and_then(Toml::as_str),
            Some("object")
        );
        assert_eq!(
            parameters
                .get("additionalProperties")
                .and_then(Toml::as_bool),
            Some(false)
        );
    }

    // Middlewares: annotate-only pre-tool hints.
    let middlewares = array(&manifest, "middlewares", "root");
    assert!(!middlewares.is_empty());
    for middleware in middlewares {
        assert_eq!(text(middleware, "hook", "middleware"), "pre_tool");
        assert_eq!(text(middleware, "action", "middleware"), "annotate");
        assert!(!text(middleware, "message", "middleware").is_empty());
    }

    // MCP bridge: bare command and non-empty bridge name.
    let bridges = array(&manifest, "mcp_bridges", "root");
    assert_eq!(bridges.len(), 1);
    let bridge = &bridges[0];
    assert_eq!(text(bridge, "name", "bridge"), "fsecurity");
    assert_eq!(text(bridge, "command", "bridge"), "fsecurity-mcp");
    assert!(bare_executable(text(bridge, "command", "bridge")));
    assert!(array(bridge, "args", "bridge").is_empty());

    // UI panels: one declared command source per data panel, host slot/kind/
    // refresh allowlists, and action_bar built from declared commands.
    let panels = array(&manifest, "ui_panels", "root");
    let expected = [
        (
            "scope_guard_status",
            "topbar_badge",
            "status_ledger",
            Some("panel-scope-guard"),
            "session_start",
        ),
        (
            "findings_table",
            "inspector",
            "table",
            Some("panel-findings"),
            "turn_end",
        ),
        (
            "attack_surface",
            "workbench_tab",
            "table",
            Some("panel-attack-surface"),
            "turn_end",
        ),
        (
            "report_actions",
            "workbench_tab",
            "action_bar",
            None,
            "manual",
        ),
    ];
    assert_eq!(panels.len(), expected.len());
    let mut panel_ids = BTreeSet::new();
    for (panel, (id, slot, kind, source_command, refresh_on)) in panels.iter().zip(expected) {
        let panel_id = text(panel, "id", "panel");
        assert_eq!(panel_id, id);
        assert!(valid_symbol(panel_id, 48));
        assert!(panel_ids.insert(panel_id), "duplicate panel id {panel_id}");
        assert_eq!(text(panel, "slot", id), slot);
        assert!(ALLOWED_SLOTS.contains(&slot));
        assert_eq!(text(panel, "kind", id), kind);
        assert!(ALLOWED_KINDS.contains(&kind));
        assert_eq!(text(panel, "refresh_on", id), refresh_on);
        assert!(ALLOWED_REFRESH_ON.contains(&refresh_on));
        assert!(optional_text(panel, "source_command") == source_command);
        assert_eq!(optional_text(panel, "source_mcp_tool"), None);
        if let Some(command_name) = source_command {
            assert!(
                command_names.contains(command_name),
                "{id}: undeclared source_command"
            );
            let command = commands
                .iter()
                .find(|command| text(command, "name", "command") == command_name)
                .expect("declared panel command");
            let args: Vec<&str> = array(command, "args", command_name)
                .iter()
                .filter_map(Toml::as_str)
                .collect();
            assert_eq!(
                args,
                vec!["panel", "--panel", panel_id],
                "{id}: command must carry its panel id in declared args"
            );
        }
        let no_actions = Vec::new();
        let panel_actions = panel
            .get("actions")
            .and_then(Toml::as_array)
            .unwrap_or(&no_actions);
        for action in panel_actions {
            let action_id = text(action, "id", id);
            assert!(
                valid_symbol(action_id, 48),
                "{id}: bad action id {action_id}"
            );
            assert!(!text(action, "label", id).is_empty());
            let command = text(action, "command", id);
            assert!(
                valid_action_command(command),
                "{id}: bad action command {command}"
            );
            assert!(
                command_names.contains(command),
                "{id}: action command `{command}` must be a declared command name"
            );
            assert!(
                array(action, "args", id).is_empty(),
                "{id}: flags belong in the declared command"
            );
        }
    }
    let actions = array(&panels[3], "actions", "report_actions");
    let action_pairs: Vec<(&str, &str)> = actions
        .iter()
        .map(|action| {
            (
                text(action, "id", "action"),
                text(action, "command", "action"),
            )
        })
        .collect();
    assert_eq!(
        action_pairs,
        vec![
            ("export_md", "export-md"),
            ("export_sarif", "export-sarif"),
            ("export_h1", "export-h1"),
        ]
    );
}

#[test]
fn docs_and_mcp_panel_schema_stay_in_lockstep() {
    // Documentation must describe the host contract, not a stale draft.
    for needle in [
        "session_start",
        "turn_end",
        "manual",
        "plan",
        "ask",
        "auto-edit",
        "swarm-auto",
        "ui.panels",
        "vertical.mode",
        "source_command",
        "source_mcp_tool",
    ] {
        assert!(
            CONTRACT_DOC.contains(needle),
            "contract doc missing {needle}"
        );
    }

    let manifest: Toml = toml::from_str(PLUGIN_TOML).expect("plugin manifest parses");
    let panel_ids: Vec<String> = array(&manifest, "ui_panels", "root")
        .iter()
        .map(|panel| text(panel, "id", "panel").to_string())
        .collect();
    let spec = fsecurity_mcp::tool_specs()
        .into_iter()
        .find(|spec| spec.name == "panel_snapshot")
        .expect("panel_snapshot tool");
    let schema: Value = serde_json::to_value(spec.schema()).expect("schema json");
    let enum_values: Vec<String> = schema["properties"]["panel"]["enum"]
        .as_array()
        .expect("enum")
        .iter()
        .filter_map(Value::as_str)
        .map(ToString::to_string)
        .collect();
    assert_eq!(panel_ids, enum_values);
    assert_eq!(
        schema["required"].as_array().expect("required"),
        &vec![Value::String("panel".to_string())]
    );
}
