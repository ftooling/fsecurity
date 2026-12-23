// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Furkan Köykıran

//! `fsecurity-mcp` stdio entry point.
//!
//! Protocol traffic uses stdout; diagnostics go to stderr so JSON-RPC frames
//! are never corrupted.

use std::path::PathBuf;

use fsecurity_mcp::{
    FsecurityMcpServer, SERVER_NAME, SERVER_VERSION, render_lock, serve_stdio, tool_specs,
};

const HELP: &str = "\
fsecurity-mcp: native stdio MCP server for the fsecurity vertical

USAGE:
    fsecurity-mcp [OPTIONS]

OPTIONS:
    --workspace <PATH>     Workspace root for audit paths and report exports (default: cwd or FSECURITY_WORKSPACE)
    --scope <PATH>         Strict scope.toml; relative paths resolve from the workspace (or FSECURITY_SCOPE)
    --ledger <PATH>        Evidence ledger SQLite path (default: <workspace>/.fsecurity/ledger.sqlite or FSECURITY_LEDGER)
    --print-schema-lock    Print the SHA-256 tool schema lock and exit
    --version              Print the version and exit
    -h, --help             Print this help and exit
";

struct Options {
    workspace: Option<PathBuf>,
    scope: Option<PathBuf>,
    ledger: Option<PathBuf>,
}

fn parse_args() -> Result<Option<Options>, String> {
    let mut args = std::env::args().skip(1);
    let mut options = Options {
        workspace: None,
        scope: None,
        ledger: None,
    };
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--workspace" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--workspace requires a path".to_string())?;
                options.workspace = Some(PathBuf::from(value));
            }
            "--scope" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--scope requires a path".to_string())?;
                options.scope = Some(PathBuf::from(value));
            }
            "--ledger" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--ledger requires a path".to_string())?;
                options.ledger = Some(PathBuf::from(value));
            }
            "--print-schema-lock" => {
                print!("{}", render_lock(&tool_specs()));
                return Ok(None);
            }
            "--version" => {
                println!("{SERVER_NAME} {SERVER_VERSION}");
                return Ok(None);
            }
            "-h" | "--help" => {
                print!("{HELP}");
                return Ok(None);
            }
            other => return Err(format!("unknown argument `{other}`; try --help")),
        }
    }
    if options.workspace.is_none() {
        options.workspace = std::env::var_os("FSECURITY_WORKSPACE").map(PathBuf::from);
    }
    if options.scope.is_none() {
        options.scope = std::env::var_os("FSECURITY_SCOPE").map(PathBuf::from);
    }
    if options.ledger.is_none() {
        options.ledger = std::env::var_os("FSECURITY_LEDGER").map(PathBuf::from);
    }
    Ok(Some(options))
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let options = match parse_args() {
        Ok(Some(options)) => options,
        Ok(None) => return std::process::ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("fsecurity-mcp: {message}");
            return std::process::ExitCode::FAILURE;
        }
    };
    let server =
        match FsecurityMcpServer::from_paths(options.workspace, options.scope, options.ledger) {
            Ok(server) => server,
            Err(message) => {
                eprintln!("fsecurity-mcp: {message}");
                return std::process::ExitCode::FAILURE;
            }
        };
    match serve_stdio(server).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("fsecurity-mcp: {message}");
            std::process::ExitCode::FAILURE
        }
    }
}
