// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Furkan Köykıran

//! `rmcp` stdio server implementation for `fsecurity`.

use std::path::PathBuf;
use std::sync::Arc;

use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ErrorCode, Implementation,
    ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig,
};
use rmcp::service::RequestContext;
use rmcp::{ErrorData as McpError, RoleServer, ServerHandler, ServiceExt};
use serde_json::{Map, Value};

use crate::SERVER_INSTRUCTIONS;
use crate::tools::{
    SERVER_NAME, SERVER_VERSION, ServerContext, ToolSpec, tool_specs, validate_registry,
};

/// Native MCP server state for `fsecurity`.
#[derive(Debug, Clone)]
pub struct FsecurityMcpServer {
    context: ServerContext,
    specs: Arc<Vec<ToolSpec>>,
}

impl FsecurityMcpServer {
    /// Build a server with an existing context.
    #[must_use]
    pub fn new(context: ServerContext) -> Self {
        Self {
            context,
            specs: Arc::new(tool_specs()),
        }
    }

    /// Build a server from optional workspace, scope and ledger paths.
    ///
    /// # Errors
    ///
    /// Returns an error string when the workspace is invalid or the scope
    /// cannot be loaded. The server never starts with a broken scope.
    pub fn from_paths(
        workspace: Option<PathBuf>,
        scope: Option<PathBuf>,
        ledger: Option<PathBuf>,
    ) -> Result<Self, String> {
        Ok(Self::new(ServerContext::new(workspace, scope, ledger)?))
    }

    /// Shared server context.
    #[must_use]
    pub fn context(&self) -> &ServerContext {
        &self.context
    }

    /// Registered tool names in registration order.
    #[must_use]
    pub fn tool_names(&self) -> Vec<&'static str> {
        self.specs.iter().map(|spec| spec.name).collect()
    }

    /// Validate the SHA-256 schema lock before serving traffic.
    ///
    /// # Errors
    ///
    /// Returns an error string when a schema no longer matches the lock.
    pub fn validate(&self) -> Result<(), String> {
        validate_registry()
    }

    fn spec(&self, name: &str) -> Option<&ToolSpec> {
        self.specs.iter().find(|spec| spec.name == name)
    }
}

impl ServerHandler for FsecurityMcpServer {
    fn get_info(&self) -> ServerConfig {
        let capabilities = ServerCapabilities::builder().enable_tools().build();
        let server_info = Implementation::new(SERVER_NAME, SERVER_VERSION);
        ServerConfig::new(capabilities)
            .with_server_info(server_info)
            .with_instructions(SERVER_INSTRUCTIONS)
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let tools = self.specs.iter().map(ToolSpec::definition).collect();
        Ok(ListToolsResult::with_all_items(tools))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let Some(spec) = self.spec(&request.name) else {
            return Err(McpError::new(
                ErrorCode::METHOD_NOT_FOUND,
                format!("unknown tool `{}`", request.name),
                None,
            ));
        };
        let spec = spec.clone();
        let tool_name = spec.name;
        let arguments = request
            .arguments
            .map(Value::Object)
            .unwrap_or_else(|| Value::Object(Map::new()));
        let context = self.context.clone();
        // All handlers perform blocking I/O (filesystem, SQLite, HTTP with rate
        // limiting). Keep them off Tokio worker threads so the MCP control
        // plane stays responsive.
        let result = tokio::task::spawn_blocking(move || spec.call(&context, arguments))
            .await
            .map_err(|error| {
                McpError::internal_error(format!("tool task failed: {error}"), None)
            })?;
        match result {
            Ok(value) => Ok(CallToolResult::structured(value).into()),
            Err(error) => Ok(CallToolResult::structured_error(error.to_json(tool_name)).into()),
        }
    }
}

/// Serve MCP over process stdin/stdout until the peer closes the pipe.
///
/// # Errors
///
/// Returns an error string when validation or the transport fails.
pub async fn serve_stdio(server: FsecurityMcpServer) -> Result<(), String> {
    server.validate()?;
    let running = server
        .serve(rmcp::transport::stdio())
        .await
        .map_err(|error| format!("transport initialization failed: {error}"))?;
    running
        .waiting()
        .await
        .map_err(|error| format!("transport ended: {error}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_registry_validates_and_lists_eleven_tools() {
        let dir = tempfile::tempdir().expect("tempdir");
        let server = FsecurityMcpServer::from_paths(Some(dir.path().to_path_buf()), None, None)
            .expect("server");
        server.validate().expect("registry validates");
        assert_eq!(
            server.tool_names(),
            vec![
                "scope_status",
                "scope_validate",
                "audit_workspace",
                "scan_secrets",
                "probe_http_surface",
                "check_cors_headers",
                "external_tool",
                "record_finding",
                "list_findings",
                "export_report",
                "panel_snapshot",
            ]
        );
    }
}
