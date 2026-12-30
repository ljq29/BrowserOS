//! BrowserOS extension development MCP server.
//!
//! The server layers standard Chromium CDP (`Extensions`, `Target`, `Runtime`, `Network`,
//! `Tracing`, `Performance`, `Page`) over the workspace `browseros-cdp` client and exposes
//! tools through `rmcp`'s Streamable HTTP implementation. Continuous video bypasses MCP
//! `tools/call` and is delivered over authenticated HTTP MJPEG and WebSocket endpoints on
//! the same axum listener.

pub mod auth;
pub mod cdp;
pub mod config;
pub mod context;
pub mod crx;
pub mod diag;
pub mod error;
pub mod extension;
pub mod mcp;
pub mod params;
pub mod project;
pub mod redact;
pub mod schema;
pub mod server;
pub mod stream;
pub mod ziputil;

use std::sync::Arc;

use auth::SecurityState;
use cdp::CdpManager;
use config::Config;
use context::ContextService;
use diag::DiagService;
use extension::ExtensionService;
use project::ProjectService;
use redact::Redactor;
use stream::StreamManager;

/// Structured tool payload plus optional base64-encoded image blocks for MCP image content.
pub struct ToolOutput {
    pub value: serde_json::Value,
    pub images: Vec<(String, String)>,
}

impl ToolOutput {
    pub fn plain(value: serde_json::Value) -> Self {
        Self {
            value,
            images: Vec::new(),
        }
    }
}

/// Shared services behind the MCP tool handler and the HTTP media routes.
pub struct AppContext {
    pub config: Config,
    pub redactor: Redactor,
    pub security: Arc<SecurityState>,
    pub cdp: Arc<CdpManager>,
    pub project: Arc<ProjectService>,
    pub extensions: Arc<ExtensionService>,
    pub contexts: Arc<ContextService>,
    pub diag: Arc<DiagService>,
    pub streams: Arc<StreamManager>,
}

impl AppContext {
    /// Stops streams, watches, captures and traces, closes CDP, and terminates an owned browser.
    pub async fn shutdown(&self) {
        self.security.cancel.cancel();
        self.streams.shutdown().await;
        self.project.shutdown().await;
        self.diag.shutdown().await;
        self.cdp.shutdown().await;
    }
}
