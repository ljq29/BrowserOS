//! rmcp ServerHandler implementing Streamable HTTP MCP for 2026-07-28 and legacy revisions.
//!
//! `rmcp` 3.2 handles wire-level revision negotiation:
//! - `2026-07-28`: stateless/sessionless requests, `server/discover` discovery, and
//!   `ttlMs`/`cacheScope` on list results.
//! - `2025-11-25` and earlier: `initialize` handshake, `Mcp-Session-Id` session lifecycle,
//!   GET SSE stream and DELETE session teardown.

use std::{
    borrow::Cow,
    sync::{Arc, OnceLock},
    time::Duration,
};

use rmcp::{
    ErrorData as McpError, RoleServer,
    handler::server::ServerHandler,
    model::{
        CacheScope, CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock,
        Implementation, InitializeResult, ListToolsResult, PaginatedRequestParams, ProtocolVersion,
        ServerCapabilities, SubscriptionFilter, Tool,
    },
    service::{RequestContext, SubscriptionContext},
};
use serde_json::{Value, json};

use crate::{
    AppContext, ToolOutput,
    error::ToolError,
    schema::{self, ToolSpec},
};

const SUPPORTED_PROTOCOL_VERSIONS: &[ProtocolVersion] = &[
    ProtocolVersion::V_2026_07_28,
    ProtocolVersion::V_2025_11_25,
    ProtocolVersion::V_2025_06_18,
    ProtocolVersion::V_2025_03_26,
    ProtocolVersion::V_2024_11_05,
];

#[derive(Clone)]
pub struct ExtMcpService {
    app: Arc<AppContext>,
}

static SPECS_CACHE: OnceLock<Vec<ToolSpec>> = OnceLock::new();

fn specs() -> &'static [ToolSpec] {
    SPECS_CACHE.get_or_init(schema::all_specs)
}

impl ExtMcpService {
    pub fn new(app: Arc<AppContext>) -> Self {
        Self { app }
    }

    fn find_spec(&self, name: &str) -> Option<&'static ToolSpec> {
        specs().iter().find(|s| s.tool.name.as_ref() == name)
    }

    async fn dispatch(&self, name: &str, args: &Value) -> Result<ToolOutput, ToolError> {
        let app = &self.app;
        match name {
            "extension_scaffold" => app.project.scaffold(args).map(ToolOutput::plain),
            "extension_validate" => app.project.validate(args).map(ToolOutput::plain),
            "extension_build" => app.project.build(args).await.map(ToolOutput::plain),
            "extension_watch_start" => {
                let cdp = app.cdp.clone();
                let reload_fn: crate::project::ReloadFn = Arc::new(move |ext_id: String| {
                    let cdp = cdp.clone();
                    Box::pin(async move {
                        crate::extension::reload_extension_by_id(&cdp, &ext_id).await
                    })
                });
                app.project
                    .watch_start(args, reload_fn)
                    .await
                    .map(ToolOutput::plain)
            }
            "extension_watch_stop" => app.project.watch_stop(args).map(ToolOutput::plain),
            "extension_watch_list" => app.project.watch_list().map(ToolOutput::plain),
            "extension_package" => app.project.package(args).await.map(ToolOutput::plain),
            "extension_install_unpacked" => app
                .extensions
                .install_unpacked(args)
                .await
                .map(ToolOutput::plain),
            "extension_list" => app.extensions.list(args).await.map(ToolOutput::plain),
            "extension_reload" => app.extensions.reload(args).await.map(ToolOutput::plain),
            "extension_trigger_action" => app
                .extensions
                .trigger_action(args)
                .await
                .map(ToolOutput::plain),
            "extension_uninstall" => app.extensions.uninstall(args).await.map(ToolOutput::plain),
            "extension_open_page" => app.extensions.open_page(args).await.map(ToolOutput::plain),
            "extension_list_targets" => {
                app.contexts.list_targets(args).await.map(ToolOutput::plain)
            }
            "extension_evaluate" => app.contexts.evaluate(args).await.map(ToolOutput::plain),
            "extension_console_read" => app.contexts.console_read(args).map(ToolOutput::plain),
            "extension_exception_read" => app.contexts.exception_read(args).map(ToolOutput::plain),
            "extension_send_message" => {
                app.contexts.send_message(args).await.map(ToolOutput::plain)
            }
            "extension_storage_read" => {
                app.contexts.storage_read(args).await.map(ToolOutput::plain)
            }
            "extension_storage_write" => app
                .contexts
                .storage_write(args)
                .await
                .map(ToolOutput::plain),
            "extension_network_start" => app.diag.network_start(args).await.map(ToolOutput::plain),
            "extension_network_stop" => app.diag.network_stop(args).await.map(ToolOutput::plain),
            "extension_network_read" => app.diag.network_read(args).map(ToolOutput::plain),
            "extension_metrics_read" => app.diag.metrics_read(args).await.map(ToolOutput::plain),
            "extension_trace_start" => app.diag.trace_start(args).await.map(ToolOutput::plain),
            "extension_trace_stop" => app.diag.trace_stop(args).await.map(ToolOutput::plain),
            "extension_heap_snapshot" => app.diag.heap_snapshot(args).await.map(ToolOutput::plain),
            "extension_stream_start" => app.streams.start(args).await.map(ToolOutput::plain),
            "extension_stream_list" => app.streams.list(args).map(ToolOutput::plain),
            "extension_stream_stop" => app.streams.stop(args).await.map(ToolOutput::plain),
            "extension_snapshot" => app.streams.snapshot_tool(args).await,
            "extension_stream_latest_frame" => app.streams.latest_frame_tool(args).await,
            other => Err(ToolError::not_found(&format!("tool '{other}'"))),
        }
    }
}

impl ServerHandler for ExtMcpService {
    fn get_info(&self) -> InitializeResult {
        let capabilities = ServerCapabilities::builder().enable_tools().build();
        InitializeResult::new(capabilities)
            .with_server_info(Implementation::new(
                "browseros-ext-dev-mcp",
                env!("CARGO_PKG_VERSION"),
            ))
            .with_instructions(
                "BrowserOS neo extension development MCP. All requests require Authorization: Bearer <token> or ?token=<token>. Continuous video uses the returned /v1/streams/... endpoints with Header or query token auth (never embedded in URLs). Content scripts are isolated-world contexts on host page targets; side panel UI opening is constrained by user gestures.",
            )
    }

    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        Cow::Borrowed(SUPPORTED_PROTOCOL_VERSIONS)
    }

    fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<ListToolsResult, McpError>> + Send + '_ {
        let modern = context
            .protocol_version()
            .is_some_and(|v| v >= ProtocolVersion::V_2026_07_28);
        async move {
            let tools: Vec<Tool> = specs().iter().map(|s| s.tool.clone()).collect();
            let mut result = ListToolsResult::with_all_items(tools);
            if modern {
                result = result.with_ttl_ms(0).with_cache_scope(CacheScope::Public);
            }
            Ok(result)
        }
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        self.find_spec(name).map(|s| s.tool.clone())
    }

    fn accepted_subscription_filter(
        &self,
        requested: &SubscriptionFilter,
    ) -> Option<SubscriptionFilter> {
        Some(requested.supported_by(&self.get_info().capabilities))
    }

    async fn listen(&self, context: SubscriptionContext) -> Result<(), McpError> {
        context.cancelled().await;
        Ok(())
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let name = request.name.as_ref();
        let Some(spec) = self.find_spec(name) else {
            return Err(McpError::invalid_params(
                format!("unknown extension-dev tool '{name}'"),
                None,
            ));
        };
        let redactor = self.app.redactor.clone();
        if self.app.config.read_only && spec.mutating {
            let err = ToolError::forbidden(
                "server is running in read-only mode; mutating and script-execution tools are disabled (httpStatus 403)",
            );
            return Ok(CallToolResult::structured_error(err.to_value(&redactor)).into());
        }
        let args = request
            .arguments
            .clone()
            .map(Value::Object)
            .unwrap_or_else(|| json!({}));
        let timeout_ms = spec.timeout_ms;
        let result = tokio::time::timeout(
            Duration::from_millis(timeout_ms),
            self.dispatch(name, &args),
        )
        .await;

        match result {
            Ok(Ok(ToolOutput { value, images })) => {
                let cleaned = redactor.clean_value(&value);
                let mut call_result = CallToolResult::structured(cleaned);
                for (b64, mime) in images {
                    call_result.content.push(ContentBlock::image(b64, mime));
                }
                Ok(call_result.into())
            }
            Ok(Err(err)) => {
                let cleaned_msg = redactor.clean_text(&err.message);
                tracing::warn!(
                    tool = %name,
                    code = %err.code,
                    error = %cleaned_msg,
                    "tool call failed"
                );
                Ok(CallToolResult::structured_error(err.to_value(&redactor)).into())
            }
            Err(_) => {
                tracing::warn!(tool = %name, timeout_ms, "tool call timed out");
                Ok(CallToolResult::structured_error(
                    ToolError::timeout(name, timeout_ms).to_value(&redactor),
                )
                .into())
            }
        }
    }
}
