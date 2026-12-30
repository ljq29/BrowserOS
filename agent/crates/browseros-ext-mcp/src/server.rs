//! Axum HTTP assembly: `/healthz` (public), `/mcp` (Streamable HTTP MCP) and authenticated
//! media endpoints (`/v1/streams/...`), all behind the security middleware except health.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use axum::{
    Json, Router,
    extract::DefaultBodyLimit,
    http::{HeaderValue, header},
    middleware,
    response::{IntoResponse, Response},
    routing::get,
};
use rmcp::transport::streamable_http_server::{
    session::local::LocalSessionManager,
    tower::{StreamableHttpServerConfig, StreamableHttpService},
};
use serde_json::json;
use tokio_util::sync::CancellationToken;

use crate::{AppContext, auth, mcp::ExtMcpService, stream};

pub async fn healthz() -> Response {
    let mut resp = Json(json!({"status": "ok"})).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

pub fn build_router(app: Arc<AppContext>) -> Router {
    let mut mcp_sessions = LocalSessionManager::default();
    mcp_sessions.session_config.keep_alive = Some(Duration::from_secs(3600));
    let session_manager = Arc::new(mcp_sessions);
    let mut mcp_cfg = StreamableHttpServerConfig::default();
    mcp_cfg.sse_keep_alive = Some(Duration::from_secs(15));
    mcp_cfg.sse_retry = Some(Duration::from_secs(3));
    mcp_cfg.legacy_session_mode = true;
    mcp_cfg.json_response = false;
    mcp_cfg.cancellation_token = app.security.cancel.child_token();
    mcp_cfg.allowed_hosts = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
        app.config.bind.to_string(),
    ];
    mcp_cfg.allowed_origins = app.config.allowed_origins.clone();
    mcp_cfg.max_request_body_bytes = app.config.max_body_bytes;

    let factory_app = app.clone();
    let mcp_service = StreamableHttpService::new(
        move || Ok(ExtMcpService::new(factory_app.clone())),
        session_manager,
        mcp_cfg,
    );

    let stream_router = Router::<Arc<crate::stream::StreamManager>>::new()
        .route("/v1/streams/{stream_id}/mjpeg", get(stream::mjpeg_handler))
        .route(
            "/v1/streams/{stream_id}/frames",
            get(stream::frames_ws_handler),
        )
        .route(
            "/v1/streams/{stream_id}/latest.jpg",
            get(stream::latest_jpg_handler),
        )
        .with_state(app.streams.clone());

    let mcp_mount = app.config.mcp_path.trim_start_matches('/').to_string();
    let protected = Router::new()
        .merge(stream_router)
        .nest_service(&format!("/{mcp_mount}"), mcp_service)
        .layer(DefaultBodyLimit::max(app.config.max_body_bytes))
        .layer(middleware::from_fn_with_state(
            app.security.clone(),
            auth::security_guard,
        ));

    Router::new()
        .route("/healthz", get(healthz))
        .merge(protected)
        .with_state(app)
}

/// Runs the HTTP server until `shutdown` resolves or `cancel` fires. `app.shutdown()` is called
/// before the graceful HTTP drain begins so long-lived MJPEG and SSE streams close cleanly.
pub async fn run_server(
    app: Arc<AppContext>,
    http_cancel: CancellationToken,
) -> anyhow::Result<SocketAddr> {
    let addr = app.config.socket_addr();
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let bound = listener.local_addr()?;
    let router = build_router(app.clone());
    let security_cancel = app.security.cancel.clone();
    let app_for_shutdown = app.clone();

    let shutdown_signal = async move {
        tokio::select! {
            _ = http_cancel.cancelled() => {}
            _ = security_cancel.cancelled() => {}
            _ = tokio::signal::ctrl_c() => {
                security_cancel.cancel();
            }
        }
        app_for_shutdown.shutdown().await;
        // Give in-flight response bodies a moment to observe stop tokens.
        tokio::time::sleep(Duration::from_millis(50)).await;
    };

    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal)
    .await?;
    Ok(bound)
}
