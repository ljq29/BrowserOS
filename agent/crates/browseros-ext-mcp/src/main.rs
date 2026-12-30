//! Binary entry point for browseros-ext-mcp.

use std::sync::Arc;

use anyhow::Context;
use clap::Parser;
use tokio::sync::OnceCell;
use tokio_util::sync::CancellationToken;

use browseros_ext_mcp::{
    AppContext,
    auth::SecurityState,
    cdp::CdpManager,
    config::{Cli, Config},
    context::ContextService,
    diag::DiagService,
    extension::ExtensionService,
    project::ProjectService,
    redact::Redactor,
    server::run_server,
    stream::StreamManager,
};

static APP_SINGLETON: OnceCell<Arc<AppContext>> = OnceCell::const_new();

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() -> anyhow::Result<()> {
    init_tracing();

    let cli = Cli::parse();
    let config = Config::load(cli)?;
    let bind_addr = config.socket_addr();
    let mcp_url = format!("{}{}", config.base_http_url(), config.mcp_path);
    let token_env = config.token_env.clone();

    let redactor = Redactor::new(config.token.clone());
    let security = Arc::new(SecurityState::new(&config));
    let cdp = CdpManager::start(config.clone(), redactor.clone()).await?;
    let project = ProjectService::new(config.clone(), Arc::downgrade(&cdp));
    let extensions = ExtensionService::new(config.clone(), cdp.clone(), project.clone());
    let contexts = ContextService::new(config.clone(), cdp.clone(), extensions.clone());
    let diag = DiagService::new(config.clone(), cdp.clone(), redactor.clone());
    let streams = StreamManager::new(config.clone(), cdp.clone());

    let app = Arc::new(AppContext {
        config: config.clone(),
        redactor,
        security,
        cdp,
        project,
        extensions,
        contexts,
        diag,
        streams,
    });
    let _ = APP_SINGLETON.set(app.clone());

    tracing::info!(
        bind = %bind_addr,
        mcp = %mcp_url,
        token_env = %token_env,
        "browseros-ext-mcp ready (all routes except /healthz require Bearer or query token)"
    );

    let http_cancel = CancellationToken::new();
    run_server(app, http_cancel)
        .await
        .map(|_| ())
        .context("HTTP server failed")
}

fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        tracing_subscriber::EnvFilter::new(
            "info,rmcp=warn,hyper=warn,hyper_util=warn,h2=warn,tower=warn,tokio_tungstenite=warn",
        )
    });
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(false)
        .with_writer(std::io::stderr)
        .init();
}
