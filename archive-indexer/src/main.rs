#![forbid(unsafe_code)]

use std::sync::Arc;

use archive_indexer::{
    config::Config,
    http::{build_router, AppState},
    keys::DidDocumentKeyResolver,
    store::ArchiveStore,
};
use tracing_subscriber::{fmt, EnvFilter};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,archive_indexer=info"));
    fmt().with_env_filter(filter).json().init();

    let config = Config::from_env()?;
    let bind = config.bind;
    let service_did = config.service_did.clone();
    let db_path = config.sqlite_path();

    let store = ArchiveStore::open(&db_path, config.max_conns).await?;
    let keys = Arc::new(DidDocumentKeyResolver::new(&config)?);
    let state = AppState::new(config, store, keys);
    let router = build_router(state);

    let listener = tokio::net::TcpListener::bind(bind).await?;
    tracing::info!(
        %bind,
        %service_did,
        "catbird-archive-indexer listening"
    );

    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            let _ = sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
    tracing::info!("catbird-archive-indexer shutting down gracefully");
}
