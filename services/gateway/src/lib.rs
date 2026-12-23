#![recursion_limit = "256"]

pub use crate::{
    config::{
        BatchPolicyConfig, BatcherConfig, GatewayConfig, OrphanSweeperConfig, RateLimitConfig,
        RegistryVersion, defaults,
    },
    orphan_sweeper::sweep_once,
    request_tracker::{RequestRecord, RequestTracker, now_unix_secs},
};
use crate::{routes::build_app, types::AppState};
use std::{backtrace::Backtrace, net::SocketAddr, sync::Arc};
use tokio::sync::oneshot;
use world_id_registries::world_id::WorldIdRegistry::WorldIdRegistryInstance;

mod batch_policy;
mod batcher;
mod config;
mod error;
pub mod metrics;
pub mod orphan_sweeper;
mod request;
pub mod request_tracker;
mod routes;
mod storage;
mod types;

// Re-export common types
pub use crate::error::{GatewayError, GatewayResult};
pub use world_id_services_common::{ProviderArgs, SignerArgs, SignerConfig};

#[derive(Debug)]
pub struct GatewayHandle {
    shutdown: Option<oneshot::Sender<()>>,
    join: tokio::task::JoinHandle<GatewayResult<()>>,
    pub listen_addr: SocketAddr,
}

impl GatewayHandle {
    pub async fn shutdown(mut self) -> GatewayResult<()> {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        // Wait for server task to finish
        self.join.await??;
        Ok(())
    }
}

/// For tests only: spawn the gateway server and return a handle with shutdown.
pub async fn spawn_gateway_for_tests(cfg: GatewayConfig) -> GatewayResult<GatewayHandle> {
    let batcher_config = cfg.batcher();
    let rate_limit = cfg.rate_limit();
    let create_account_rate_limit = cfg.create_account_rate_limit();
    let sweeper_config = cfg.sweeper();

    let wallet = cfg
        .provider
        .with_max_gas_limit(cfg.max_tx_gas_limit)
        .http_wallet()
        .await?;
    let registry = Arc::new(WorldIdRegistryInstance::new(
        cfg.registry_addr,
        Arc::new(wallet.provider),
    ));
    let app = build_app(
        registry,
        wallet.address,
        cfg.registry_version,
        cfg.billing_addr,
        batcher_config,
        cfg.redis_url,
        rate_limit,
        create_account_rate_limit,
        cfg.request_timeout_secs,
        sweeper_config,
        cfg.batch_policy.clone(),
    )
    .await?;

    let listener = tokio::net::TcpListener::bind(cfg.listen_addr)
        .await
        .map_err(|source| GatewayError::Bind {
            source,
            backtrace: Backtrace::capture().to_string(),
        })?;
    let addr = listener
        .local_addr()
        .map_err(|source| GatewayError::ListenerAddr {
            source,
            backtrace: Backtrace::capture().to_string(),
        })?;

    let (tx, rx) = oneshot::channel::<()>();
    let server = axum::serve(listener, app).with_graceful_shutdown(async move {
        let _ = rx.await;
    });
    let join = tokio::spawn(async move {
        server.await.map_err(|e| GatewayError::Serve {
            source: e,
            backtrace: Backtrace::capture().to_string(),
        })
    });
    Ok(GatewayHandle {
        shutdown: Some(tx),
        join,
        listen_addr: addr,
    })
}

// Public API: run to completion (blocking future) using env vars (bin-compatible)
pub async fn run() -> GatewayResult<()> {
    let cfg = GatewayConfig::from_env()?;

    let batcher_config = cfg.batcher();
    let rate_limit = cfg.rate_limit();
    let create_account_rate_limit = cfg.create_account_rate_limit();
    let sweeper_config = cfg.sweeper();

    let wallet = cfg
        .provider
        .with_max_gas_limit(cfg.max_tx_gas_limit)
        .http_wallet()
        .await?;
    let registry = Arc::new(WorldIdRegistryInstance::new(
        cfg.registry_addr,
        Arc::new(wallet.provider),
    ));

    tracing::info!(
        registry_version = ?cfg.registry_version,
        "Config is ready. Building app..."
    );
    let app = build_app(
        registry,
        wallet.address,
        cfg.registry_version,
        cfg.billing_addr,
        batcher_config,
        cfg.redis_url,
        rate_limit,
        create_account_rate_limit,
        cfg.request_timeout_secs,
        sweeper_config,
        cfg.batch_policy.clone(),
    )
    .await?;
    let listener = tokio::net::TcpListener::bind(cfg.listen_addr)
        .await
        .map_err(|source| GatewayError::Bind {
            source,
            backtrace: Backtrace::capture().to_string(),
        })?;
    tracing::info!("HTTP server listening on {}", cfg.listen_addr);
    axum::serve(listener, app)
        .await
        .map_err(|e| GatewayError::Serve {
            source: e,
            backtrace: Backtrace::capture().to_string(),
        })?;
    Ok(())
}
