#![recursion_limit = "256"]

use crate::{
    blockchain::{Blockchain, BlockchainEvent, RegistryEvent},
    config::{AppState, BillingConfig, HttpConfig, IndexerConfig, RunMode, VerifyConfig},
    db::DB,
    events_committer::EventsCommitter,
    rollback_executor::rollback_to_last_valid_root,
};
use alloy::{
    primitives::Address,
    providers::{DynProvider, Provider as _},
};
use futures_util::StreamExt;
use std::{backtrace::Backtrace, net::SocketAddr, sync::Arc, time::Duration};
use tracing::instrument;
use world_id_proof::artifacts::{
    ZkArtifactSource, ZkArtifactSourceExt, embedded::EmbeddedZkArtifacts,
};
use world_id_registries::{world_id::WorldIdRegistry, world_id_verifier::WorldIdVerifier};

// re-exports
pub use config::GlobalConfig;
pub use error::{IndexerError, IndexerResult};

pub mod billing;
pub mod blockchain;
pub mod config;
pub mod db;
mod error;
pub mod events_committer;
pub mod events_processor;
pub mod metrics;
pub mod rollback_executor;
mod routes;
mod sanity_check;
pub mod tree;

static BLOCKCHAIN_RETRY_DELAY: Duration = Duration::from_secs(1);
const BLOCKCHAIN_PULL_STREAM_ERROR_THRESHOLD: u64 = 5;

/// Initializes the in-memory tree from a cache file if it exists, otherwise builds from DB.
///
/// # Safety
///
/// This function is marked unsafe because it performs memory-mapped file operations for the tree cache.
/// The caller must ensure that the cache file is not concurrently accessed or modified
/// by other processes while the tree is using it.
#[instrument(level = "info", skip_all)]
async unsafe fn initialize_tree_with_config(
    tree_cache_cfg: &config::TreeCacheConfig,
    db: &DB,
) -> eyre::Result<tree::TreeState> {
    let cache_path = std::path::Path::new(&tree_cache_cfg.cache_file_path);

    let tree_state =
        unsafe { tree::cached_tree::init_tree(db, cache_path, tree_cache_cfg.tree_depth).await? };

    let root = tree_state.root().await;
    tracing::info!(
        root = %format!("0x{:x}", root),
        depth = tree_cache_cfg.tree_depth,
        "Tree initialized successfully"
    );

    Ok(tree_state)
}

/// Background task: periodically sync the in-memory tree with DB events.
/// Used in HttpOnly mode (where an external indexer writes to DB).
#[instrument(level = "info", skip_all, fields(interval_secs))]
async fn tree_sync_loop(
    db: DB,
    interval_secs: u64,
    tree_state: tree::TreeState,
) -> IndexerResult<()> {
    tracing::info!(interval_secs, "Starting tree sync loop");

    loop {
        tokio::time::sleep(Duration::from_secs(interval_secs)).await;

        let count = tree::cached_tree::sync_from_db(&db, &tree_state).await?;

        if count > 0 {
            tracing::info!(count, "Synced events from DB to tree");
        }
    }
}

#[instrument(level = "info", skip_all, fields(%addr))]
#[allow(clippy::too_many_arguments)]
async fn start_http_server(
    http_provider: DynProvider,
    registry_address: Address,
    verifier_address: Address,
    billing: Option<BillingConfig>,
    addr: SocketAddr,
    db: DB,
    tree_state: tree::TreeState,
    request_timeout_secs: u64,
    verify: VerifyConfig,
) -> eyre::Result<()> {
    let registry = WorldIdRegistry::new(registry_address, http_provider.clone());
    let verifier = WorldIdVerifier::new(verifier_address, http_provider.clone());
    let provekit = if verify.provekit_enabled {
        Some(connect_provekit(&verifier, verify, request_timeout_secs).await?)
    } else {
        None
    };
    let router = routes::handler(
        AppState::new(
            db,
            Arc::new(registry),
            tree_state,
            Arc::new(verifier),
            billing,
            provekit,
        ),
        request_timeout_secs,
        verify.groth16_enabled,
    );
    tracing::info!(%addr, "HTTP server listening");
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|source| IndexerError::Bind {
            source,
            backtrace: Backtrace::capture().to_string(),
        })?;
    axum::serve(listener, router)
        .await
        .map_err(|source| IndexerError::Serve {
            source,
            backtrace: Backtrace::capture().to_string(),
        })?;
    Ok(())
}

/// Loads the embedded OPRF nullifier verifier and reads the registries `verifier` reads through
/// Multicall3, so a broken artifact, verifier or missing Multicall3 fails startup rather than the
/// first request.
async fn connect_provekit(
    verifier: &WorldIdVerifier::WorldIdVerifierInstance<DynProvider>,
    verify: VerifyConfig,
    timeout_secs: u64,
) -> eyre::Result<routes::ProveKitVerifier> {
    let artifacts = EmbeddedZkArtifacts.cached();
    artifacts
        .oprf_nullifier_verifier()
        .map_err(|error| eyre::eyre!("failed to load the OPRF nullifier verifier: {error}"))?;
    let multicall = verifier
        .provider()
        .multicall()
        .add(verifier.getWorldIDRegistry())
        .add(verifier.getCredentialSchemaIssuerRegistry())
        .add(verifier.getOprfKeyRegistry());
    let read = multicall.aggregate();
    let (world_id, issuer, oprf_key) =
        tokio::time::timeout(Duration::from_secs(timeout_secs), read)
            .await
            .map_err(|_| eyre::eyre!("Timed out reading the verifier's registries"))?
            .map_err(|error| {
                eyre::eyre!("Failed to read the verifier's registries through Multicall3: {error}")
            })?;
    Ok(routes::ProveKitVerifier {
        artifacts: Arc::new(artifacts) as Arc<dyn ZkArtifactSource>,
        registries: Arc::new(std::sync::RwLock::new(routes::ProveKitRegistries {
            world_id,
            issuer,
            oprf_key,
        })),
        slots: Arc::new(tokio::sync::Semaphore::new(
            verify.max_concurrent_provekit_verifications.get(),
        )),
    })
}

/// Starts syncing `billing`, if configured, for the indexer modes.
fn spawn_billing_sync(
    provider: &DynProvider,
    db: &DB,
    billing: Option<BillingConfig>,
    indexer_cfg: &IndexerConfig,
) -> Option<tokio::task::JoinHandle<eyre::Result<()>>> {
    let billing = billing?;
    let provider = provider.clone();
    let db = db.clone();
    let batch_size = indexer_cfg.batch_size;
    Some(tokio::spawn(async move {
        billing::billing_sync_loop(provider, db, billing, batch_size).await
    }))
}

/// Validate the verifier before starting HTTP, indexing or sanity-check tasks.
async fn validate_verifier(
    provider: DynProvider,
    verifier_address: Address,
    registry_address: Address,
    timeout_secs: u64,
) -> eyre::Result<()> {
    let verifier = WorldIdVerifier::new(verifier_address, provider);
    // This getter requires an initialized proxy: a registry, EOA or bare implementation
    // cannot satisfy it. Also reject a verifier configured for a different registry.
    let registry = tokio::time::timeout(
        Duration::from_secs(timeout_secs),
        verifier.getWorldIDRegistry().call(),
    )
    .await
    .map_err(|_| eyre::eyre!("Timed out validating VERIFIER_ADDRESS {verifier_address}"))?
    .map_err(|error| eyre::eyre!("Invalid VERIFIER_ADDRESS {verifier_address}: {error}"))?;
    if registry != registry_address {
        eyre::bail!(
            "VERIFIER_ADDRESS {verifier_address} uses registry {registry}, expected {registry_address}"
        );
    }
    Ok(())
}

/// Runs the indexer
///
/// # Safety
///
/// This function is marked unsafe because it performs memory-mapped file operations for the tree cache.
/// The caller must ensure that the cache file is not concurrently accessed or modified
/// by other processes while the tree is using it.
#[instrument(level = "info", skip_all)]
pub async unsafe fn run_indexer(cfg: GlobalConfig) -> eyre::Result<()> {
    tracing::info!("Creating DB...");
    let db = DB::new(&cfg.db_url, None).await?;
    db.run_migrations().await?;
    tracing::info!("🟢 DB successfully created .");

    let http_provider = cfg.provider.http().await?;

    match cfg.run_mode {
        RunMode::IndexerOnly { indexer_config } => {
            tracing::info!("Running in INDEXER-ONLY mode");
            let start_time = std::time::Instant::now();
            let tree_state = unsafe { initialize_tree_with_config(&cfg.tree_cache, &db).await? };
            tracing::info!("tree initialization took {:?}", start_time.elapsed());

            run_indexer_only(
                db,
                http_provider,
                cfg.registry_address,
                cfg.billing,
                indexer_config,
                tree_state,
            )
            .await
        }
        RunMode::HttpOnly { http_config } => {
            tracing::info!("Running in HTTP-ONLY mode (initializing tree with cache)");
            let start_time = std::time::Instant::now();
            let tree_state = unsafe { initialize_tree_with_config(&cfg.tree_cache, &db).await? };
            tracing::info!("tree initialization took {:?}", start_time.elapsed());

            run_http_only(
                db,
                http_provider,
                cfg.registry_address,
                cfg.billing,
                http_config,
                tree_state,
            )
            .await
        }
        RunMode::Both {
            indexer_config,
            http_config,
        } => {
            tracing::info!("Running in BOTH mode (indexer + HTTP server)");
            let start_time = std::time::Instant::now();
            let tree_state = unsafe { initialize_tree_with_config(&cfg.tree_cache, &db).await? };
            tracing::info!("tree initialization took {:?}", start_time.elapsed());

            run_both(
                db,
                http_provider,
                cfg.registry_address,
                cfg.billing,
                indexer_config,
                http_config,
                tree_state,
            )
            .await
        }
    }
}

#[instrument(level = "info", skip_all)]
async fn run_indexer_only(
    db: DB,
    http_provider: DynProvider,
    registry_address: Address,
    billing: Option<BillingConfig>,
    indexer_cfg: IndexerConfig,
    tree_state: tree::TreeState,
) -> eyre::Result<()> {
    let billing_handle = spawn_billing_sync(&http_provider, &db, billing, &indexer_cfg);

    tokio::select! {
        result = process_registry_events(
            http_provider,
            registry_address,
            indexer_cfg,
            &db,
            &tree_state,
        ) => {
            result?;
            Ok(())
        }
        result = async { billing_handle.unwrap().await }, if billing_handle.is_some() => {
            result??;
            eyre::bail!("billing sync loop exited unexpectedly");
        }
    }
}

#[instrument(level = "info", skip_all)]
async fn run_http_only(
    db: DB,
    http_provider: DynProvider,
    registry_address: Address,
    billing: Option<BillingConfig>,
    http_cfg: HttpConfig,
    tree_state: tree::TreeState,
) -> eyre::Result<()> {
    validate_verifier(
        http_provider.clone(),
        http_cfg.verifier_address,
        registry_address,
        http_cfg.request_timeout_secs,
    )
    .await?;

    // Start tree sync loop
    let sync_pool = db.clone();
    let sync_interval = http_cfg.db_poll_interval_secs;
    let sync_tree_state = tree_state.clone();
    let sync_handle =
        tokio::spawn(
            async move { tree_sync_loop(sync_pool, sync_interval, sync_tree_state).await },
        );

    // Start root sanity checker in the background
    let sanity_handle = if let Some(sanity_interval) = http_cfg.sanity_check_interval_secs {
        let sanity_provider = http_provider.clone();
        let sanity_tree_state = tree_state.clone();
        Some(tokio::spawn(async move {
            sanity_check::root_sanity_check_loop(
                sanity_provider,
                registry_address,
                sanity_interval,
                sanity_tree_state,
            )
            .await
        }))
    } else {
        None
    };

    // Start HTTP server
    let verifier_address = http_cfg.verifier_address;
    let http_addr = http_cfg.http_addr;
    let request_timeout_secs = http_cfg.request_timeout_secs;
    let verify = http_cfg.verify;
    let http_handle = tokio::spawn(async move {
        start_http_server(
            http_provider,
            registry_address,
            verifier_address,
            billing,
            http_addr,
            db,
            tree_state,
            request_timeout_secs,
            verify,
        )
        .await
    });

    // Wait for the first task to complete — any failure is fatal.
    tokio::select! {
        result = sync_handle => {
            result??;
            eyre::bail!("tree sync loop exited unexpectedly");
        }
        result = http_handle => {
            result??;
            Ok(())
        }
        result = async { sanity_handle.unwrap().await }, if sanity_handle.is_some() => {
            result??;
            eyre::bail!("sanity check loop exited unexpectedly");
        }
    }
}

/// Runs both the indexer and HTTP server in the same process, sharing the same DB and in-memory tree.
#[instrument(level = "info", skip_all)]
async fn run_both(
    db: DB,
    http_provider: DynProvider,
    registry_address: Address,
    billing: Option<BillingConfig>,
    indexer_cfg: IndexerConfig,
    http_cfg: HttpConfig,
    tree_state: tree::TreeState,
) -> eyre::Result<()> {
    validate_verifier(
        http_provider.clone(),
        http_cfg.verifier_address,
        registry_address,
        http_cfg.request_timeout_secs,
    )
    .await?;

    // --- Start HTTP server + sanity check ---
    let http_tree_state = tree_state.clone();
    let sanity_tree_state = tree_state.clone();

    let http_pool = db.clone();
    let verifier_address = http_cfg.verifier_address;
    let http_addr = http_cfg.http_addr;
    let request_timeout_secs = http_cfg.request_timeout_secs;
    let verify = http_cfg.verify;
    let http_provider_clone = http_provider.clone();
    // Spawned tasks run for the lifetime of the process; they are not
    // joined because the event streaming loop below never returns.
    let http_handle = tokio::spawn(async move {
        start_http_server(
            http_provider_clone,
            registry_address,
            verifier_address,
            billing,
            http_addr,
            http_pool,
            http_tree_state,
            request_timeout_secs,
            verify,
        )
        .await
    });

    let sanity_handle = if let Some(sanity_interval) = http_cfg.sanity_check_interval_secs {
        let sanity_provider = http_provider.clone();
        Some(tokio::spawn(async move {
            sanity_check::root_sanity_check_loop(
                sanity_provider,
                registry_address,
                sanity_interval,
                sanity_tree_state,
            )
            .await
        }))
    } else {
        None
    };

    let billing_handle = spawn_billing_sync(&http_provider, &db, billing, &indexer_cfg);

    // Stream live events; wait for the first task to complete — any failure is fatal.
    tokio::select! {
        result = process_registry_events(
            http_provider,
            registry_address,
            indexer_cfg,
            &db,
            &tree_state,
        ) => {
            result?;
            Ok(())
        }
        result = http_handle => {
            result??;
            eyre::bail!("HTTP server exited unexpectedly");
        }
        result = async { sanity_handle.unwrap().await }, if sanity_handle.is_some() => {
            result??;
            eyre::bail!("sanity check loop exited unexpectedly");
        }
        result = async { billing_handle.unwrap().await }, if billing_handle.is_some() => {
            result??;
            eyre::bail!("billing sync loop exited unexpectedly");
        }
    }
}

pub async fn handle_registry_event<'a>(
    events_committer: &mut EventsCommitter<'a>,
    event: BlockchainEvent<RegistryEvent>,
) -> IndexerResult<()> {
    events_committer.handle_event(event).await?;
    Ok(())
}

/// Stream registry events from the blockchain and process them.
/// Restart when the pull stream returns an error.
#[instrument(level = "info", skip_all, fields(start_from))]
pub async fn process_registry_events(
    http_provider: DynProvider,
    registry_address: Address,
    indexer_cfg: IndexerConfig,
    db: &DB,
    tree_state: &tree::TreeState,
) -> IndexerResult<()> {
    let mut consecutive_stream_errors = 0u64;

    loop {
        tracing::info!("starting blockchain pull stream");

        let blockchain = Blockchain::new(http_provider.clone(), registry_address);

        let from = match db.world_id_registry_events().get_latest_block().await? {
            Some(block) => block + 1,
            None => indexer_cfg.start_block,
        };

        let mut stream = blockchain.stream_blockchain_events(
            from,
            indexer_cfg.batch_size,
            Duration::from_millis(indexer_cfg.blockchain_poll_interval_ms),
            indexer_cfg.max_concurrent_log_requests,
        );

        let versioned_tree =
            tree::VersionedTreeState::new(tree_state.clone(), indexer_cfg.tree_max_block_age);
        let mut events_committer = EventsCommitter::new(db, versioned_tree.clone());

        while let Some(event) = stream.next().await {
            match event {
                Ok(event) => {
                    let block_number = event.block_number;
                    match handle_registry_event(&mut events_committer, event).await {
                        Ok(()) => {
                            consecutive_stream_errors = 0;
                            crate::metrics::set_chain_processed_block(block_number);
                        }
                        Err(IndexerError::ReorgDetected {
                            block_number,
                            reason,
                        }) => {
                            tracing::warn!(
                                block_number,
                                reason,
                                "Reorg detected during event commit, rolling back"
                            );
                            match rollback_to_last_valid_root(
                                db,
                                &http_provider,
                                registry_address,
                                &versioned_tree,
                            )
                            .await
                            {
                                Ok(Some(target)) => {
                                    tracing::info!(?target, "rolled back successfully");
                                    return Err(IndexerError::ReorgDetected {
                                        block_number: target.block_number,
                                        reason: "rolled back to last valid root, restart required"
                                            .to_string(),
                                    });
                                }
                                Ok(None) => {
                                    return Err(IndexerError::ReorgDetected {
                                        block_number,
                                        reason: "no valid root found during rollback".to_string(),
                                    });
                                }
                                Err(e) => return Err(e),
                            }
                        }
                        Err(e) => return Err(e),
                    }
                }
                Err(e) => {
                    consecutive_stream_errors += 1;
                    if consecutive_stream_errors >= BLOCKCHAIN_PULL_STREAM_ERROR_THRESHOLD {
                        tracing::error!(
                            ?e,
                            consecutive_stream_errors,
                            "blockchain pull stream error"
                        );
                    } else {
                        tracing::warn!(
                            ?e,
                            consecutive_stream_errors,
                            error_threshold = BLOCKCHAIN_PULL_STREAM_ERROR_THRESHOLD,
                            "blockchain pull stream error"
                        );
                    }
                    break;
                }
            }
        }

        tracing::warn!("restarting blockchain pull stream");
        tokio::time::sleep(BLOCKCHAIN_RETRY_DELAY).await;
    }
}
