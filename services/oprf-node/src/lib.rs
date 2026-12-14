#![deny(missing_docs)]
#![deny(clippy::all, clippy::pedantic)]
#![deny(
    clippy::allow_attributes_without_reason,
    clippy::assertions_on_result_states,
    clippy::dbg_macro,
    clippy::decimal_literal_representation,
    clippy::exhaustive_enums,
    clippy::exhaustive_structs,
    clippy::iter_over_hash_type,
    clippy::let_underscore_must_use,
    clippy::missing_assert_message,
    clippy::print_stderr,
    clippy::print_stdout,
    clippy::undocumented_unsafe_blocks,
    clippy::unnecessary_safety_comment,
    clippy::unwrap_used
)]
#![allow(
    clippy::cast_precision_loss,
    reason = "Is ok due to API limitations for metrics"
)]

//! This crate implements TACEO:Oprf for World ID.
//!
//! It provides an Axum based HTTP-server that computes distributed OPRF (Oblivious Pseudo-Random Function) functions to be used as nullifiers and session identifiers in the World ecosystem.
//!
//! For details on the OPRF protocol, see the [design document](https://github.com/TaceoLabs/nullifier-oracle-service/blob/491416de204dcad8d46ee1296d59b58b5be54ed9/docs/oprf.pdf).
use std::sync::Arc;

use eyre::Context;
use taceo_oprf::{
    client::{Connector, to_oprf_uri_many},
    service::{OprfServiceBuilder, StartedServices, secret_manager::SecretManagerService},
    types::service::NodeInformation,
};
use world_id_primitives::oprf::OprfModule;

use crate::{
    auth::{
        QueryProofVerifier,
        credential_blinding_factor::{
            CredentialBlindingFactorModuleAuth, CredentialBlindingFactorModuleAuthProveKit,
        },
        merkle_watcher::MerkleWatcher,
        nonce_history::NonceHistory,
        rp_module::{
            BillingRpModuleAuthProveKit, NullifierRpModuleAuthProveKit, RpModuleAuth,
            RpModuleAuthArgs, SessionRpModuleAuthProveKit,
        },
        rp_registry_watcher::RpRegistryWatcher,
        schema_issuer_registry_watcher::SchemaIssuerRegistryWatcher,
    },
    config::WorldOprfNodeConfig,
};

pub(crate) mod auth;
pub mod config;
pub mod metrics;

/// Starts the OPRF node and initializes all required services.
///
/// This is the main entry point for running an OPRF node. It sets up all
/// watchers, authentication services, and the OPRF service itself, and returns
/// the HTTP router.
///
/// The initialization flow consists of:
/// - Initializing on-chain watchers:
///   - Merkle tree watcher (for identity commitments)
///   - RP registry watcher
///   - Credential schema issuer registry watcher
/// - Setting up request authentication services:
///   - Nullifier OPRF request authentication, for Groth16 requests (a Groth16 query proof) and
///     `ProveKit` requests (a Groth16 and a `ProveKit` query proof); `ProveKit` billing queries
///     have their own route
///   - Credential blinding factor OPRF request authentication, for Groth16 and `ProveKit` requests
/// - Initializing the OPRF service and registering its modules; the `ProveKit` modules also serve
///   a delegate endpoint that runs the OPRF protocol with all nodes on behalf of a client
/// - Constructing the Axum router for handling incoming HTTP requests
///
/// # Arguments
/// - `config`: Full node configuration.
/// - `secret_manager`: Service responsible for managing oprf secret shares
/// - `node_information`: Identity of this node within the OPRF network
///
/// # Returns
/// The configured [`axum::Router`] for serving HTTP requests.
///
/// # Errors
/// Returns an error if any component fails to initialize.
pub fn start(
    config: WorldOprfNodeConfig,
    secret_manager: SecretManagerService,
    node_information: &NodeInformation,
) -> eyre::Result<axum::Router> {
    let node_config = config.node_config;
    let started_services = StartedServices::default();

    tracing::info!("connecting to RPC..");
    let http_rpc_provider =
        taceo_nodes_common::web3::HttpRpcProviderBuilder::with_config(&config.rpc_provider_config)
            .environment(node_config.environment)
            .build()
            .context("while init blockchain connection")?;

    tracing::info!("init merkle watcher..");
    let merkle_watcher = MerkleWatcher::init(
        config.world_id_registry_contract,
        &http_rpc_provider,
        config.merkle_cache_config,
    );

    tracing::info!("init RpRegistry watcher..");
    let rp_registry_watcher = RpRegistryWatcher::init(
        config.rp_registry_contract,
        http_rpc_provider.clone(),
        config.timeout_external_eth_call,
        config.rp_cache_config,
    );

    tracing::info!("loading query proof verifiers..");
    let query_proof_verifier =
        QueryProofVerifier::load_embedded(config.max_concurrent_provekit_verifications)?;

    let nonce_history = NonceHistory::init(
        // keep cache for 2x so that we catch all replays that would be valid and some that would be invalid anyways
        config.created_at_max_difference * 2,
    );

    tracing::info!("init nullifier oprf request auth service..");
    let rp_module_args = RpModuleAuthArgs {
        merkle_watcher: merkle_watcher.clone(),
        rp_registry_watcher,
        nonce_history,
        created_at_max_difference: chrono::Duration::from_std(config.created_at_max_difference)
            .context("while building created_at_max_difference")?,
        expires_at_max_difference: chrono::Duration::from_std(config.expires_at_max_difference)
            .context("while building expires_at_max_difference")?,
        timeout_external_eth_call: config.timeout_external_eth_call,
        rpc_provider: http_rpc_provider.clone(),
        query_proof_verifier: query_proof_verifier.clone(),
        billing: config.billing,
    };
    match config.billing {
        None => tracing::warn!("no Billing Contract configured, billing queries are rejected"),
        Some(billing) => billing.validate()?,
    }
    let nullifier_auth = Arc::new(RpModuleAuth::new_uniqueness(rp_module_args.clone()));

    tracing::info!("init session oprf request auth service..");
    let session_auth = Arc::new(RpModuleAuth::new_session(rp_module_args));

    tracing::info!("init CredentialSchemaIssuerRegistry watcher..");
    let schema_issuer_registry_watcher = SchemaIssuerRegistryWatcher::init(
        config.credential_schema_issuer_registry_contract,
        &http_rpc_provider,
        config.issuer_cache_config,
    );

    tracing::info!("init credential blinding factor oprf request auth service..");
    let credential_blinding_factor_oprf_req_auth_service =
        Arc::new(CredentialBlindingFactorModuleAuth::init(
            merkle_watcher,
            schema_issuer_registry_watcher,
            query_proof_verifier,
        ));

    tracing::info!("init oprf service..");
    let builder = OprfServiceBuilder::init(
        node_config,
        secret_manager,
        started_services,
        node_information,
        taceo_nodes_common::version_info!(),
    );
    add_modules(
        builder,
        &config.nodes,
        nullifier_auth,
        session_auth,
        credential_blinding_factor_oprf_req_auth_service,
    )
}

/// Adds the OPRF modules and builds the router; the `ProveKit` modules delegate to `nodes`.
fn add_modules(
    builder: OprfServiceBuilder,
    nodes: &[String],
    nullifier_auth: Arc<RpModuleAuth>,
    session_auth: Arc<RpModuleAuth>,
    credential_blinding_factor_oprf_req_auth_service: Arc<CredentialBlindingFactorModuleAuth>,
) -> eyre::Result<axum::Router> {
    let connector = ws_connector();
    let nodes = |module: OprfModule| {
        to_oprf_uri_many(nodes, module)
            .with_context(|| format!("while building the URIs of the nodes' {module} module"))
    };
    let router = builder
        .module_with_delegate(
            &format!("/{}", OprfModule::NullifierProveKit),
            Arc::new(NullifierRpModuleAuthProveKit(Arc::clone(&nullifier_auth))),
            nodes(OprfModule::NullifierProveKit)?,
            connector.clone(),
        )
        .module_with_delegate(
            &format!("/{}", OprfModule::BillingProveKit),
            Arc::new(BillingRpModuleAuthProveKit(Arc::clone(&nullifier_auth))),
            nodes(OprfModule::BillingProveKit)?,
            connector.clone(),
        )
        .module_with_delegate(
            &format!("/{}", OprfModule::CredentialBlindingFactorProveKit),
            Arc::new(CredentialBlindingFactorModuleAuthProveKit(Arc::clone(
                &credential_blinding_factor_oprf_req_auth_service,
            ))),
            nodes(OprfModule::CredentialBlindingFactorProveKit)?,
            connector.clone(),
        )
        .module_with_delegate(
            &format!("/{}", OprfModule::SessionProveKit),
            Arc::new(SessionRpModuleAuthProveKit(Arc::clone(&session_auth))),
            nodes(OprfModule::SessionProveKit)?,
            connector,
        )
        .module(&format!("/{}", OprfModule::Nullifier), nullifier_auth)
        .module(
            &format!("/{}", OprfModule::CredentialBlindingFactor),
            credential_blinding_factor_oprf_req_auth_service,
        )
        .module(&format!("/{}", OprfModule::Session), session_auth)
        .build();

    Ok(router)
}

/// The connector for the WebSocket connections to the other nodes: TLS with the web PKI roots.
fn ws_connector() -> Connector {
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Connector::Rustls(Arc::new(config))
}
