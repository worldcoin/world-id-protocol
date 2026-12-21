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
    service::{OprfServiceBuilder, StartedServices, secret_manager::SecretManagerService},
    types::service::NodeInformation,
};
use world_id_primitives::oprf::OprfModule;

use crate::{
    auth::{
        credential_blinding_factor::{
            CredentialBlindingFactorModuleAuth, CredentialBlindingFactorModuleAuthV2,
        },
        merkle_watcher::MerkleWatcher,
        nonce_history::NonceHistory,
        query_proof::QueryProofVerifier,
        rp_module::{RpAuthenticator, RpModuleKind, RpRouteV1, RpRouteV2},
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
///   - Nullifier and session OPRF request authentication, for V1 requests (a Groth16 query proof)
///     on their two routes and V2 requests (a `ProveKit` query proof) on one
///   - Credential blinding factor OPRF request authentication, for V1 and V2 requests
/// - Initializing the OPRF service and registering its modules, the V2 ones only if
///   [`WorldOprfNodeConfig::v2_routes`] is set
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
    let auth = init_auth(&config)?;

    tracing::info!("init oprf service..");
    let builder = OprfServiceBuilder::init(
        config.node_config,
        secret_manager,
        StartedServices::default(),
        node_information,
        taceo_nodes_common::version_info!(),
    );
    Ok(register_routes(builder, &auth, config.v2_routes)?.build())
}

/// What the routes of the node authenticate their requests with.
struct Auth {
    rp: Arc<RpAuthenticator>,
    credential_blinding_factor: Arc<CredentialBlindingFactorModuleAuth>,
    /// The verifier both authenticators verify query proofs with.
    query_proof_verifier: QueryProofVerifier,
}

/// Initializes the on-chain watchers, the query proof verifier, the nonce history and the
/// authenticators over them.
fn init_auth(config: &WorldOprfNodeConfig) -> eyre::Result<Auth> {
    tracing::info!("connecting to RPC..");
    let http_rpc_provider =
        taceo_nodes_common::web3::HttpRpcProviderBuilder::with_config(&config.rpc_provider_config)
            .environment(config.node_config.environment)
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

    tracing::info!("init CredentialSchemaIssuerRegistry watcher..");
    let schema_issuer_registry_watcher = SchemaIssuerRegistryWatcher::init(
        config.credential_schema_issuer_registry_contract,
        &http_rpc_provider,
        config.issuer_cache_config,
    );

    tracing::info!("loading the Groth16 query proof verifier..");
    let query_proof_verifier =
        QueryProofVerifier::load_embedded(config.max_concurrent_provekit_verifications)?;

    tracing::info!("init RP oprf request auth service..");
    match config.billing {
        None => tracing::warn!("no Billing Contract configured, billing queries are rejected"),
        Some(billing) => billing.validate()?,
    }
    let rp = RpAuthenticator {
        merkle_watcher: merkle_watcher.clone(),
        rp_registry_watcher,
        // Kept for twice the accepted age, to catch all replays that would be valid and some that
        // would be invalid anyway.
        nonce_history: NonceHistory::init(config.created_at_max_difference * 2),
        created_at_max_difference: chrono::Duration::from_std(config.created_at_max_difference)
            .context("while building created_at_max_difference")?,
        expires_at_max_difference: chrono::Duration::from_std(config.expires_at_max_difference)
            .context("while building expires_at_max_difference")?,
        timeout_external_eth_call: config.timeout_external_eth_call,
        wip101_gas_limit: config.wip101_gas_limit,
        rpc_provider: http_rpc_provider,
        query_proof_verifier: query_proof_verifier.clone(),
        billing: config.billing,
        billing_periods: RpAuthenticator::billing_period_cache(),
    };

    tracing::info!("init credential blinding factor oprf request auth service..");
    let credential_blinding_factor = CredentialBlindingFactorModuleAuth::init(
        merkle_watcher,
        schema_issuer_registry_watcher,
        query_proof_verifier.clone(),
    );

    Ok(Auth {
        rp: Arc::new(rp),
        credential_blinding_factor: Arc::new(credential_blinding_factor),
        query_proof_verifier,
    })
}

/// The route table of the node. The V2 routes are served, and their verifier loaded, only
/// if `v2_routes` is set.
fn register_routes(
    builder: OprfServiceBuilder,
    auth: &Auth,
    v2_routes: bool,
) -> eyre::Result<OprfServiceBuilder> {
    let credential_blinding_factor = Arc::clone(&auth.credential_blinding_factor);
    let builder = builder
        .module(
            &route(OprfModule::Nullifier),
            Arc::new(RpRouteV1 {
                auth: Arc::clone(&auth.rp),
                kind: RpModuleKind::Uniqueness,
            }),
        )
        .module(
            &route(OprfModule::Session),
            Arc::new(RpRouteV1 {
                auth: Arc::clone(&auth.rp),
                kind: RpModuleKind::Session,
            }),
        )
        .module(
            &route(OprfModule::CredentialBlindingFactor),
            credential_blinding_factor,
        );
    if !v2_routes {
        return Ok(builder);
    }

    tracing::info!("serving the V2 routes..");
    auth.query_proof_verifier.preload_provekit()?;
    Ok(builder
        .module(
            &route(OprfModule::RpV2),
            Arc::new(RpRouteV2(Arc::clone(&auth.rp))),
        )
        .module(
            &route(OprfModule::CredentialBlindingFactorV2),
            Arc::new(CredentialBlindingFactorModuleAuthV2(Arc::clone(
                &auth.credential_blinding_factor,
            ))),
        ))
}

fn route(module: OprfModule) -> String {
    format!("/{module}")
}

#[cfg(test)]
mod tests {
    use std::{num::NonZeroU16, sync::Arc};

    use alloy::primitives::Address;
    use async_trait::async_trait;
    use axum::http::StatusCode;
    use axum_test::TestServer;
    use taceo_nodes_common::web3::HttpRpcProviderConfig;
    use taceo_oprf::{
        service::{
            Environment, OprfServiceBuilder, StartedServices, VersionReq,
            secret_manager::{SecretManager, SecretManagerError},
        },
        types::{
            OprfKeyId,
            crypto::{OprfKeyMaterial, PartyId},
            service::NodeInformation,
        },
    };
    use world_id_primitives::oprf::OprfModule;
    use world_id_proof::artifacts::dummy::DummyZkArtifactSource;

    use crate::{
        Auth,
        auth::query_proof::QueryProofVerifier,
        config::{WorldIdNodeContracts, WorldOprfNodeConfig},
    };

    const V1_ROUTES: [OprfModule; 3] = [
        OprfModule::Nullifier,
        OprfModule::Session,
        OprfModule::CredentialBlindingFactor,
    ];
    const V2_ROUTES: [OprfModule; 2] = [OprfModule::RpV2, OprfModule::CredentialBlindingFactorV2];

    /// The secret manager of a node that holds no OPRF key.
    struct NoOprfKeys;

    #[async_trait]
    impl SecretManager for NoOprfKeys {
        async fn load_node_information(&self) -> eyre::Result<NodeInformation> {
            Ok(node_information())
        }

        async fn get_oprf_key_material(
            &self,
            oprf_key_id: OprfKeyId,
        ) -> Result<OprfKeyMaterial, SecretManagerError> {
            Err(SecretManagerError::UnknownOprfKeyId(oprf_key_id))
        }
    }

    fn node_information() -> NodeInformation {
        NodeInformation::new(
            PartyId(0),
            Address::ZERO.to_string(),
            NonZeroU16::new(2).expect("nonzero threshold"),
        )
    }

    /// The configuration of a node whose chain is never reached.
    fn config(v2_routes: bool) -> WorldOprfNodeConfig {
        let contracts = WorldIdNodeContracts {
            world_id_registry_contract: Address::ZERO,
            rp_registry_contract: Address::ZERO,
            credential_schema_issuer_registry_contract: Address::ZERO,
        };
        let mut config = WorldOprfNodeConfig::with_default_values(
            Environment::Dev,
            VersionReq::STAR,
            contracts,
            HttpRpcProviderConfig::with_default_values(["http://localhost:1"])
                .expect("valid RPC URL"),
        );
        config.v2_routes = v2_routes;
        config
    }

    fn builder() -> OprfServiceBuilder {
        OprfServiceBuilder::init(
            config(false).node_config,
            Arc::new(NoOprfKeys),
            StartedServices::default(),
            &node_information(),
            "test".to_string(),
        )
    }

    /// Whether `server` serves the OPRF route of `module`.
    async fn serves(server: &TestServer, module: OprfModule) -> bool {
        let response = server.get(&format!("/api/{module}/oprf")).await;
        response.status_code() != StatusCode::NOT_FOUND
    }

    #[tokio::test]
    async fn v2_routes_are_served_only_when_enabled() {
        for v2_routes in [false, true] {
            let router = super::start(config(v2_routes), Arc::new(NoOprfKeys), &node_information())
                .expect("can start");
            let server = TestServer::new(router);
            for module in V1_ROUTES {
                assert!(serves(&server, module).await, "{module} is always served");
            }
            for module in V2_ROUTES {
                assert_eq!(
                    serves(&server, module).await,
                    v2_routes,
                    "{module} with v2_routes = {v2_routes}"
                );
            }
        }
    }

    /// A broken `ProveKit` verifier stops only a node that serves the V2 routes.
    #[tokio::test]
    async fn provekit_verifier_is_loaded_only_for_its_routes() {
        let auth = Auth {
            query_proof_verifier: QueryProofVerifier::load(DummyZkArtifactSource, None)
                .expect("the Groth16 verifier loads on its own"),
            ..super::init_auth(&config(false)).expect("can init auth")
        };
        super::register_routes(builder(), &auth, false)
            .expect("the V1 routes do not need the ProveKit verifier");
        assert!(super::register_routes(builder(), &auth, true).is_err());
    }
}
