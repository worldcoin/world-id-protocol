use crate::error::{IndexerErrorBody, IndexerErrorResponse};
use axum::{Json, Router, middleware::from_fn, response::IntoResponse};
use utoipa::OpenApi;
use world_id_primitives::api_types::{
    AccountInclusionProofSchema, IndexerAuthenticatorPubkeysResponse,
    IndexerAuthenticatorsResponse, IndexerBilledRpsResponse, IndexerBillingCapacityResponse,
    IndexerPackedAccountRequest, IndexerPackedAccountResponse, IndexerPendingRecoveryAgentResponse,
    IndexerProveKitVerifyRequest, IndexerQueryRequest, IndexerRecoveryAgentResponse,
    IndexerRecoveryNonceResponse,
    IndexerSignatureNonceResponse, IndexerVerifyInputs, IndexerVerifyRequest,
    IndexerVerifyResponse,
};
use world_id_services_common::V1RecoveryAgentMethodsDeprecationLayer;

use crate::config::AppState;
mod get_authenticator_pubkeys;
mod get_authenticators;
mod get_billed_rps;
mod get_billing_capacity;
mod get_packed_account;
mod get_pending_recovery_agent;
mod get_recovery_agent;
mod get_recovery_nonce;
mod get_signature_nonce;
mod health;
mod inclusion_proof;
mod verify;
mod verify_provekit;

pub use verify_provekit::{ProveKitVerifier, Registries as ProveKitRegistries};

#[derive(OpenApi)]
#[openapi(
    paths(
        get_authenticator_pubkeys::handler,
        get_authenticators::handler,
        get_billed_rps::handler,
        get_billing_capacity::handler,
        get_packed_account::handler,
        get_signature_nonce::handler,
        get_recovery_nonce::handler,
        get_recovery_agent::handler,
        get_pending_recovery_agent::handler,
        inclusion_proof::handler,
        verify::handler,
        verify_provekit::handler,
    ),
    components(schemas(
        IndexerAuthenticatorPubkeysResponse,
        IndexerAuthenticatorsResponse,
        IndexerBilledRpsResponse,
        IndexerBillingCapacityResponse,
        IndexerPackedAccountRequest,
        IndexerPackedAccountResponse,
        IndexerQueryRequest,
        IndexerSignatureNonceResponse,
        IndexerRecoveryNonceResponse,
        IndexerRecoveryAgentResponse,
        IndexerPendingRecoveryAgentResponse,
        AccountInclusionProofSchema,
        IndexerErrorBody,
        IndexerVerifyInputs,
        IndexerVerifyRequest,
        IndexerProveKitVerifyRequest,
        IndexerVerifyResponse,
    )),
    tags(
        (name = "indexer", description = "World ID Indexer. Provides Merkle inclusion proofs and account information from the on-chain registry.")
    )
)]
struct ApiDoc;

async fn openapi() -> impl IntoResponse {
    Json(ApiDoc::openapi())
}

/// The indexer API; `/verify` is served only if `groth16_verify_enabled` and `/verify/provekit`
/// only if `state` holds a ProveKit verifier.
pub(crate) fn handler(
    state: AppState,
    request_timeout_secs: u64,
    groth16_verify_enabled: bool,
) -> Router {
    let mut router = Router::new();
    if groth16_verify_enabled {
        router = router.route("/verify", axum::routing::post(verify::handler));
    }
    if state.provekit.is_some() {
        router = router.route(
            "/verify/provekit",
            axum::routing::post(verify_provekit::handler).layer(
                axum::extract::DefaultBodyLimit::max(verify_provekit::MAX_BODY_BYTES),
            ),
        );
    }
    router
        .route(
            "/inclusion-proof",
            axum::routing::post(inclusion_proof::handler),
        )
        .route(
            "/authenticator-pubkeys",
            axum::routing::post(get_authenticator_pubkeys::handler),
        )
        .route(
            "/authenticators",
            axum::routing::post(get_authenticators::handler),
        )
        .route(
            "/packed-account",
            axum::routing::post(get_packed_account::handler),
        )
        .route(
            "/signature-nonce",
            axum::routing::post(get_signature_nonce::handler),
        )
        .route(
            "/recovery-nonce",
            axum::routing::post(get_recovery_nonce::handler),
        )
        .route(
            "/recovery-agent",
            axum::routing::post(get_recovery_agent::handler),
        )
        .route(
            "/pending-recovery-agent",
            axum::routing::post(get_pending_recovery_agent::handler)
                .route_layer(V1RecoveryAgentMethodsDeprecationLayer::new()),
        )
        .route(
            "/billing/billed-rps",
            axum::routing::get(get_billed_rps::handler),
        )
        .route(
            "/billing/capacity",
            axum::routing::get(get_billing_capacity::handler),
        )
        .route("/health", axum::routing::get(health::handler))
        .route("/openapi.json", axum::routing::get(openapi))
        .with_state(state)
        .layer(from_fn(
            world_id_services_common::request_latency_middleware,
        ))
        .layer(world_id_services_common::timeout_layer(
            request_timeout_secs,
            IndexerErrorResponse::request_timeout(request_timeout_secs),
        ))
        .layer(world_id_services_common::trace_layer())
        .layer(world_id_services_common::cors_layer())
}
