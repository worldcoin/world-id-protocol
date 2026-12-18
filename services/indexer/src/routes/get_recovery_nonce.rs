use crate::error::IndexerErrorResponse;
use axum::{Json, extract::State};
use world_id_primitives::api_types::{
    IndexerErrorCode, IndexerQueryRequest, IndexerRecoveryNonceResponse,
};
use world_id_registries::world_id::WorldIdRegistryV3;

use crate::config::AppState;

/// Get Recovery Nonce
///
/// Returns the nonce a Recovery Agent signs a `RecoverAccount` authorization with, for a given
/// World ID based on its leaf index. The nonce is usable for 30 minutes. Requires a
/// `WorldIDRegistry` of V3 or later; use `/signature-nonce` before that.
#[utoipa::path(
    post,
    path = "/recovery-nonce",
    request_body = IndexerQueryRequest,
    responses(
        (status = 200, body = IndexerRecoveryNonceResponse),
    ),
    tag = "indexer"
)]
pub(crate) async fn handler(
    State(state): State<AppState>,
    Json(req): Json<IndexerQueryRequest>,
) -> Result<Json<IndexerRecoveryNonceResponse>, IndexerErrorResponse> {
    if req.leaf_index == 0 {
        return Err(IndexerErrorResponse::bad_request(
            IndexerErrorCode::InvalidLeafIndex,
            "Account index cannot be zero".to_string(),
        ));
    }

    if !state
        .db
        .accounts()
        .get_account_exists(req.leaf_index)
        .await
        .map_err(|e| {
            tracing::error!("DB error checking account existence: {}", e);
            IndexerErrorResponse::internal_server_error()
        })?
    {
        return Err(IndexerErrorResponse::bad_request(
            IndexerErrorCode::AccountDoesNotExist,
            "Leaf index does not exist.".to_string(),
        ));
    }

    let registry = WorldIdRegistryV3::new(*state.registry.address(), state.registry.provider());
    let recovery_nonce = registry
        .getRecoveryNonce(req.leaf_index)
        .call()
        .await
        .map_err(|e| {
            tracing::error!(
                error = %e,
                "RPC error getting recovery nonce; the registry may predate V3"
            );
            IndexerErrorResponse::internal_server_error()
        })?;

    Ok(Json(IndexerRecoveryNonceResponse { recovery_nonce }))
}
