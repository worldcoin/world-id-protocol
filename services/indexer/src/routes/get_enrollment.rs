use crate::{
    config::AppState,
    error::{IndexerErrorBody, IndexerErrorResponse},
};
use alloy::{
    eips::BlockId,
    primitives::{B256, U256},
};
use axum::{Json, extract::State};
use world_id_primitives::api_types::{
    AccountEnrollment, IndexerAuthenticatorsResponse, IndexerEnrollmentResponse, IndexerErrorCode,
    IndexerQueryRequest,
};

/// Return the original enrollment alongside the current key slots for an onboarding check.
#[utoipa::path(
    post,
    path = "/enrollment",
    request_body = IndexerQueryRequest,
    responses(
        (status = 200, body = IndexerEnrollmentResponse),
        (status = 400, description = "Invalid leaf index", body = IndexerErrorBody),
        (status = 404, description = "Enrollment not indexed", body = IndexerErrorBody),
        (status = 500, description = "Database error", body = IndexerErrorBody),
    ),
    tag = "indexer"
)]
pub(crate) async fn handler(
    State(state): State<AppState>,
    Json(req): Json<IndexerQueryRequest>,
) -> Result<Json<IndexerEnrollmentResponse>, IndexerErrorResponse> {
    if req.leaf_index == 0 || i64::try_from(req.leaf_index).is_err() {
        return Err(IndexerErrorResponse::bad_request(
            IndexerErrorCode::InvalidLeafIndex,
            "Invalid leaf index".into(),
        ));
    }
    let history = state
        .db
        .accounts()
        .get_enrollment(req.leaf_index)
        .await
        .map_err(|err| {
            tracing::error!("DB error fetching enrollment: {err}");
            IndexerErrorResponse::internal_server_error()
        })?
        .ok_or_else(IndexerErrorResponse::not_found)?;
    let account = history.account;
    let counter = state
        .registry
        .getRecoveryCounter(req.leaf_index)
        .call()
        .await
        .map_err(|err| {
            tracing::error!("RPC error fetching recovery counter: {err}");
            IndexerErrorResponse::internal_server_error()
        })?;
    if counter != U256::from(account.recovery_counter)
        || history.latest_recovery.is_some() != (account.recovery_counter > 0)
    {
        return Err(IndexerErrorResponse::not_found());
    }
    let latest_recovery = if let Some((hash, event)) = history.latest_recovery {
        // Recovery clears pending changes and retains the effective agent. The current agent
        // may have changed since then, so read the canonical recovery block.
        let agent = state
            .registry
            .getRecoveryAgent(req.leaf_index)
            .block(BlockId::hash_canonical(B256::from(hash)))
            .call()
            .await
            .map_err(|err| {
                tracing::error!("RPC error fetching historical recovery agent: {err}");
                IndexerErrorResponse::internal_server_error()
            })?;
        Some(AccountEnrollment {
            recovery_address: agent,
            authenticator_addresses: vec![event.new_authenticator_address],
            authenticator_pubkeys: vec![event.new_authenticator_pubkey],
            offchain_signer_commitment: event.new_offchain_signer_commitment,
        })
    } else {
        None
    };
    Ok(Json(IndexerEnrollmentResponse {
        original: history.original,
        latest_recovery,
        current: IndexerAuthenticatorsResponse {
            authenticator_addresses: account.authenticator_addresses,
            authenticator_pubkeys: account.authenticator_pubkeys,
            offchain_signer_commitment: account.offchain_signer_commitment,
            recovery_counter: account.recovery_counter,
        },
    }))
}
