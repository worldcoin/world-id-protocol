use crate::{
    config::AppState,
    error::{IndexerErrorBody, IndexerErrorResponse},
};
use axum::{Json, extract::State};
use world_id_primitives::api_types::{
    IndexerAuthenticatorsResponse, IndexerEnrollmentResponse, IndexerErrorCode, IndexerQueryRequest,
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
    let (original, account) = state
        .db
        .accounts()
        .get_enrollment(req.leaf_index)
        .await
        .map_err(|err| {
            tracing::error!("DB error fetching enrollment: {err}");
            IndexerErrorResponse::internal_server_error()
        })?
        .ok_or_else(IndexerErrorResponse::not_found)?;
    Ok(Json(IndexerEnrollmentResponse {
        original,
        current: IndexerAuthenticatorsResponse {
            authenticator_addresses: account.authenticator_addresses,
            authenticator_pubkeys: account.authenticator_pubkeys,
            offchain_signer_commitment: account.offchain_signer_commitment,
            recovery_counter: account.recovery_counter,
        },
    }))
}
