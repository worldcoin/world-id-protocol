//! Recover account handler.

use crate::{
    error::GatewayErrorResponse, request::Request, routes::middleware::RequestId, types::AppState,
};
use axum::{Extension, Json, extract::State};
use tracing::instrument;
use world_id_primitives::api_types::{GatewayStatusResponse, RecoverAccountRequest};

/// POST /recover-account
///
/// Recover an account using the recovery address.
#[instrument(name = "recover_account", skip(state, payload), fields(request_id = %id))]
pub(crate) async fn recover_account(
    State(state): State<AppState>,
    Extension(RequestId(id)): Extension<RequestId>,
    Json(payload): Json<RecoverAccountRequest>,
) -> Result<Json<GatewayStatusResponse>, GatewayErrorResponse> {
    Request::validate_with_rate_limit(payload, id, &state.ctx)
        .await?
        .submit(&state.ctx)
        .await
        .map(|r| Json(r.into_response()))
}
