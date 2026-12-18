//! Create account handler.

use crate::{
    error::GatewayErrorResponse, request::IntoRequest, routes::middleware::RequestId,
    types::AppState,
};
use axum::{Extension, Json, extract::State};
use tracing::instrument;
use world_id_primitives::api_types::{CreateAccountRequest, GatewayStatusResponse};

/// POST /create-account
///
/// Create a new World ID account.
///
/// When the global account creation rate limit is configured, an empty bucket
/// rejects the request before simulation; a token is taken only once the
/// request is validated.
#[instrument(name = "create_account", skip(state, payload), fields(request_id = %id))]
pub(crate) async fn create_account(
    State(state): State<AppState>,
    Extension(RequestId(id)): Extension<RequestId>,
    Json(payload): Json<CreateAccountRequest>,
) -> Result<Json<GatewayStatusResponse>, GatewayErrorResponse> {
    state
        .ctx
        .tracker
        .check_create_account_rate_limit(&id.to_string())
        .await?;

    payload
        .into_request(id, &state.ctx)
        .await?
        .submit(&state.ctx)
        .await
        .map(|r| Json(r.into_response()))
}
