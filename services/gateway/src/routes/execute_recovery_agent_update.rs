//! Execute recovery agent update handler.

use crate::{
    RegistryVersion, error::GatewayErrorResponse, request::IntoRequestWithRateLimit,
    routes::middleware::RequestId, types::AppState,
};
use axum::{Extension, Json, extract::State};
use tracing::instrument;
use world_id_primitives::api_types::{
    ExecuteRecoveryAgentUpdateRequest, GatewayRequestId, GatewayRequestKind, GatewayRequestState,
    GatewayStatusResponse,
};

/// POST /execute-recovery-agent-update
///
/// Legacy URL. Pre-V2: executes a pending recovery agent update (permissionless;
/// the contract enforces the 14-day cooldown). Post-V2: no-op — WIP-102 applies
/// updates immediately, nothing to execute.
///
/// TODO(WIP-102): remove this handler and its route once all clients have
/// stopped calling it (no V2 replacement — the operation no longer exists).
#[instrument(name = "execute_recovery_agent_update", skip(state, payload), fields(request_id = %id))]
pub(crate) async fn execute_recovery_agent_update(
    State(state): State<AppState>,
    Extension(RequestId(id)): Extension<RequestId>,
    Json(payload): Json<ExecuteRecoveryAgentUpdateRequest>,
) -> Result<Json<GatewayStatusResponse>, GatewayErrorResponse> {
    match state.ctx.registry_version {
        RegistryVersion::V1 => payload
            .into_request_with_rate_limit(id, &state.ctx)
            .await?
            .submit(&state.ctx)
            .await
            .map(|r| Json(r.into_response())),
        RegistryVersion::V2 | RegistryVersion::V3 => {
            // WIP-102 removes the explicit execute step. Record the terminal
            // no-op result so clients polling `/status/{request_id}` do not get
            // a 404 even though no transaction was needed.
            let _ = payload;
            let kind = GatewayRequestKind::ExecuteRecoveryAgentUpdate;
            let status = GatewayRequestState::Finalized {
                tx_hash: String::new(),
            };

            state
                .ctx
                .tracker
                .new_terminal_request_with_id(id.to_string(), kind, status.clone())
                .await?;

            Ok(Json(GatewayStatusResponse {
                request_id: GatewayRequestId::new(id.to_string()),
                kind,
                status,
            }))
        }
    }
}
