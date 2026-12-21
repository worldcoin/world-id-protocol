use crate::{config::AppState, error::IndexerErrorResponse};
use alloy::{
    eips::{BlockId, BlockNumberOrTag},
    providers::Provider as _,
};
use axum::{
    Json,
    extract::{Query, State},
};
use world_id_primitives::{
    api_types::{
        BillingAnniversary, BillingSchedule, IndexerBillingPeriodsQuery,
        IndexerBillingPeriodsResponse,
    },
    billing::BillingPeriod,
};
use world_id_registries::world_id_billing::WorldIdBilling;

/// Reads the manager's schedule at a single block. An unset anniversary returns a null schedule.
#[utoipa::path(
    get,
    path = "/billing/periods",
    params(IndexerBillingPeriodsQuery),
    responses(
        (status = 200, body = IndexerBillingPeriodsResponse),
        (status = 404, description = "Billing is disabled", body = crate::error::IndexerErrorBody),
        (status = 500, description = "Unable to read the schedule", body = crate::error::IndexerErrorBody),
    ),
    tag = "indexer"
)]
pub(crate) async fn handler(
    State(state): State<AppState>,
    Query(query): Query<IndexerBillingPeriodsQuery>,
) -> Result<Json<IndexerBillingPeriodsResponse>, IndexerErrorResponse> {
    let billing = state.billing.ok_or_else(IndexerErrorResponse::not_found)?;
    let provider = state.registry.provider();
    let failed = |error: &dyn std::fmt::Display| {
        tracing::error!(%error, rp_id = %query.rp_id, "failed to read the billing schedule");
        IndexerErrorResponse::internal_server_error()
    };
    let (chain_id, head) = tokio::try_join!(
        provider.get_chain_id(),
        provider.get_block_by_number(BlockNumberOrTag::Latest)
    )
    .map_err(|error| failed(&error))?;
    let head = head.ok_or_else(|| failed(&"missing head"))?.header;
    let value = WorldIdBilling::new(billing.address, provider)
        .getBillingPeriods(query.rp_id.into_inner())
        .block(BlockId::hash_canonical(head.hash))
        .call()
        .await
        .map_err(|error| failed(&error))?;
    let schedule = (value.active.day != 0).then_some(BillingSchedule {
        active: BillingAnniversary {
            day: value.active.day,
            seconds_utc: value.active.secondsUTC,
        },
        pending: (value.pending.day != 0).then_some(BillingAnniversary {
            day: value.pending.day,
            seconds_utc: value.pending.secondsUTC,
        }),
        current: BillingPeriod {
            start: value.current.start,
            end: value.current.end,
        },
        next: BillingPeriod {
            start: value.next.start,
            end: value.next.end,
        },
    });
    Ok(Json(IndexerBillingPeriodsResponse {
        chain_id,
        billing_contract: billing.address,
        block_number: head.number,
        block_timestamp: head.timestamp,
        rp_id: query.rp_id,
        schedule,
    }))
}
