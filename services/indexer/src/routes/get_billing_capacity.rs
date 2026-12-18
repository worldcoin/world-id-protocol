use alloy::providers::Provider as _;
use axum::{
    Json,
    extract::{Query, State},
};
use world_id_primitives::{
    api_types::{IndexerBillingCapacityQuery, IndexerBillingCapacityResponse, IndexerErrorCode},
    billing::is_canonical_period_start,
};
use world_id_registries::world_id_billing::WorldIdBilling;

use crate::{config::AppState, error::IndexerErrorResponse};

/// Billing capacity
///
/// Returns an RP's purchased capacity and registration count in one billing period, read live
/// from the WIP-107 Billing Contract's `getPeriodCapacity` at the latest block. Authenticators read
/// it to choose the period they register in, since one RP request authorizes a single billing
/// query (WIP-107 §4.6).
///
/// Unlike `/billing/billed-rps`, this endpoint does not depend on the event sync.
#[utoipa::path(
    get,
    path = "/billing/capacity",
    params(IndexerBillingCapacityQuery),
    responses(
        (status = 200, body = IndexerBillingCapacityResponse),
        (status = 400, description = "`period_start` is not 00:00:00 AoE on a month's first day (`invalid_billing_period`)", body = crate::error::IndexerErrorBody),
        (status = 404, description = "This indexer does not index a Billing Contract", body = crate::error::IndexerErrorBody),
    ),
    tag = "indexer"
)]
pub(crate) async fn handler(
    State(state): State<AppState>,
    Query(query): Query<IndexerBillingCapacityQuery>,
) -> Result<Json<IndexerBillingCapacityResponse>, IndexerErrorResponse> {
    let Some(billing) = state.billing else {
        return Err(IndexerErrorResponse::not_found());
    };
    if !is_canonical_period_start(query.period_start) {
        return Err(IndexerErrorResponse::bad_request(
            IndexerErrorCode::InvalidBillingPeriod,
            format!(
                "{} is not 00:00:00 AoE on a month's first day",
                query.period_start
            ),
        ));
    }

    let provider = state.registry.provider();
    let rpc_failed = |error: &dyn std::fmt::Display, step: &str| {
        tracing::error!(
            %error,
            billing_contract = %billing.address,
            rp_id = %query.rp_id,
            period_start = query.period_start,
            step,
            "failed to read the billing capacity"
        );
        IndexerErrorResponse::internal_server_error()
    };
    let (chain_id, block_number) =
        tokio::try_join!(provider.get_chain_id(), provider.get_block_number())
            .map_err(|error| rpc_failed(&error, "chain_state"))?;
    let capacity = WorldIdBilling::new(billing.address, provider)
        .getPeriodCapacity(query.rp_id.into_inner(), query.period_start)
        .block(block_number.into())
        .call()
        .await
        .map_err(|error| rpc_failed(&error, "get_period_capacity"))?;

    let count = |value: alloy::primitives::U256, field: &str| {
        u64::try_from(value).map_err(|error| rpc_failed(&error, field))
    };
    Ok(Json(IndexerBillingCapacityResponse {
        chain_id,
        billing_contract: billing.address,
        block_number,
        rp_id: query.rp_id,
        period_start: query.period_start,
        capacity: count(capacity.capacity, "capacity")?,
        registered_count: count(capacity.registeredCount, "registered_count")?,
    }))
}
