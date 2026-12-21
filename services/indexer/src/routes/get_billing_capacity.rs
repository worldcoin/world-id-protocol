use alloy::{
    eips::{BlockId, BlockNumberOrTag},
    providers::Provider as _,
};
use axum::{
    Json,
    extract::{Query, State},
};
use world_id_primitives::api_types::{
    IndexerBillingCapacityQuery, IndexerBillingCapacityResponse, IndexerErrorCode,
};
use world_id_registries::world_id_billing::WorldIdBilling;

use crate::{config::AppState, error::IndexerErrorResponse};

/// Billing capacity
///
/// Returns an RP's purchased capacity and registration count in one billing period, read live
/// from the WIP-107 Billing Contract's `getPeriodCapacity` at the latest block.
/// Historical starts retain their purchased capacity.
///
/// Unlike `/billing/billed-rps`, this endpoint does not depend on the event sync.
#[utoipa::path(
    get,
    path = "/billing/capacity",
    params(IndexerBillingCapacityQuery),
    responses(
        (status = 200, body = IndexerBillingCapacityResponse),
        (status = 400, description = "Unknown RP period start (`invalid_billing_period`)", body = crate::error::IndexerErrorBody),
        (status = 404, description = "Billing is disabled", body = crate::error::IndexerErrorBody),
        (status = 500, description = "Unable to read capacity", body = crate::error::IndexerErrorBody),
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
    if query.period_start == 0 {
        return Err(IndexerErrorResponse::bad_request(
            IndexerErrorCode::InvalidBillingPeriod,
            "period_start must be nonzero".to_owned(),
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
    let (chain_id, head) = tokio::try_join!(
        provider.get_chain_id(),
        provider.get_block_by_number(BlockNumberOrTag::Latest)
    )
    .map_err(|error| rpc_failed(&error, "chain_state"))?;
    let head = head
        .ok_or_else(IndexerErrorResponse::internal_server_error)?
        .header;
    let block_number = head.number;
    let contract = WorldIdBilling::new(billing.address, provider);
    let at = BlockId::hash_canonical(head.hash);
    let rp = query.rp_id.into_inner();
    let capacity = contract
        .getPeriodCapacity(rp, query.period_start)
        .block(at)
        .call()
        .await
        .map_err(|error| rpc_failed(&error, "get_period_capacity"))?;
    // A paid historical start is a valid key even after a schedule change.
    if capacity.capacity.is_zero() {
        let periods = contract
            .getBillingPeriods(rp)
            .block(at)
            .call()
            .await
            .map_err(|error| rpc_failed(&error, "get_billing_periods"))?;
        if query.period_start != periods.current.start && query.period_start != periods.next.start {
            return Err(IndexerErrorResponse::bad_request(
                IndexerErrorCode::InvalidBillingPeriod,
                "unknown period for this RP".to_owned(),
            ));
        }
    }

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
