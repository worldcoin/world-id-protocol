//! Unified batcher abstraction: generic policy-driven runner, per-batcher
//! strategies, the unbatched billing sender, and the public handle/command
//! routing layer.

mod billing;
mod create;
mod ops;

pub(crate) use billing::{BillingSender, BillingSenderHandle};
pub(crate) use create::{
    CreateBatcherHandle, CreateBatcherRunner, CreateReqEnvelope, CreateStrategy,
};
pub(crate) use ops::{OpsBatcherHandle, OpsBatcherRunner, OpsEnvelope, OpsStrategy};

use std::{
    collections::{HashSet, VecDeque},
    sync::Arc,
    time::Duration,
};

use alloy::{network::Ethereum, primitives::Bytes, providers::DynProvider, transports::RpcError};
use tokio::{
    sync::{Mutex, mpsc},
    time::Instant,
};
use uuid::Uuid;
use world_id_primitives::api_types::{CreateAccountRequest, GatewayErrorCode, GatewayRequestState};
use world_id_registries::world_id::WorldIdRegistry::WorldIdRegistryInstance;
use world_id_services_common::GasLimitExceeded;

use crate::{
    RequestTracker,
    batch_policy::{
        BacklogUrgencyStats, BaseFeeCache, BatchPolicyEngine, DecisionReason, record_policy_metrics,
    },
    config::BatchPolicyConfig,
    error::parse_contract_error,
    metrics,
    request_tracker::BacklogScope,
};

/// Unified batcher handle that routes to the appropriate batcher.
#[derive(Clone)]
pub struct BatcherHandle {
    pub create: CreateBatcherHandle,
    pub ops: OpsBatcherHandle,
    /// `None` when no Billing Contract is configured.
    pub billing: Option<BillingSenderHandle>,
}

impl BatcherHandle {
    /// Submit a command to the appropriate batcher.
    pub async fn submit(&self, cmd: Command) -> bool {
        match cmd {
            Command::CreateAccount { id, req } => {
                let envelope = CreateReqEnvelope {
                    id: id.to_string(),
                    req,
                };
                self.create.tx.send(envelope).await.is_ok()
            }
            Command::Operation {
                id,
                calldata,
                isolated,
            } => {
                let envelope = OpsEnvelope {
                    id: id.to_string(),
                    calldata,
                    isolated,
                };
                self.ops.tx.send(envelope).await.is_ok()
            }
            Command::RegisterBilling { id, calldata } => {
                let Some(billing) = &self.billing else {
                    return false;
                };
                let envelope = OpsEnvelope {
                    id: id.to_string(),
                    calldata,
                    isolated: true,
                };
                // Shed instead of waiting for room: a registration queued behind a full channel
                // would outlive the orphan sweeper's `Queued` threshold (see
                // `BILLING_SENDER_CHANNEL_CAPACITY`).
                match billing.tx.try_send(envelope) {
                    Ok(()) => true,
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        metrics::increment_request_rejected("billing_queue_full");
                        false
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => false,
                }
            }
        }
    }
}

/// Unified command type for all batcher operations.
pub enum Command {
    CreateAccount {
        id: Uuid,
        req: CreateAccountRequest,
    },
    Operation {
        id: Uuid,
        calldata: Bytes,
        /// Sent in a transaction of its own.
        isolated: bool,
    },
    /// A `WorldIDBilling.register` call, sent on its own as soon as it arrives.
    RegisterBilling {
        id: Uuid,
        calldata: Bytes,
    },
}

impl Command {
    /// Create a new account creation command.
    pub fn create_account(id: Uuid, req: CreateAccountRequest) -> Self {
        Self::CreateAccount { id, req }
    }

    /// Create a new operation command (insert/update/remove and Recovery Agent updates).
    pub fn operation(id: Uuid, calldata: Bytes) -> Self {
        Self::Operation {
            id,
            calldata,
            isolated: false,
        }
    }

    /// Create a `recoverAccount` command. It is sent in a transaction of its own, so a reverting
    /// call of another request cannot take a signed recovery down with it.
    pub fn recovery(id: Uuid, calldata: Bytes) -> Self {
        Self::Operation {
            id,
            calldata,
            isolated: true,
        }
    }

    /// Create a new billing registration command.
    pub fn register_billing(id: Uuid, calldata: Bytes) -> Self {
        Self::RegisterBilling { id, calldata }
    }
}

// ── Generic batcher core ────────────────────────────────────────────────

/// Every envelope that can be batched must expose a request id for tracker
/// status updates.
pub(crate) trait BatcherEnvelope: Send + 'static {
    fn request_id(&self) -> &str;

    /// Whether the envelope must be sent in a transaction of its own.
    fn isolated(&self) -> bool {
        false
    }
}

/// A transaction sent for a batch.
pub(crate) struct PendingBatchTx {
    // Hex formatted transaction hash
    pub formatted_tx_hash: String,
    // Handle for pending transaction tracking
    pub builder: alloy::providers::PendingTransactionBuilder<Ethereum>,
}

impl PendingBatchTx {
    pub fn new(builder: alloy::providers::PendingTransactionBuilder<Ethereum>) -> Self {
        Self {
            formatted_tx_hash: format!("0x{:x}", builder.tx_hash()),
            builder,
        }
    }
}

/// What a [`BatchSubmitStrategy::send_batch`] call did with a batch.
pub(crate) struct BatchSend<E> {
    /// Requests left out of the transaction, each failed with its own error.
    pub rejected: Vec<RejectedRequest>,
    /// Requests left out of the transaction to keep its gas limit within the maximum, to be sent
    /// in a later one.
    pub deferred: Vec<E>,
    /// The transaction carrying every request neither rejected nor deferred, or `None` when there
    /// is none.
    pub outcome: Result<Option<PendingBatchTx>, alloy::contract::Error>,
    /// Time spent simulating the batch before sending it.
    pub simulation: Duration,
}

impl<E> BatchSend<E> {
    /// A batch sent without simulation.
    pub fn unsimulated(outcome: Result<PendingBatchTx, alloy::contract::Error>) -> Self {
        Self {
            rejected: Vec::new(),
            deferred: Vec::new(),
            outcome: outcome.map(Some),
            simulation: Duration::ZERO,
        }
    }
}

/// A request left out of its batch's transaction.
pub(crate) struct RejectedRequest {
    pub id: String,
    pub error: String,
    pub code: GatewayErrorCode,
    /// Metrics label for why the request was left out.
    reason: &'static str,
}

impl RejectedRequest {
    /// Rejects a request whose simulation reverted with `error`.
    pub fn reverted(id: String, error: String) -> Self {
        let code = parse_contract_error(&error);
        Self {
            id,
            error,
            code,
            reason: "simulation_reverted",
        }
    }

    /// Rejects a request that simulation ran out of time or probes to vouch for.
    pub fn undetermined(id: String, error: String) -> Self {
        Self {
            id,
            error,
            code: GatewayErrorCode::InternalServerError,
            reason: "simulation_undetermined",
        }
    }

    /// Rejects a request that needs a higher gas limit than the maximum, even alone.
    fn gas_limit_exceeded(id: String, exceeded: GasLimitExceeded) -> Self {
        Self {
            id,
            error: format!("request rejected: {exceeded}"),
            code: GatewayErrorCode::BadRequest,
            reason: GAS_LIMIT_EXCEEDED,
        }
    }
}

/// Metrics label of requests rejected for needing a gas limit above the maximum.
const GAS_LIMIT_EXCEEDED: &str = "gas_limit_exceeded";

/// Returns `batch` if its `gas_limit` is at most `max_gas_limit`, and otherwise its longest prefix
/// that is, with that prefix's gas limit, deferring the rest.
///
/// When the first request alone is above `max_gas_limit`, it is rejected, the rest is deferred and
/// `None` is returned, so every call either keeps or rejects at least one request.
pub(crate) async fn fit_gas_limit<E: BatcherEnvelope>(
    mut batch: Vec<E>,
    gas_limit: u64,
    max_gas_limit: u64,
    limiter: &impl GasLimiter<E>,
    rejected: &mut Vec<RejectedRequest>,
    deferred: &mut Vec<E>,
) -> Result<Option<(Vec<E>, u64)>, alloy::contract::Error> {
    if gas_limit <= max_gas_limit {
        return Ok(Some((batch, gas_limit)));
    }

    // `batch[..fits]` needs `fits_gas_limit`, at most the maximum, and `batch[..over]` needs
    // `over_gas_limit`, above it.
    let (mut fits, mut fits_gas_limit) = (0, 0);
    let (mut over, mut over_gas_limit) = (batch.len(), gas_limit);
    while over - fits > 1 {
        let mid = fits + (over - fits) / 2;
        let gas_limit = limiter.gas_limit(&batch[..mid]).await?;
        if gas_limit <= max_gas_limit {
            (fits, fits_gas_limit) = (mid, gas_limit);
        } else {
            (over, over_gas_limit) = (mid, gas_limit);
        }
    }

    if fits == 0 {
        let request = batch.remove(0);
        let exceeded = GasLimitExceeded {
            gas_limit: over_gas_limit,
            max_gas_limit,
        };
        tracing::warn!(
            request_id = request.request_id(),
            gas_limit = exceeded.gas_limit,
            max_gas_limit,
            "rejecting a request that needs a gas limit above the maximum"
        );
        rejected.push(RejectedRequest::gas_limit_exceeded(
            request.request_id().to_owned(),
            exceeded,
        ));
        deferred.extend(batch);
        return Ok(None);
    }
    deferred.extend(batch.drain(fits..));
    Ok(Some((batch, fits_gas_limit)))
}

/// Computes the gas limit a batch is sent with.
pub(crate) trait GasLimiter<E> {
    fn gas_limit(
        &self,
        batch: &[E],
    ) -> impl Future<Output = Result<u64, alloy::contract::Error>> + Send;
}

/// Strategy trait that captures the only per-batcher differences:
///   - batch label / backlog scope (for metrics / policy)
///   - the actual on-chain send call
pub(crate) trait BatchSubmitStrategy<E: BatcherEnvelope>: Send + 'static {
    fn batch_type(&self) -> &'static str;
    fn backlog_scope(&self) -> BacklogScope;

    /// Sends `batch` in one transaction, first leaving out any request that would revert it or
    /// take its gas limit above the maximum.
    fn send_batch(
        &self,
        registry: &WorldIdRegistryInstance<Arc<DynProvider>>,
        batch: Vec<E>,
    ) -> impl Future<Output = BatchSend<E>> + Send;
}
struct TimedEnvelope<T> {
    enqueued_at: Instant,
    envelope: T,
}

enum PolicyLoopEvent<T> {
    Tick,
    Recv(Option<T>),
}

pub(crate) struct GenericBatcherRunner<E, S>
where
    E: BatcherEnvelope,
    S: BatchSubmitStrategy<E>,
{
    rx: mpsc::Receiver<E>,
    registry: Arc<WorldIdRegistryInstance<Arc<DynProvider>>>,
    max_batch_size: usize,
    local_queue_limit: usize,
    tracker: RequestTracker,
    batch_policy: BatchPolicyConfig,
    base_fee_cache: BaseFeeCache,
    tx_send_lock: Arc<Mutex<()>>,
    strategy: S,
}

impl<E, S> GenericBatcherRunner<E, S>
where
    E: BatcherEnvelope,
    S: BatchSubmitStrategy<E>,
{
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        registry: Arc<WorldIdRegistryInstance<Arc<DynProvider>>>,
        max_batch_size: usize,
        local_queue_limit: usize,
        rx: mpsc::Receiver<E>,
        tracker: RequestTracker,
        batch_policy: BatchPolicyConfig,
        base_fee_cache: BaseFeeCache,
        tx_send_lock: Arc<Mutex<()>>,
        strategy: S,
    ) -> Self {
        Self {
            rx,
            registry,
            max_batch_size,
            local_queue_limit: local_queue_limit.max(1),
            tracker,
            batch_policy,
            base_fee_cache,
            tx_send_lock,
            strategy,
        }
    }

    pub async fn run(mut self) {
        self.run_policy_loop().await;
    }

    async fn submit_common(&self, batch: Vec<E>) {
        let batch_type = self.strategy.batch_type();
        let mut claimed = claim_requests(&self.tracker, batch_type, batch).await;
        while let Some((batch, ids)) = claimed {
            let deferred = send_claimed(
                &self.tracker,
                &self.tx_send_lock,
                batch_type,
                ids,
                self.strategy.send_batch(&self.registry, batch),
            )
            .await;
            claimed = reclaim_deferred(&self.tracker, batch_type, deferred).await;
        }
    }

    fn handle_no_backlog(&self, queue: &mut VecDeque<TimedEnvelope<E>>) {
        let dropped = queue.len();
        tracing::warn!(
            batch_type = self.strategy.batch_type(),
            dropped,
            "redis reports no queued backlog, dropping local queue entries to resync state"
        );
        queue.clear();
    }

    async fn run_policy_loop(&mut self) {
        let mut policy_engine = BatchPolicyEngine::new(self.batch_policy.clone());
        let reeval_interval = Duration::from_millis(self.batch_policy.reeval_ms);

        let mut queue: VecDeque<TimedEnvelope<E>> = VecDeque::new();
        let mut next_eval = Instant::now() + reeval_interval;
        let mut rx_open = true;

        while rx_open || !queue.is_empty() {
            if queue.len() >= self.local_queue_limit {
                tracing::warn!(
                    batch_type = self.strategy.batch_type(),
                    queue_len = queue.len(),
                    local_queue_limit = self.local_queue_limit,
                    "{} policy queue reached local capacity, pausing intake for backpressure",
                    self.strategy.batch_type()
                );
            }

            if queue.is_empty() {
                if !rx_open {
                    break;
                }

                let maybe_first = self.rx.recv().await;
                match maybe_first {
                    Some(first) => {
                        queue.push_back(TimedEnvelope {
                            enqueued_at: Instant::now(),
                            envelope: first,
                        });
                        next_eval = Instant::now() + reeval_interval;
                    }
                    None => {
                        tracing::info!("{} batcher channel closed", self.strategy.batch_type());
                        rx_open = false;
                    }
                }
                continue;
            }

            let can_recv = rx_open && queue.len() < self.local_queue_limit;
            let event = tokio::select! {
                biased;
                _ = tokio::time::sleep_until(next_eval) => PolicyLoopEvent::Tick,
                maybe_req = self.rx.recv(), if can_recv => PolicyLoopEvent::Recv(maybe_req),
            };

            match event {
                PolicyLoopEvent::Tick => {
                    let cost_score = policy_engine.update_cost_score(self.base_fee_cache.latest());

                    let fallback_age = queue
                        .front()
                        .map(|first| Instant::now().duration_since(first.enqueued_at).as_secs())
                        .unwrap_or_default();

                    let stats = match self
                        .tracker
                        .queued_backlog_stats_for_scope(self.strategy.backlog_scope())
                        .await
                    {
                        Ok(stats) => stats,
                        Err(err) => {
                            tracing::warn!(
                                batch_type = self.strategy.batch_type(),
                                error = %err,
                                "failed to read queued backlog stats; using local fallback"
                            );
                            BacklogUrgencyStats {
                                queued_count: queue.len(),
                                oldest_age_secs: fallback_age,
                            }
                        }
                    };

                    let decision = policy_engine.evaluate(stats, self.max_batch_size, cost_score);
                    record_policy_metrics(self.strategy.batch_type(), &decision);

                    if !decision.should_send {
                        if matches!(decision.reason, DecisionReason::NoBacklog) && !queue.is_empty()
                        {
                            self.handle_no_backlog(&mut queue);
                        }
                        next_eval = Instant::now() + reeval_interval;
                        continue;
                    }

                    let take_n = decision.target_batch_size.min(queue.len()).max(1);
                    let batch = queue.drain(..take_n).map(|timed| timed.envelope);
                    for transaction in split_isolated(batch) {
                        self.submit_common(transaction).await;
                    }

                    next_eval = Instant::now() + reeval_interval;
                }
                PolicyLoopEvent::Recv(maybe_req) => match maybe_req {
                    Some(req) => {
                        queue.push_back(TimedEnvelope {
                            enqueued_at: Instant::now(),
                            envelope: req,
                        });
                    }
                    None => {
                        tracing::info!(
                            "{} batcher channel closed while policy batching",
                            self.strategy.batch_type()
                        );
                        rx_open = false;
                    }
                },
            }
        }
    }
}

/// Splits `batch` into transactions in queue order: each isolated envelope alone, and every run
/// of the others between them together.
fn split_isolated<E: BatcherEnvelope>(batch: impl IntoIterator<Item = E>) -> Vec<Vec<E>> {
    let mut transactions: Vec<Vec<E>> = Vec::new();
    for envelope in batch {
        match transactions.last_mut() {
            Some(shared)
                if !envelope.isolated() && shared.first().is_some_and(|e| !e.isolated()) =>
            {
                shared.push(envelope);
            }
            _ => transactions.push(vec![envelope]),
        }
    }
    transactions
}

// ── Shared submission path ──────────────────────────────────────────────

/// Moves `batch`'s requests from `Queued` to `Batching` and keeps only the ones that were still
/// queued.
///
/// The orphan sweeper may already have failed a request that is still in a local queue; sending
/// it would act on a request its client was told failed (and an expired billing registration
/// would revert). Returns `None` when nothing is left to send, including when Redis is
/// unreachable: the requests then stay `Queued` and the sweeper fails them.
pub(crate) async fn claim_requests<E: BatcherEnvelope>(
    tracker: &RequestTracker,
    batch_type: &'static str,
    batch: Vec<E>,
) -> Option<(Vec<E>, Vec<String>)> {
    claim(tracker, batch_type, batch, Claim::Queued).await
}

/// Claims deferred requests again before they are sent, keeping only the ones still `Batching`,
/// so a request the orphan sweeper failed while earlier transactions of its batch went out is not
/// sent.
pub(crate) async fn reclaim_deferred<E: BatcherEnvelope>(
    tracker: &RequestTracker,
    batch_type: &'static str,
    deferred: Vec<E>,
) -> Option<(Vec<E>, Vec<String>)> {
    claim(tracker, batch_type, deferred, Claim::Deferred).await
}

enum Claim {
    Queued,
    Deferred,
}

async fn claim<E: BatcherEnvelope>(
    tracker: &RequestTracker,
    batch_type: &'static str,
    batch: Vec<E>,
    from: Claim,
) -> Option<(Vec<E>, Vec<String>)> {
    if batch.is_empty() {
        return None;
    }
    let ids: Vec<String> = batch.iter().map(|e| e.request_id().to_owned()).collect();

    let claimed = match from {
        Claim::Queued => tracker.claim_for_batching(&ids).await,
        Claim::Deferred => tracker.reclaim_for_batching(&ids).await,
    };
    let claimed = match claimed {
        Ok(claimed) => claimed,
        Err(error) => {
            tracing::error!(
                %error,
                batch_type,
                batch_size = ids.len(),
                request_ids = ?ids,
                "failed to claim batch requests in Redis; dropping batch, the orphan sweeper will fail them"
            );
            metrics::record_batch_requests_skipped(batch_type, "claim_error", ids.len());
            return None;
        }
    };

    let claimed_set: HashSet<&str> = claimed.iter().map(String::as_str).collect();
    if claimed.len() < ids.len() {
        let skipped: Vec<&str> = ids
            .iter()
            .map(String::as_str)
            .filter(|id| !claimed_set.contains(id))
            .collect();
        tracing::warn!(
            batch_type,
            skipped = skipped.len(),
            request_ids = ?skipped,
            "skipping batch requests that are no longer claimable (likely failed by the orphan sweeper)"
        );
        metrics::record_batch_requests_skipped(batch_type, "not_queued", skipped.len());
    }

    if claimed.is_empty() {
        return None;
    }

    let batch = batch
        .into_iter()
        .filter(|e| claimed_set.contains(e.request_id()))
        .collect();
    Some((batch, claimed))
}

/// Runs `send` for the claimed requests `ids` under the gateway's send lock, fails the requests
/// it rejected, marks the ones it sent `Submitted` and tracks the receipt, or fails them if the
/// send fails. Returns the requests it deferred, still claimed.
///
/// Every sender shares one signer, so `tx_send_lock` keeps their nonces in order. Simulation runs
/// under the lock too, so no other batch of ours is sent between a simulation and its send.
pub(crate) async fn send_claimed<E: BatcherEnvelope>(
    tracker: &RequestTracker,
    tx_send_lock: &Mutex<()>,
    batch_type: &'static str,
    mut ids: Vec<String>,
    send: impl Future<Output = BatchSend<E>>,
) -> Vec<E> {
    let _send_guard = tx_send_lock.lock().await;
    let start = Instant::now();
    let BatchSend {
        rejected,
        deferred,
        outcome,
        simulation,
    } = send.await;
    // Only the RPC send: simulation latency is recorded on its own, and failing rejected
    // requests below is not part of either.
    let send_latency_ms = start.elapsed().saturating_sub(simulation).as_millis() as f64;
    if !simulation.is_zero() {
        metrics::record_batch_simulation_latency(batch_type, simulation.as_millis() as f64);
    }
    let deferred_ids: HashSet<&str> = deferred.iter().map(|e| e.request_id()).collect();
    ids.retain(|id| !deferred_ids.contains(id.as_str()));
    let ids = fail_rejected(tracker, batch_type, ids, rejected).await;
    if ids.is_empty() {
        return deferred;
    }

    if let Err(alloy::contract::Error::TransportError(error)) = &outcome
        && let Some(exceeded) = GasLimitExceeded::from_transport_error(error)
    {
        tracing::warn!(
            batch_type,
            request_ids = ?ids,
            gas_limit = exceeded.gas_limit,
            max_gas_limit = exceeded.max_gas_limit,
            "rejecting requests whose transaction needs a gas limit above the maximum"
        );
        metrics::record_batch_requests_skipped(batch_type, GAS_LIMIT_EXCEEDED, ids.len());
        tracker
            .set_status_batch(
                &ids,
                GatewayRequestState::failed(
                    format!("request rejected: {exceeded}"),
                    Some(GatewayErrorCode::BadRequest),
                ),
            )
            .await;
        return deferred;
    }

    match outcome {
        Ok(Some(sent)) => {
            metrics::record_batch_submitted(batch_type, ids.len());
            // The on-chain outcome (success / failure / confirmation latency) is recorded later
            // in `spawn_receipt_tracker` once the receipt is obtained.
            metrics::record_batch_send_latency(batch_type, send_latency_ms);

            tracing::info!(
                tx_hash = %sent.formatted_tx_hash,
                batch_type,
                batch_size = ids.len(),
                send_latency_ms,
                "batch transaction submitted to RPC node"
            );

            tracker
                .set_status_batch(
                    &ids,
                    GatewayRequestState::Submitted {
                        tx_hash: sent.formatted_tx_hash.clone(),
                    },
                )
                .await;

            tracker.spawn_receipt_tracker(
                ids,
                sent.builder,
                sent.formatted_tx_hash,
                batch_type,
                start,
            );
        }
        Ok(None) => {
            let error = "batch sent no transaction for requests it did not reject";
            tracing::error!(batch_type, request_ids = ?ids, "{error}");
            tracker
                .set_status_batch(
                    &ids,
                    GatewayRequestState::failed(error, Some(GatewayErrorCode::InternalServerError)),
                )
                .await;
        }
        Err(err) => {
            metrics::record_batch_submitted(batch_type, ids.len());
            metrics::record_batch_send_failed(batch_type, send_latency_ms);

            let error_str = err.to_string();
            tracing::error!(
                error = %error_str,
                batch_type,
                send_latency_ms,
                "{batch_type} batch failed to simulate or submit to RPC node"
            );
            let code = match revert_message(&err) {
                Some(message) => parse_contract_error(&message),
                None => GatewayErrorCode::InternalServerError,
            };
            tracker
                .set_status_batch(&ids, GatewayRequestState::failed(error_str, Some(code)))
                .await;
        }
    }
    deferred
}

/// Fails each rejected request with its own error and returns the claimed `ids` left to send.
async fn fail_rejected(
    tracker: &RequestTracker,
    batch_type: &'static str,
    ids: Vec<String>,
    rejected: Vec<RejectedRequest>,
) -> Vec<String> {
    if rejected.is_empty() {
        return ids;
    }
    tracing::warn!(
        batch_type,
        rejected = ?rejected.iter().map(|r| (&r.id, &r.code, &r.error)).collect::<Vec<_>>(),
        "leaving requests out of the batch transaction"
    );

    let rejected_ids: HashSet<&str> = rejected.iter().map(|r| r.id.as_str()).collect();
    let remaining = ids
        .into_iter()
        .filter(|id| !rejected_ids.contains(id.as_str()))
        .collect();
    for request in rejected {
        metrics::record_batch_requests_skipped(batch_type, request.reason, 1);
        tracker
            .set_status(
                &request.id,
                GatewayRequestState::failed(request.error, Some(request.code)),
            )
            .await;
    }
    remaining
}

/// Returns the error's message when the node reports that the call reverted, and `None` for
/// transport and other RPC failures, which say nothing about the call itself.
pub(crate) fn revert_message(error: &alloy::contract::Error) -> Option<String> {
    let alloy::contract::Error::TransportError(RpcError::ErrorResp(payload)) = error else {
        return None;
    };
    // Geth-style nodes answer a revert with code 3; others only say so in the message.
    let reverted = payload.code == 3 || payload.message.to_ascii_lowercase().contains("revert");
    reverted.then(|| error.to_string())
}

// ── Public handle & command routing ─────────────────────────────────────

#[cfg(test)]
mod tests {
    use std::sync::Mutex as StdMutex;

    use alloy::{
        primitives::Address,
        providers::{Provider as _, ProviderBuilder},
    };
    use world_id_primitives::api_types::GatewayRequestKind;

    use super::*;

    struct TestEnvelope(String);

    impl BatcherEnvelope for TestEnvelope {
        fn request_id(&self) -> &str {
            &self.0
        }

        fn isolated(&self) -> bool {
            self.0.starts_with("isolated")
        }
    }

    #[test]
    fn isolated_envelopes_get_their_own_transaction_in_queue_order() {
        let batch = ["a", "isolated-1", "isolated-2", "b", "c", "isolated-3", "d"]
            .map(|id| TestEnvelope(id.to_string()));
        let transactions: Vec<Vec<String>> = split_isolated(batch)
            .into_iter()
            .map(|tx| tx.into_iter().map(|e| e.0).collect())
            .collect();
        assert_eq!(
            transactions,
            vec![
                vec!["a"],
                vec!["isolated-1"],
                vec!["isolated-2"],
                vec!["b", "c"],
                vec!["isolated-3"],
                vec!["d"],
            ]
        );
    }

    /// Records the request IDs of every batch it is asked to send, then fails
    /// the send so no RPC is needed.
    #[derive(Clone, Default)]
    struct RecordingStrategy {
        sent: Arc<StdMutex<Vec<Vec<String>>>>,
    }

    impl BatchSubmitStrategy<TestEnvelope> for RecordingStrategy {
        fn batch_type(&self) -> &'static str {
            "test"
        }

        fn backlog_scope(&self) -> BacklogScope {
            BacklogScope::All
        }

        async fn send_batch(
            &self,
            _registry: &WorldIdRegistryInstance<Arc<DynProvider>>,
            batch: Vec<TestEnvelope>,
        ) -> BatchSend<TestEnvelope> {
            self.sent
                .lock()
                .unwrap()
                .push(batch.into_iter().map(|e| e.0).collect());
            BatchSend::unsimulated(Err(alloy::contract::Error::ContractNotDeployed))
        }
    }

    /// A request the orphan sweeper fails while it is still in the local queue
    /// is never sent, and keeps its sweeper status; the rest of its batch is sent.
    #[tokio::test]
    async fn swept_request_is_not_sent() {
        let (_redis, redis_url) = world_id_test_utils::redis_testcontainer()
            .await
            .expect("failed to start Redis");
        let tracker = RequestTracker::new(redis_url, None, None, 60).await;

        let ids = ["queued-1", "swept", "queued-2"].map(String::from);
        for id in &ids {
            tracker
                .new_request_with_id(
                    id.clone(),
                    GatewayRequestKind::InsertAuthenticator,
                    Default::default(),
                )
                .await
                .unwrap();
        }
        let swept_status = GatewayRequestState::failed(
            "request timed out in queued state due to unexpected error",
            Some(GatewayErrorCode::InternalServerError),
        );
        tracker.set_status("swept", swept_status).await;

        let provider = ProviderBuilder::new()
            .connect_http("http://127.0.0.1:1".parse().unwrap())
            .erased();
        let registry = Arc::new(WorldIdRegistryInstance::new(
            Address::ZERO,
            Arc::new(provider),
        ));
        let strategy = RecordingStrategy::default();
        let (tx, rx) = mpsc::channel(8);
        let runner = GenericBatcherRunner::new(
            registry,
            10,
            100,
            rx,
            tracker.clone(),
            BatchPolicyConfig {
                reeval_ms: 10,
                ..Default::default()
            },
            BaseFeeCache::default(),
            Arc::new(Mutex::new(())),
            strategy.clone(),
        );
        for id in &ids {
            tx.send(TestEnvelope(id.clone())).await.unwrap();
        }
        drop(tx);
        tokio::time::timeout(Duration::from_secs(10), runner.run())
            .await
            .expect("batcher did not drain its queue");

        assert_eq!(
            *strategy.sent.lock().unwrap(),
            vec![vec!["queued-1".to_string(), "queued-2".to_string()]]
        );
        let swept = tracker.snapshot("swept").await.unwrap();
        assert!(matches!(
            swept.status,
            GatewayRequestState::Failed {
                error_code: Some(GatewayErrorCode::InternalServerError),
                ..
            }
        ));
        for id in ["queued-1", "queued-2"] {
            let record = tracker.snapshot(id).await.unwrap();
            assert!(
                matches!(record.status, GatewayRequestState::Failed { .. }),
                "{id} should carry the send failure, got {:?}",
                record.status
            );
        }
    }

    /// A full billing queue rejects a registration instead of waiting for room, so none is
    /// accepted only to outlive the orphan sweeper's `Queued` threshold.
    #[tokio::test]
    async fn billing_submit_sheds_when_queue_is_full() {
        let (create_tx, _create_rx) = mpsc::channel(1);
        let (ops_tx, _ops_rx) = mpsc::channel(1);
        let (billing_tx, mut billing_rx) = mpsc::channel(1);
        let handle = BatcherHandle {
            create: CreateBatcherHandle { tx: create_tx },
            ops: OpsBatcherHandle { tx: ops_tx },
            billing: Some(BillingSenderHandle { tx: billing_tx }),
        };
        let register = || Command::register_billing(Uuid::new_v4(), Bytes::new());

        assert!(handle.submit(register()).await);
        assert!(!handle.submit(register()).await, "a full queue must shed");

        billing_rx
            .recv()
            .await
            .expect("the first registration is queued");
        assert!(
            handle.submit(register()).await,
            "room frees once the sender takes one"
        );

        drop(billing_rx);
        assert!(!handle.submit(register()).await, "a closed sender rejects");
    }

    /// Charges each request the gas named by its id's number, e.g. `"a3"` costs 3.
    struct SummedGas;

    impl GasLimiter<TestEnvelope> for SummedGas {
        async fn gas_limit(&self, batch: &[TestEnvelope]) -> Result<u64, alloy::contract::Error> {
            Ok(batch.iter().map(|e| cost(&e.0)).sum())
        }
    }

    fn cost(id: &str) -> u64 {
        id.trim_start_matches(char::is_alphabetic).parse().unwrap()
    }

    async fn fit(
        ids: &[&str],
        max_gas_limit: u64,
    ) -> (
        Option<(Vec<String>, u64)>,
        Vec<RejectedRequest>,
        Vec<String>,
    ) {
        let batch: Vec<TestEnvelope> = ids.iter().map(|id| TestEnvelope(id.to_string())).collect();
        let gas_limit = SummedGas.gas_limit(&batch).await.unwrap();
        let (mut rejected, mut deferred) = (Vec::new(), Vec::new());
        let kept = fit_gas_limit(
            batch,
            gas_limit,
            max_gas_limit,
            &SummedGas,
            &mut rejected,
            &mut deferred,
        )
        .await
        .unwrap()
        .map(|(batch, gas_limit)| (batch.into_iter().map(|e| e.0).collect(), gas_limit));
        (kept, rejected, deferred.into_iter().map(|e| e.0).collect())
    }

    #[tokio::test]
    async fn batch_within_max_gas_limit_is_kept_whole() {
        let (kept, rejected, deferred) = fit(&["a3", "b3", "c3"], 9).await;
        assert_eq!(kept, Some((vec!["a3".into(), "b3".into(), "c3".into()], 9)));
        assert!(rejected.is_empty());
        assert!(deferred.is_empty());
    }

    #[tokio::test]
    async fn batch_above_max_gas_limit_keeps_its_longest_prefix_within_it() {
        let (kept, rejected, deferred) = fit(&["a3", "b3", "c1", "d3", "e3"], 7).await;
        assert_eq!(kept, Some((vec!["a3".into(), "b3".into(), "c1".into()], 7)));
        assert!(rejected.is_empty());
        assert_eq!(deferred, ["d3", "e3"]);
    }

    #[tokio::test]
    async fn request_above_max_gas_limit_alone_is_rejected() {
        let (kept, rejected, deferred) = fit(&["a10", "b1", "c1"], 5).await;
        assert!(kept.is_none());
        let [request] = rejected.as_slice() else {
            panic!("exactly one request should be rejected");
        };
        assert_eq!(request.id, "a10");
        assert!(matches!(request.code, GatewayErrorCode::BadRequest));
        assert_eq!(request.reason, GAS_LIMIT_EXCEEDED);
        assert!(
            request.error.contains("gas limit of 10"),
            "{}",
            request.error
        );
        assert_eq!(deferred, ["b1", "c1"]);
    }

    /// A deferred request the orphan sweeper failed while earlier transactions of its batch went
    /// out is not claimed again, and keeps its sweeper status.
    #[tokio::test]
    async fn swept_deferred_request_is_not_reclaimed() {
        let (_redis, redis_url) = world_id_test_utils::redis_testcontainer()
            .await
            .expect("failed to start Redis");
        let tracker = RequestTracker::new(redis_url, None, None, 60).await;
        let ids = ["deferred", "swept"].map(String::from);
        for id in &ids {
            tracker
                .new_request_with_id(
                    id.clone(),
                    GatewayRequestKind::InsertAuthenticator,
                    Default::default(),
                )
                .await
                .unwrap();
        }
        let batch = ids.clone().map(TestEnvelope);
        let (batch, _) = claim_requests(&tracker, "test", batch.into())
            .await
            .unwrap();
        tracker
            .set_status(
                "swept",
                GatewayRequestState::failed(
                    "request timed out in queued state due to unexpected error",
                    Some(GatewayErrorCode::InternalServerError),
                ),
            )
            .await;

        let (reclaimed, reclaimed_ids) = reclaim_deferred(&tracker, "test", batch).await.unwrap();

        assert_eq!(reclaimed_ids, ["deferred"]);
        assert_eq!(reclaimed.len(), 1);
        assert!(matches!(
            tracker.snapshot("swept").await.unwrap().status,
            GatewayRequestState::Failed { .. }
        ));
    }

    /// A transaction the provider refuses to fill for its gas limit fails its requests as
    /// rejected for it.
    #[tokio::test]
    async fn transaction_above_max_gas_limit_fails_as_rejected() {
        let (_redis, redis_url) = world_id_test_utils::redis_testcontainer()
            .await
            .expect("failed to start Redis");
        let tracker = RequestTracker::new(redis_url, None, None, 60).await;
        tracker
            .new_request_with_id(
                "billing".to_string(),
                GatewayRequestKind::InsertAuthenticator,
                Default::default(),
            )
            .await
            .unwrap();
        let exceeded = GasLimitExceeded {
            gas_limit: 600_000,
            max_gas_limit: 500_000,
        };
        let send = BatchSend::<TestEnvelope>::unsimulated(Err(
            alloy::contract::Error::TransportError(RpcError::local_usage(exceeded)),
        ));

        let deferred = send_claimed(
            &tracker,
            &Mutex::new(()),
            "billing",
            vec!["billing".to_string()],
            async { send },
        )
        .await;

        assert!(deferred.is_empty());
        let status = tracker.snapshot("billing").await.unwrap().status;
        assert!(
            matches!(
                &status,
                GatewayRequestState::Failed {
                    error,
                    error_code: Some(GatewayErrorCode::BadRequest),
                } if error.contains("above the maximum of 500000")
            ),
            "{status:?}"
        );
    }
}
