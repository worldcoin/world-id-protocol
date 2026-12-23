use std::time::{Duration, SystemTime, UNIX_EPOCH};

use alloy::{network::Ethereum, providers::PendingTransactionBuilder};
use tokio::time::Instant;
use world_id_primitives::api_types::{GatewayErrorCode, GatewayRequestKind, GatewayRequestState};

pub use crate::storage::request_store::{
    InflightLocks, InflightScope, RateLimitBucket, RequestRecord, inflight_key,
};
use crate::{
    batch_policy::BacklogUrgencyStats,
    config::RateLimitConfig,
    error::{GatewayErrorResponse, GatewayResult},
    metrics,
    storage::request_store::{CreateRequestOutcome, RateLimitOutcome, RequestStore, TokenBucket},
};

/// Scope used to compute queued backlog stats for a specific batcher.
#[derive(Clone, Copy, Debug)]
pub enum BacklogScope {
    /// Include all request kinds.
    All,
    /// Include only create-account requests.
    Create,
    /// Include only ops requests (insert/update/remove/recover).
    Ops,
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("Time went backwards")
        .as_secs()
}

fn now_unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("Time went backwards")
        .as_millis()
        .try_into()
        .expect("Unix time in milliseconds fits in u64")
}

/// Global request tracker instance.
///
/// Tracks all requests made to the gateway by ID for async querying.
/// Also tracks in-flight authenticator addresses to prevent duplicate requests.
/// Includes rate limiting for leaf_index-based requests and a global limit on
/// account creation.
///
/// Uses shared persistent storage so tracking works across gateway replicas.
#[derive(Clone)]
pub struct RequestTracker {
    /// Persistent request storage.
    store: RequestStore,
    /// Per-leaf rate limiting configuration, if enabled.
    rate_limit: Option<RateLimitConfig>,
    /// Global account creation rate limit, if enabled.
    create_account_rate_limit: Option<RateLimitConfig>,
    /// Safety timeout for receipt polling tasks so they don't run forever.
    receipt_timeout_secs: u64,
}

impl RequestTracker {
    /// Initializes the request tracker instance.
    ///
    /// # Panics
    /// If the connection to Redis fails.
    pub async fn new(
        redis_url: String,
        rate_limit: Option<RateLimitConfig>,
        create_account_rate_limit: Option<RateLimitConfig>,
        receipt_timeout_secs: u64,
    ) -> Self {
        Self {
            store: RequestStore::connect(&redis_url).await,
            rate_limit,
            create_account_rate_limit,
            receipt_timeout_secs,
        }
    }

    /// Records a terminal request with a specific ID without adding it to the
    /// pending set or acquiring in-flight locks.
    ///
    /// This is intended for compatibility no-op endpoints that should be
    /// visible through `/status/{request_id}` even though there is no batcher or
    /// on-chain transaction to track.
    pub async fn new_terminal_request_with_id(
        &self,
        id: String,
        kind: GatewayRequestKind,
        status: GatewayRequestState,
    ) -> Result<(), GatewayErrorResponse> {
        debug_assert!(
            matches!(
                &status,
                GatewayRequestState::Finalized { .. } | GatewayRequestState::Failed { .. }
            ),
            "new_terminal_request_with_id should only be used with terminal states"
        );

        self.store
            .create_terminal_request(&id, kind, status, now_unix_secs())
            .await
            .map_err(|error| {
                tracing::error!(%error, request_id = id, "Error creating terminal request");
                GatewayErrorResponse::internal_server_error()
            })
    }

    /// Creates a new request with a specific ID, atomically acquiring in-flight
    /// lock keys.
    ///
    /// If any in-flight key already exists, the operation is aborted and a
    /// `DuplicateRequestInFlight` error is returned. Account creation also takes
    /// a token from the global account creation bucket, when configured, and is
    /// rejected with `RateLimitExceeded` when the bucket is empty. The token is
    /// spent even if the batcher then rejects the request.
    pub async fn new_request_with_id(
        &self,
        id: String,
        kind: GatewayRequestKind,
        locks: InflightLocks,
    ) -> Result<(), GatewayErrorResponse> {
        let create_account_limit = match kind {
            GatewayRequestKind::CreateAccount => self.create_account_rate_limit.as_ref(),
            _ => None,
        };
        match self
            .store
            .create_request(
                &id,
                kind,
                &locks,
                now_unix_secs(),
                create_account_limit.map(token_bucket_now),
            )
            .await
        {
            Ok(CreateRequestOutcome::Created) => Ok(()),
            Ok(CreateRequestOutcome::DuplicateInflight(key)) => {
                tracing::info!(%key, "Duplicate in-flight request detected");
                metrics::increment_request_rejected("duplicate_inflight");
                Err(GatewayErrorResponse::bad_request(
                    GatewayErrorCode::DuplicateRequestInFlight,
                ))
            }
            Ok(CreateRequestOutcome::RateLimited) => match create_account_limit {
                Some(limit) => Err(create_account_rate_limit_error(limit)),
                None => {
                    tracing::error!(
                        request_id = id,
                        "Request rate limited without an account creation rate limit"
                    );
                    Err(GatewayErrorResponse::internal_server_error())
                }
            },
            Err(error) => {
                tracing::error!(%error, request_id = id, "Error creating request");
                Err(GatewayErrorResponse::internal_server_error())
            }
        }
    }

    /// Updates the status of multiple requests in a batch.
    pub async fn set_status_batch(&self, ids: &[String], status: GatewayRequestState) {
        for id in ids {
            if let Err(e) = self.update_stored_status(id, &status).await {
                tracing::error!("Error updating status for request {id}: {e}");
            }
        }
    }

    /// Atomically moves the still-`Queued` requests among `ids` to `Batching`
    /// and returns them; requests already in another state are skipped.
    pub async fn claim_for_batching(&self, ids: &[String]) -> GatewayResult<Vec<String>> {
        self.store.claim_queued(ids, now_unix_secs()).await
    }

    /// Refreshes the still-`Batching` requests among `ids` and returns them; requests the orphan
    /// sweeper failed meanwhile are skipped.
    pub async fn reclaim_for_batching(&self, ids: &[String]) -> GatewayResult<Vec<String>> {
        self.store.reclaim_batching(ids, now_unix_secs()).await
    }

    /// Updates the status of a single request.
    pub async fn set_status(&self, id: &str, status: GatewayRequestState) {
        self.set_status_batch(&[id.to_string()], status).await;
    }

    /// Resolves a batch of requests based on a transaction receipt outcome.
    ///
    /// If the receipt indicates success, marks all requests as `Finalized`.
    /// If the receipt indicates a revert, marks all requests as `Failed`.
    pub async fn finalize_from_receipt(
        &self,
        ids: &[String],
        receipt_succeeded: bool,
        tx_hash: &str,
    ) {
        let status = if receipt_succeeded {
            GatewayRequestState::Finalized {
                tx_hash: tx_hash.to_string(),
            }
        } else {
            GatewayRequestState::failed(
                format!("transaction reverted on-chain (tx: {tx_hash})"),
                Some(GatewayErrorCode::TransactionReverted),
            )
        };
        self.set_status_batch(ids, status).await;
    }

    /// Spawns a background task that awaits a pending transaction receipt and
    /// finalizes the associated requests based on the outcome.
    ///
    /// `batch_type` and `submitted_at` are used to record on-chain confirmation
    /// metrics (`batch.success`, `batch.failure`, `batch.latency_ms`) once the
    /// receipt is obtained.  Success and failure metrics are intentionally
    /// deferred to this point so they reflect the actual on-chain outcome
    /// rather than the RPC submission result.
    pub fn spawn_receipt_tracker(
        &self,
        ids: Vec<String>,
        builder: PendingTransactionBuilder<Ethereum>,
        tx_hash: String,
        batch_type: &'static str,
        submitted_at: Instant,
    ) {
        let tracker = self.clone();
        let timeout = Duration::from_secs(self.receipt_timeout_secs);
        tokio::spawn(async move {
            let result = tokio::time::timeout(timeout, builder.get_receipt()).await;
            match result {
                Ok(Ok(receipt)) => {
                    let confirmed = receipt.status();
                    let latency_ms = submitted_at.elapsed().as_millis() as f64;
                    metrics::record_batch_confirmed(batch_type, confirmed, latency_ms);

                    if confirmed {
                        tracing::info!(
                            tx_hash = %tx_hash,
                            batch_type,
                            latency_ms,
                            "batch transaction confirmed on-chain"
                        );
                    } else {
                        tracing::error!(
                            tx_hash = %tx_hash,
                            batch_type,
                            "batch transaction reverted on-chain"
                        );
                    }

                    tracker
                        .finalize_from_receipt(&ids, confirmed, &tx_hash)
                        .await;
                }
                Ok(Err(err)) => {
                    let latency_ms = submitted_at.elapsed().as_millis() as f64;
                    metrics::record_batch_confirmed(batch_type, false, latency_ms);

                    tracing::error!(
                        tx_hash = %tx_hash,
                        batch_type,
                        error = %err,
                        "batch transaction confirmation error"
                    );

                    tracker
                        .set_status_batch(
                            &ids,
                            GatewayRequestState::failed(
                                format!("transaction confirmation error: {err}"),
                                Some(GatewayErrorCode::ConfirmationError),
                            ),
                        )
                        .await;
                }
                Err(_) => {
                    tracing::warn!(
                        tx_hash = %tx_hash,
                        batch_type,
                        "receipt polling timed out, orphan sweeper will handle cleanup",
                    );
                }
            }
        });
    }

    /// Returns a snapshot of the current state of a request, if it exists.
    pub async fn snapshot(&self, id: &str) -> Option<RequestRecord> {
        match self.store.request(id).await {
            Ok(record) => record,
            Err(error) => {
                tracing::error!(%error, request_id = id, "Failed to get request");
                None
            }
        }
    }

    /// Atomically updates a request's status and timestamp.
    async fn update_stored_status(
        &self,
        id: &str,
        status: &GatewayRequestState,
    ) -> GatewayResult<()> {
        self.store.update_status(id, status, now_unix_secs()).await
    }

    // =========================================================================
    // Pending-set helpers (used by orphan_sweeper)
    // =========================================================================

    /// Returns all request IDs currently in the pending set.
    pub async fn get_pending_requests(&self) -> GatewayResult<Vec<String>> {
        self.store.pending_request_ids().await
    }

    /// Fetches multiple request records in a single `MGET` round-trip.
    pub async fn snapshot_batch(
        &self,
        ids: &[String],
    ) -> GatewayResult<Vec<(String, Option<RequestRecord>)>> {
        self.store.requests(ids).await
    }

    /// Computes queued-backlog urgency statistics from pending requests.
    ///
    /// The stats are based only on requests currently in `Queued` state.
    pub async fn queued_backlog_stats(&self) -> GatewayResult<BacklogUrgencyStats> {
        self.queued_backlog_stats_for_scope(BacklogScope::All).await
    }

    /// Computes queued-backlog urgency statistics from pending requests in a given scope.
    ///
    /// The stats are based only on requests currently in `Queued` state and whose
    /// [`GatewayRequestKind`] belongs to `scope`.
    pub async fn queued_backlog_stats_for_scope(
        &self,
        scope: BacklogScope,
    ) -> GatewayResult<BacklogUrgencyStats> {
        let ids = self.get_pending_requests().await?;
        if ids.is_empty() {
            return Ok(BacklogUrgencyStats::default());
        }

        let records = self.snapshot_batch(&ids).await?;
        let now = now_unix_secs();
        let mut queued_count = 0usize;
        let mut oldest_age_secs = 0u64;
        for (_, maybe_record) in records {
            let Some(record) = maybe_record else {
                continue;
            };
            if !matches_scope(record.kind, scope) {
                continue;
            }
            if matches!(record.status, GatewayRequestState::Queued) {
                let age = now.saturating_sub(record.updated_at);
                queued_count += 1;
                oldest_age_secs = oldest_age_secs.max(age);
            }
        }

        if queued_count == 0 {
            return Ok(BacklogUrgencyStats::default());
        }

        Ok(BacklogUrgencyStats {
            queued_count,
            oldest_age_secs,
        })
    }

    /// Removes a request ID from the pending set (safety-net cleanup).
    pub async fn remove_from_pending_set(&self, id: &str) {
        if let Err(error) = self.store.remove_pending_request(id).await {
            tracing::error!(%error, request_id = id, "Failed to remove request from pending set");
        }
    }

    // =========================================================================
    // Rate limiting
    // =========================================================================

    /// Checks if a request counted in `bucket` should be allowed.
    ///
    /// Returns `Ok(())` if the request is allowed.
    /// Returns `Err(GatewayErrorResponse)` with rate limit error if exceeded.
    ///
    /// If rate limiting is not configured, always returns `Ok(())`.
    pub async fn check_rate_limit(
        &self,
        bucket: RateLimitBucket,
        request_id: &str,
    ) -> Result<(), GatewayErrorResponse> {
        let Some(ref rl) = self.rate_limit else {
            return Ok(());
        };
        let (window_secs, max_requests) = (rl.window_secs, rl.max_requests);

        let result = self
            .store
            .check_rate_limit(
                bucket,
                request_id,
                now_unix_secs(),
                window_secs,
                max_requests,
            )
            .await;

        match result {
            Ok(RateLimitOutcome::Exceeded) => {
                tracing::warn!(?bucket, request_id, "Rate limit exceeded");
                metrics::increment_request_rejected("rate_limited");
                Err(GatewayErrorResponse::rate_limit_exceeded(
                    window_secs,
                    max_requests,
                ))
            }
            Ok(RateLimitOutcome::Allowed(count)) => {
                tracing::debug!(
                    ?bucket,
                    request_id,
                    count,
                    max = max_requests,
                    "Rate limit check passed"
                );
                Ok(())
            }
            Err(error) => {
                tracing::error!(%error, "Storage error during rate limit check");
                tracing::warn!("Rate limit check failed due to storage error, allowing request");
                Ok(())
            }
        }
    }

    /// Rejects account creation early when the global account creation bucket
    /// is empty, before the request is simulated.
    ///
    /// Takes no token: [`Self::new_request_with_id`] takes it once the request
    /// is validated. It may extend the bucket's expiry after the window grows.
    /// Storage errors let the request through, since that later step enforces
    /// the limit.
    pub async fn check_create_account_rate_limit(
        &self,
        request_id: &str,
    ) -> Result<(), GatewayErrorResponse> {
        let Some(limit) = &self.create_account_rate_limit else {
            return Ok(());
        };

        match self
            .store
            .create_account_bucket_has_token(token_bucket_now(limit))
            .await
        {
            Ok(true) => Ok(()),
            Ok(false) => Err(create_account_rate_limit_error(limit)),
            Err(error) => {
                tracing::warn!(
                    %error,
                    request_id,
                    "Storage error during account creation rate limit check, allowing request"
                );
                Ok(())
            }
        }
    }
}

/// The account creation token bucket for `limit`, evaluated now.
fn token_bucket_now(limit: &RateLimitConfig) -> TokenBucket {
    TokenBucket {
        capacity: limit.max_requests,
        window_ms: limit.window_ms(),
        now_ms: now_unix_millis(),
    }
}

fn create_account_rate_limit_error(limit: &RateLimitConfig) -> GatewayErrorResponse {
    metrics::increment_request_rejected("create_account_rate_limited");
    GatewayErrorResponse::create_account_rate_limit_exceeded(limit.window_secs, limit.max_requests)
}

fn matches_scope(kind: GatewayRequestKind, scope: BacklogScope) -> bool {
    match scope {
        BacklogScope::All => true,
        BacklogScope::Create => matches!(kind, GatewayRequestKind::CreateAccount),
        BacklogScope::Ops => matches!(
            kind,
            GatewayRequestKind::InsertAuthenticator
                | GatewayRequestKind::UpdateAuthenticator
                | GatewayRequestKind::RemoveAuthenticator
                | GatewayRequestKind::UpdateRecoveryAgent
                | GatewayRequestKind::CancelRecoveryAgentUpdate
                | GatewayRequestKind::ExecuteRecoveryAgentUpdate
                | GatewayRequestKind::RecoverAccount
        ),
    }
}

#[cfg(test)]
mod tests {
    use axum::{http::StatusCode, response::IntoResponse as _};

    use super::*;

    #[tokio::test]
    async fn empty_create_account_bucket_rejects_only_account_creation() {
        let (_redis, redis_url) = world_id_test_utils::redis_testcontainer()
            .await
            .expect("failed to start Redis");
        let limit = RateLimitConfig {
            window_secs: 3600,
            max_requests: 1,
        };
        let tracker = RequestTracker::new(redis_url, None, Some(limit), 60).await;

        tracker
            .new_request_with_id(
                "account-1".to_string(),
                GatewayRequestKind::CreateAccount,
                InflightLocks {
                    held: vec![inflight_key(InflightScope::Create, "0x1")],
                    blocked_by: Vec::new(),
                },
            )
            .await
            .unwrap();
        tracker
            .check_create_account_rate_limit("account-2")
            .await
            .expect_err("precheck should reject on an empty bucket");

        let response = tracker
            .new_request_with_id(
                "account-2".to_string(),
                GatewayRequestKind::CreateAccount,
                InflightLocks {
                    held: vec![inflight_key(InflightScope::Create, "0x2")],
                    blocked_by: Vec::new(),
                },
            )
            .await
            .expect_err("account creation should be rate limited")
            .into_response();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["code"], "rate_limit_exceeded");

        tracker
            .new_request_with_id(
                "insert-1".to_string(),
                GatewayRequestKind::InsertAuthenticator,
                InflightLocks {
                    held: vec![inflight_key(InflightScope::Leaf, "7")],
                    blocked_by: Vec::new(),
                },
            )
            .await
            .expect("ops requests ignore the account creation limit");
    }
}
