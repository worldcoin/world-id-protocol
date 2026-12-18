use std::{collections::HashSet, time::Duration};

use redis::{AsyncTypedCommands, Client, aio::ConnectionManager};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use world_id_primitives::api_types::{GatewayRequestKind, GatewayRequestState};

use crate::error::GatewayResult;

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RequestRecord {
    pub kind: GatewayRequestKind,
    pub status: GatewayRequestState,
    pub updated_at: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inflight_keys: Vec<String>,
}

const REQUESTS_TTL: Duration = Duration::from_secs(86_400);
const INFLIGHT_TTL: Duration = Duration::from_secs(300);
const PENDING_SET_KEY: &str = "gateway:pending_requests";

/// Redis in-flight locks of one request, as full keys built with [`inflight_key`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct InflightLocks {
    /// Locks the request takes and holds until it reaches a terminal state.
    pub held: Vec<String>,
    /// Locks that must be free for the request to be accepted, without being taken.
    pub blocked_by: Vec<String>,
}

/// Sliding-window rate-limit bucket of one leaf.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitBucket {
    /// Authenticator management and Recovery Agent updates, counted before validation.
    Leaf(u64),
    /// `recoverAccount`, counted only after validation so unsigned requests cannot exhaust it.
    Recovery(u64),
}

/// Scope of an in-flight lock key.
#[derive(Debug, Clone, Copy)]
pub enum InflightScope {
    /// An authenticator address, held by account creation and by every request adding an
    /// authenticator, so no two in-flight requests claim one address.
    Create,
    /// A billing nullifier.
    Billing,
    /// A leaf index, held by authenticator management and, before V3, by recovery.
    Leaf,
    /// A leaf index, held by recovery on V3 registries.
    Recovery,
}

/// Returns the Redis key for an in-flight lock.
pub fn inflight_key(scope: InflightScope, raw: &str) -> String {
    let tag = match scope {
        InflightScope::Create => "create",
        InflightScope::Billing => "billing",
        InflightScope::Leaf => "leaf",
        InflightScope::Recovery => "recovery",
    };
    format!("gateway:inflight:{tag}:{raw}")
}

/// Result of atomically creating a tracked request and acquiring its locks.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum CreateRequestOutcome {
    /// The request record, pending-set entry, and in-flight locks were created.
    Created,
    /// An in-flight lock already existed, so nothing was created.
    DuplicateInflight(String),
}

/// Result of checking and recording a request against a rate-limit window.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum RateLimitOutcome {
    /// The request was recorded; the value is the current count in the window.
    Allowed(u64),
    /// The request was not recorded because the configured limit was reached.
    Exceeded,
}

/// Persistent storage for gateway request tracking.
///
/// This module owns the Redis schema, commands, scripts, TTLs, and JSON
/// serialization. Callers operate on request-tracking concepts only.
#[derive(Clone)]
pub(crate) struct RequestStore {
    manager: ConnectionManager,
}

impl RequestStore {
    /// Connects to Redis and creates a cloneable connection manager.
    ///
    /// # Panics
    ///
    /// Panics if `redis_url` is invalid or the initial connection cannot be
    /// established.
    pub(crate) async fn connect(redis_url: &str) -> Self {
        let client = Client::open(redis_url).expect("Unable to connect to Redis");
        let manager = ConnectionManager::new(client)
            .await
            .expect("Unable to create Redis connection manager");

        tracing::info!("Connection to Redis established");
        Self { manager }
    }

    /// Stores a terminal request record without adding pending or in-flight entries.
    ///
    /// The record expires after [`REQUESTS_TTL`]. If `id` already exists, the
    /// existing record is preserved.
    pub(crate) async fn create_terminal_request(
        &self,
        id: &str,
        kind: GatewayRequestKind,
        status: GatewayRequestState,
        updated_at: u64,
    ) -> GatewayResult<()> {
        let record = RequestRecord {
            kind,
            status,
            updated_at,
            inflight_keys: Vec::new(),
        };
        let json = serde_json::to_string(&record)?;
        let mut manager = self.manager.clone();

        let _: () = redis::cmd("SET")
            .arg(Self::request_key(id))
            .arg(json)
            .arg("NX")
            .arg("EX")
            .arg(REQUESTS_TTL.as_secs())
            .query_async(&mut manager)
            .await?;
        Ok(())
    }

    /// Atomically creates a queued request, pending entry, and in-flight locks.
    ///
    /// Returns [`CreateRequestOutcome::DuplicateInflight`] without changing
    /// storage when any held or blocking lock already exists. Each lock stores the
    /// owning request ID. The request record uses [`REQUESTS_TTL`], while lock
    /// entries use [`INFLIGHT_TTL`].
    pub(crate) async fn create_request(
        &self,
        id: &str,
        kind: GatewayRequestKind,
        locks: &InflightLocks,
        updated_at: u64,
    ) -> GatewayResult<CreateRequestOutcome> {
        let redis_inflight_keys = locks.held.clone();

        // TODO: Consider using HSET to set fields of this struct individually
        let record = RequestRecord {
            kind,
            status: GatewayRequestState::Queued,
            updated_at,
            inflight_keys: redis_inflight_keys.clone(),
        };
        let json = serde_json::to_string(&record)?;
        let mut manager = self.manager.clone();

        let script = redis::Script::new(
            r#"
            local request_key = KEYS[1]
            local pending_set_key = KEYS[2]
            local payload = ARGV[1]
            local requests_ttl = tonumber(ARGV[2])
            local request_id = ARGV[3]
            local inflight_ttl = tonumber(ARGV[4])
            local held_count = tonumber(ARGV[5])

            local inflight_keys = {}
            for i = 3, 2 + held_count do
                table.insert(inflight_keys, KEYS[i])
            end

            for i = 3, #KEYS do
                if redis.call('EXISTS', KEYS[i]) == 1 then
                    return KEYS[i]
                end
            end

            for _, inflight_key in ipairs(inflight_keys) do
                redis.call('SET', inflight_key, request_id, 'EX', inflight_ttl)
            end

            local ok = redis.call('SET', request_key, payload, 'NX', 'EX', requests_ttl)
            if not ok then
                for _, inflight_key in ipairs(inflight_keys) do
                    if redis.call('GET', inflight_key) == request_id then
                        redis.call('DEL', inflight_key)
                    end
                end
                return redis.error_reply('request already exists')
            end

            redis.call('SADD', pending_set_key, request_id)
            return nil
            "#,
        );
        let mut invocation = script.prepare_invoke();
        invocation.key(Self::request_key(id));
        invocation.key(PENDING_SET_KEY);
        for key in locks.held.iter().chain(&locks.blocked_by) {
            invocation.key(key);
        }
        invocation.arg(json);
        invocation.arg(REQUESTS_TTL.as_secs());
        invocation.arg(id);
        invocation.arg(INFLIGHT_TTL.as_secs());
        invocation.arg(locks.held.len());

        let duplicate: Option<String> = invocation.invoke_async(&mut manager).await?;
        Ok(match duplicate {
            Some(key) => CreateRequestOutcome::DuplicateInflight(key),
            None => CreateRequestOutcome::Created,
        })
    }

    /// Loads and deserializes one request record by ID.
    ///
    /// Returns `Ok(None)` when the record does not exist.
    pub(crate) async fn request(&self, id: &str) -> GatewayResult<Option<RequestRecord>> {
        let mut manager = self.manager.clone();
        let json: Option<String> = manager.get(Self::request_key(id)).await?;
        json.map(|json| serde_json::from_str(&json).map_err(Into::into))
            .transpose()
    }

    /// Atomically updates a request's status and timestamp while preserving its TTL.
    ///
    /// Terminal statuses also remove the request from the pending set and delete
    /// its in-flight locks. Returns an error when the request does not exist.
    pub(crate) async fn update_status(
        &self,
        id: &str,
        status: &GatewayRequestState,
        updated_at: u64,
    ) -> GatewayResult<()> {
        let status_json = serde_json::to_string(status)?;
        let mut manager = self.manager.clone();

        let _: () = redis::Script::new(
            r#"
            local request_key = KEYS[1]
            local pending_set_key = KEYS[2]

            local status = ARGV[1]
            local updated_at = tonumber(ARGV[2])
            local request_id = ARGV[3]

            local record = redis.call('GET', request_key)
            if not record then
                return redis.error_reply('attempted to update inexistent request')
            end

            local decoded = cjson.decode(record)
            decoded.status = cjson.decode(status)
            decoded.updated_at = updated_at
            local updated = cjson.encode(decoded)

            redis.call('SET', request_key, updated, 'KEEPTTL')

            local state = decoded.status.state
            if state == 'finalized' or state == 'failed' then
                redis.call('SREM', pending_set_key, request_id)
                local inflight = decoded.inflight_keys
                if inflight then
                    for _, k in ipairs(inflight) do
                        local owner = redis.call('GET', k)
                        -- Gateway versions predating lock ownership stored literal 1.
                        if owner == request_id or owner == '1' then
                            redis.call('DEL', k)
                        end
                    end
                end
            end

            return redis.status_reply('OK')
            "#,
        )
        .key(Self::request_key(id))
        .key(PENDING_SET_KEY)
        .arg(status_json)
        .arg(updated_at)
        .arg(id)
        .invoke_async(&mut manager)
        .await?;
        Ok(())
    }

    /// Atomically moves every `Queued` request in `ids` to `Batching` and
    /// returns the IDs it moved, in input order.
    ///
    /// Requests in any other state (for example `Failed` by the orphan
    /// sweeper) or without a record are left untouched and not returned, so a
    /// batcher never sends a request whose outcome was already reported.
    pub(crate) async fn claim_queued(
        &self,
        ids: &[String],
        updated_at: u64,
    ) -> GatewayResult<Vec<String>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }

        let script = redis::Script::new(
            r#"
            local updated_at = tonumber(ARGV[1])
            local claimed = {}
            for i, request_key in ipairs(KEYS) do
                local record = redis.call('GET', request_key)
                if record then
                    local decoded = cjson.decode(record)
                    if decoded.status.state == 'queued' then
                        decoded.status = { state = 'batching' }
                        decoded.updated_at = updated_at
                        redis.call('SET', request_key, cjson.encode(decoded), 'KEEPTTL')
                        table.insert(claimed, ARGV[i + 1])
                    end
                end
            end
            return claimed
            "#,
        );
        let mut invocation = script.prepare_invoke();
        for id in ids {
            invocation.key(Self::request_key(id));
        }
        invocation.arg(updated_at);
        for id in ids {
            invocation.arg(id);
        }

        let mut manager = self.manager.clone();
        Ok(invocation.invoke_async(&mut manager).await?)
    }

    /// Returns every request ID in the pending set.
    ///
    /// The returned order is unspecified.
    pub(crate) async fn pending_request_ids(&self) -> GatewayResult<Vec<String>> {
        let mut manager = self.manager.clone();
        let ids: HashSet<String> = manager.smembers(PENDING_SET_KEY).await?;
        Ok(ids.into_iter().collect())
    }

    /// Loads multiple request records in one Redis round trip.
    ///
    /// Results preserve the order of `ids`. Missing or malformed records are
    /// represented as `None`; malformed records are also logged.
    pub(crate) async fn requests(
        &self,
        ids: &[String],
    ) -> GatewayResult<Vec<(String, Option<RequestRecord>)>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }

        let keys: Vec<String> = ids.iter().map(|id| Self::request_key(id)).collect();
        let mut manager = self.manager.clone();
        let values: Vec<Option<String>> = manager.mget(keys).await?;

        Ok(ids
            .iter()
            .zip(values)
            .map(|(id, json)| {
                let record = json.and_then(|json| {
                    serde_json::from_str(&json)
                        .map_err(|error| {
                            tracing::error!(request_id = id, %error, "Failed to deserialize request from Redis");
                        })
                        .ok()
                });
                (id.clone(), record)
            })
            .collect())
    }

    /// Removes a request ID from the pending set.
    ///
    /// Succeeds when the ID was not present, making cleanup idempotent.
    pub(crate) async fn remove_pending_request(&self, id: &str) -> GatewayResult<()> {
        let mut manager = self.manager.clone();
        let _: usize = manager.srem(PENDING_SET_KEY, id).await?;
        Ok(())
    }

    /// Atomically checks and records a request in a leaf's sliding time window.
    ///
    /// Entries at or before `now - window_secs` are removed before counting.
    /// Allowed requests are inserted with `request_id` as the sorted-set member;
    /// rejected requests do not modify the current window after stale cleanup.
    pub(crate) async fn check_rate_limit(
        &self,
        bucket: RateLimitBucket,
        request_id: &str,
        now: u64,
        window_secs: u64,
        max_requests: u64,
    ) -> GatewayResult<RateLimitOutcome> {
        let mut manager = self.manager.clone();
        let count: i64 = redis::Script::new(
            r#"
            local key = KEYS[1]
            local now = tonumber(ARGV[1])
            local window = tonumber(ARGV[2])
            local limit = tonumber(ARGV[3])
            local request_id = ARGV[4]

            local min_timestamp = now - window
            redis.call('ZREMRANGEBYSCORE', key, '-inf', min_timestamp)
            local current = redis.call('ZCARD', key)

            if current < limit then
                redis.call('ZADD', key, now, request_id)
                redis.call('EXPIRE', key, window)
                return current + 1
            else
                return -1
            end
            "#,
        )
        .key(Self::rate_limit_key(bucket))
        .arg(now)
        .arg(window_secs)
        .arg(max_requests)
        .arg(request_id)
        .invoke_async(&mut manager)
        .await?;

        Ok(if count == -1 {
            RateLimitOutcome::Exceeded
        } else {
            RateLimitOutcome::Allowed(count as u64)
        })
    }

    /// Returns the Redis key containing one serialized request record.
    fn request_key(id: &str) -> String {
        format!("gateway:request:{id}")
    }

    /// Returns the Redis sorted-set key for one leaf's rate-limit window.
    fn rate_limit_key(bucket: RateLimitBucket) -> String {
        match bucket {
            RateLimitBucket::Leaf(leaf_index) => format!("gateway:ratelimit:leaf:{leaf_index}"),
            RateLimitBucket::Recovery(leaf_index) => {
                format!("gateway:ratelimit:recovery:{leaf_index}")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use redis::AsyncTypedCommands;
    use testcontainers_modules::{
        redis::{REDIS_PORT, Redis},
        testcontainers::{ContainerAsync, ImageExt as _, runners::AsyncRunner as _},
    };
    use world_id_primitives::api_types::GatewayErrorCode;

    use super::*;

    fn held(scope: InflightScope, raw: &str) -> InflightLocks {
        InflightLocks {
            held: vec![inflight_key(scope, raw)],
            blocked_by: Vec::new(),
        }
    }

    async fn store() -> (RequestStore, ContainerAsync<Redis>) {
        let container = Redis::default()
            .with_tag("latest")
            .start()
            .await
            .expect("failed to start Redis container");
        let host = container
            .get_host()
            .await
            .expect("failed to get Redis host");
        let port = container
            .get_host_port_ipv4(REDIS_PORT)
            .await
            .expect("failed to get Redis port");
        let store = RequestStore::connect(&format!("redis://{host}:{port}")).await;
        (store, container)
    }

    #[test]
    fn request_record_serializes_to_expected_json() {
        let record = RequestRecord {
            kind: GatewayRequestKind::CreateAccount,
            status: GatewayRequestState::Queued,
            updated_at: 42,
            inflight_keys: vec!["gateway:inflight:create:0x1234".to_string()],
        };

        assert_eq!(
            serde_json::to_string_pretty(&record).unwrap(),
            indoc::indoc! {r#"
                {
                  "kind": "create_account",
                  "status": {
                    "state": "queued"
                  },
                  "updated_at": 42,
                  "inflight_keys": [
                    "gateway:inflight:create:0x1234"
                  ]
                }
            "#}
            .trim()
        );
    }

    #[tokio::test]
    async fn request_lifecycle_is_atomic() {
        let (store, _redis) = store().await;
        let lock = held(InflightScope::Create, "0x1234");

        assert_eq!(
            store
                .create_request("request-1", GatewayRequestKind::CreateAccount, &lock, 10,)
                .await
                .unwrap(),
            CreateRequestOutcome::Created
        );
        assert_eq!(
            store.pending_request_ids().await.unwrap(),
            ["request-1".to_string()]
        );

        let record = store.request("request-1").await.unwrap().unwrap();
        assert!(matches!(record.status, GatewayRequestState::Queued));
        assert_eq!(record.updated_at, 10);
        assert_eq!(record.inflight_keys, ["gateway:inflight:create:0x1234"]);

        store
            .update_status("request-1", &GatewayRequestState::Batching, 20)
            .await
            .unwrap();
        assert_eq!(
            store.pending_request_ids().await.unwrap(),
            ["request-1".to_string()]
        );

        store
            .update_status(
                "request-1",
                &GatewayRequestState::Finalized {
                    tx_hash: "0xabc".to_string(),
                },
                30,
            )
            .await
            .unwrap();
        assert!(store.pending_request_ids().await.unwrap().is_empty());

        let mut manager = store.manager.clone();
        let lock_exists: bool = manager
            .exists("gateway:inflight:create:0x1234")
            .await
            .unwrap();
        assert!(!lock_exists);
    }

    #[tokio::test]
    async fn duplicate_lock_does_not_partially_create_request() {
        let (store, _redis) = store().await;
        let shared_lock = held(InflightScope::Leaf, "7");

        store
            .create_request(
                "request-1",
                GatewayRequestKind::UpdateAuthenticator,
                &shared_lock,
                10,
            )
            .await
            .unwrap();
        let outcome = store
            .create_request(
                "request-2",
                GatewayRequestKind::RemoveAuthenticator,
                &shared_lock,
                11,
            )
            .await
            .unwrap();

        assert_eq!(
            outcome,
            CreateRequestOutcome::DuplicateInflight("gateway:inflight:leaf:7".to_string())
        );
        assert!(store.request("request-2").await.unwrap().is_none());
        assert_eq!(
            store.pending_request_ids().await.unwrap(),
            ["request-1".to_string()]
        );
    }

    #[tokio::test]
    async fn blocking_lock_rejects_request_without_taking_it() {
        let (store, _redis) = store().await;
        let recovery_lock = inflight_key(InflightScope::Recovery, "7");
        store
            .create_request(
                "recovery",
                GatewayRequestKind::RecoverAccount,
                &held(InflightScope::Recovery, "7"),
                10,
            )
            .await
            .unwrap();

        let management = InflightLocks {
            held: vec![inflight_key(InflightScope::Leaf, "7")],
            blocked_by: vec![recovery_lock.clone()],
        };
        let outcome = store
            .create_request(
                "management",
                GatewayRequestKind::InsertAuthenticator,
                &management,
                11,
            )
            .await
            .unwrap();
        assert_eq!(
            outcome,
            CreateRequestOutcome::DuplicateInflight(recovery_lock)
        );
        assert!(store.request("management").await.unwrap().is_none());
        let mut manager = store.manager.clone();
        let leaf_lock_exists: bool = manager.exists(&management.held[0]).await.unwrap();
        assert!(!leaf_lock_exists);

        // A blocking lock is only checked, so it never blocks the request that holds it.
        store
            .update_status(
                "recovery",
                &GatewayRequestState::Finalized {
                    tx_hash: "0xabc".to_string(),
                },
                12,
            )
            .await
            .unwrap();
        assert_eq!(
            store
                .create_request(
                    "management",
                    GatewayRequestKind::InsertAuthenticator,
                    &management,
                    13,
                )
                .await
                .unwrap(),
            CreateRequestOutcome::Created
        );
        let record = store.request("management").await.unwrap().unwrap();
        assert_eq!(record.inflight_keys, management.held);
    }

    /// While `REGISTRY_VERSION` rolls out, a pre-V3 recovery holds the leaf and recovery locks and
    /// a V3 recovery the recovery lock, so neither version accepts a recovery the other has in
    /// flight.
    #[tokio::test]
    async fn recoveries_exclude_each_other_across_registry_versions() {
        let (store, _redis) = store().await;
        let recovery_lock = inflight_key(InflightScope::Recovery, "7");
        let pre_v3 = InflightLocks {
            held: vec![
                inflight_key(InflightScope::Leaf, "7"),
                recovery_lock.clone(),
            ],
            blocked_by: Vec::new(),
        };
        let v3 = held(InflightScope::Recovery, "7");

        for (round, (first, second)) in [(&pre_v3, &v3), (&v3, &pre_v3)].into_iter().enumerate() {
            let first_id = format!("first-{round}");
            let second_id = format!("second-{round}");
            let kind = GatewayRequestKind::RecoverAccount;
            assert_eq!(
                store
                    .create_request(&first_id, kind, first, 10)
                    .await
                    .unwrap(),
                CreateRequestOutcome::Created
            );
            assert_eq!(
                store
                    .create_request(&second_id, kind, second, 11)
                    .await
                    .unwrap(),
                CreateRequestOutcome::DuplicateInflight(recovery_lock.clone())
            );

            store
                .update_status(
                    &first_id,
                    &GatewayRequestState::Finalized {
                        tx_hash: "0xabc".to_string(),
                    },
                    12,
                )
                .await
                .unwrap();
            let mut manager = store.manager.clone();
            for lock in &first.held {
                let exists: bool = manager.exists(lock).await.unwrap();
                assert!(!exists, "{lock} should be released");
            }
        }
    }

    /// An account creation and an operation adding an authenticator share one lock per address,
    /// whichever comes first, and a terminal status releases every lock its request holds.
    #[tokio::test]
    async fn authenticator_address_lock_is_shared_with_account_creation() {
        let (store, _redis) = store().await;
        let mut manager = store.manager.clone();
        let address_lock = inflight_key(
            InflightScope::Create,
            "0x00000000000000000000000000000000000A11cE",
        );
        let leaf_lock = inflight_key(InflightScope::Leaf, "7");
        let create = InflightLocks {
            held: vec![address_lock.clone()],
            blocked_by: Vec::new(),
        };
        let insert = InflightLocks {
            held: vec![leaf_lock.clone(), address_lock.clone()],
            blocked_by: Vec::new(),
        };
        let duplicate = CreateRequestOutcome::DuplicateInflight(address_lock.clone());
        let insert_kind = GatewayRequestKind::InsertAuthenticator;

        store
            .create_request("create", GatewayRequestKind::CreateAccount, &create, 10)
            .await
            .unwrap();
        assert_eq!(
            store
                .create_request("insert", insert_kind, &insert, 11)
                .await
                .unwrap(),
            duplicate,
        );
        assert!(store.request("insert").await.unwrap().is_none());
        let leaf_locked: bool = manager.exists(&leaf_lock).await.unwrap();
        assert!(
            !leaf_locked,
            "a rejected request must not keep its other locks"
        );

        let finalized = GatewayRequestState::Finalized {
            tx_hash: "0xabc".to_string(),
        };
        store.update_status("create", &finalized, 12).await.unwrap();
        assert_eq!(
            store
                .create_request("insert", insert_kind, &insert, 13)
                .await
                .unwrap(),
            CreateRequestOutcome::Created,
        );
        assert_eq!(
            store
                .create_request("create-2", GatewayRequestKind::CreateAccount, &create, 14)
                .await
                .unwrap(),
            duplicate,
        );

        store
            .update_status("insert", &GatewayRequestState::failed("reverted", None), 15)
            .await
            .unwrap();
        for lock in [&leaf_lock, &address_lock] {
            let exists: bool = manager.exists(lock).await.unwrap();
            assert!(!exists, "{lock} must be released by a terminal status");
        }
    }

    #[tokio::test]
    async fn terminal_request_releases_legacy_inflight_lock() {
        let (store, _redis) = store().await;
        let lock = held(InflightScope::Leaf, "7");
        let redis_lock = "gateway:inflight:leaf:7";

        store
            .create_request(
                "request-1",
                GatewayRequestKind::UpdateAuthenticator,
                &lock,
                10,
            )
            .await
            .unwrap();

        // Simulate a lock created by a gateway version that predates lock ownership.
        let mut manager = store.manager.clone();
        let _: () = manager.set(redis_lock, "1").await.unwrap();

        store
            .update_status(
                "request-1",
                &GatewayRequestState::Finalized {
                    tx_hash: "0xabc".to_string(),
                },
                20,
            )
            .await
            .unwrap();

        let lock_exists: bool = manager.exists(redis_lock).await.unwrap();
        assert!(!lock_exists);
    }

    #[tokio::test]
    async fn old_request_does_not_release_reacquired_inflight_lock() {
        let (store, _redis) = store().await;
        let shared_lock = held(InflightScope::Leaf, "7");
        let redis_lock = "gateway:inflight:leaf:7";

        store
            .create_request(
                "request-1",
                GatewayRequestKind::UpdateAuthenticator,
                &shared_lock,
                10,
            )
            .await
            .unwrap();

        // Simulate request-1's lock expiring without waiting for its TTL.
        let mut manager = store.manager.clone();
        let _: usize = manager.del(redis_lock).await.unwrap();

        store
            .create_request(
                "request-2",
                GatewayRequestKind::UpdateAuthenticator,
                &shared_lock,
                311,
            )
            .await
            .unwrap();

        store
            .update_status(
                "request-1",
                &GatewayRequestState::Finalized {
                    tx_hash: "0xabc".to_string(),
                },
                312,
            )
            .await
            .unwrap();

        let lock_owner: Option<String> = manager.get(redis_lock).await.unwrap();
        assert_eq!(lock_owner.as_deref(), Some("request-2"));
    }

    #[tokio::test]
    async fn batched_reads_preserve_order_and_missing_entries() {
        let (store, _redis) = store().await;

        store
            .create_terminal_request(
                "request-1",
                GatewayRequestKind::CreateAccount,
                GatewayRequestState::failed("rejected", Some(GatewayErrorCode::BadRequest)),
                10,
            )
            .await
            .unwrap();

        let records = store
            .requests(&["missing".to_string(), "request-1".to_string()])
            .await
            .unwrap();
        assert_eq!(records[0].0, "missing");
        assert!(records[0].1.is_none());
        assert_eq!(records[1].0, "request-1");
        assert!(matches!(
            records[1].1.as_ref().map(|record| &record.status),
            Some(GatewayRequestState::Failed { .. })
        ));
    }

    #[tokio::test]
    async fn claim_queued_moves_only_queued_requests() {
        let (store, _redis) = store().await;

        for id in ["queued", "failed"] {
            store
                .create_request(
                    id,
                    GatewayRequestKind::CreateAccount,
                    &InflightLocks::default(),
                    10,
                )
                .await
                .unwrap();
        }
        store
            .update_status(
                "failed",
                &GatewayRequestState::failed("swept", Some(GatewayErrorCode::InternalServerError)),
                20,
            )
            .await
            .unwrap();

        let ids = ["failed", "missing", "queued"].map(String::from);
        let claimed = store.claim_queued(&ids, 30).await.unwrap();
        assert_eq!(claimed, vec!["queued".to_string()]);

        let queued = store.request("queued").await.unwrap().unwrap();
        assert!(matches!(queued.status, GatewayRequestState::Batching));
        assert_eq!(queued.updated_at, 30);
        let failed = store.request("failed").await.unwrap().unwrap();
        assert!(matches!(failed.status, GatewayRequestState::Failed { .. }));
        assert_eq!(failed.updated_at, 20);
        assert!(store.request("missing").await.unwrap().is_none());

        // A second claim finds nothing left to move.
        assert!(store.claim_queued(&ids, 40).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn rate_limit_buckets_are_independent() {
        let (store, _redis) = store().await;

        for (i, now) in [100, 101].into_iter().enumerate() {
            store
                .check_rate_limit(RateLimitBucket::Leaf(7), &format!("leaf-{i}"), now, 10, 2)
                .await
                .unwrap();
        }
        assert_eq!(
            store
                .check_rate_limit(RateLimitBucket::Recovery(7), "recovery", 102, 10, 2)
                .await
                .unwrap(),
            RateLimitOutcome::Allowed(1)
        );
    }

    #[tokio::test]
    async fn rate_limit_window_is_enforced_and_expires_inclusively() {
        let (store, _redis) = store().await;

        assert_eq!(
            store
                .check_rate_limit(RateLimitBucket::Leaf(7), "request-1", 100, 10, 2)
                .await
                .unwrap(),
            RateLimitOutcome::Allowed(1)
        );
        assert_eq!(
            store
                .check_rate_limit(RateLimitBucket::Leaf(7), "request-2", 101, 10, 2)
                .await
                .unwrap(),
            RateLimitOutcome::Allowed(2)
        );
        assert_eq!(
            store
                .check_rate_limit(RateLimitBucket::Leaf(7), "request-3", 102, 10, 2)
                .await
                .unwrap(),
            RateLimitOutcome::Exceeded
        );
        assert_eq!(
            store
                .check_rate_limit(RateLimitBucket::Leaf(7), "request-4", 110, 10, 2)
                .await
                .unwrap(),
            RateLimitOutcome::Allowed(2)
        );
    }
}
