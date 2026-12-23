use std::{collections::HashSet, sync::LazyLock, time::Duration};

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
const CREATE_ACCOUNT_BUCKET_KEY: &str = "gateway:ratelimit:create_account";

/// Lua helper shared by the token bucket scripts.
///
/// The bucket hash stores its level in `units`, where one token is
/// `units_per_token` (the window in milliseconds), so a millisecond refills
/// exactly `capacity` units and all arithmetic stays in exact integers. A
/// missing or malformed bucket, including non-finite or negative fields,
/// starts full. A level stored with another window is rescaled, then clamped
/// to the current capacity; when the window grew, the key's expiry is extended
/// to the new window so it cannot expire into a full bucket early. Time running
/// backwards refills nothing and never moves `last_refill_ms` back.
const TOKEN_BUCKET_LUA: &str = r#"
local function stored_number(value)
    local number = tonumber(value)
    if number and number >= 0 and number < math.huge then
        return number
    end
    return nil
end

local function refill_bucket(bucket_key, capacity, window_ms, now_ms)
    local full = capacity * window_ms
    local stored = redis.call('HMGET', bucket_key, 'units', 'units_per_token', 'last_refill_ms')
    local units = stored_number(stored[1])
    local units_per_token = stored_number(stored[2])
    local last_refill_ms = stored_number(stored[3])
    if not units or not units_per_token or units_per_token == 0 or not last_refill_ms then
        return full, now_ms
    end

    if units_per_token ~= window_ms then
        units = math.floor(units * window_ms / units_per_token)
        if units_per_token < window_ms then
            -- Also runs in the pre-check: an empty bucket is never written, so
            -- only this keeps it from expiring into a full one too early.
            redis.call('PEXPIRE', bucket_key, string.format('%.0f', window_ms))
        end
    end
    local elapsed_ms = math.min(math.max(now_ms - last_refill_ms, 0), window_ms)
    units = math.max(math.min(units + elapsed_ms * capacity, full), 0)
    return units, math.max(last_refill_ms, now_ms)
end

local function store_bucket(bucket_key, units, window_ms, last_refill_ms)
    redis.call('HSET', bucket_key,
        'units', string.format('%.0f', units),
        'units_per_token', string.format('%.0f', window_ms),
        'last_refill_ms', string.format('%.0f', last_refill_ms))
    redis.call('PEXPIRE', bucket_key, string.format('%.0f', window_ms))
end
"#;

static CREATE_REQUEST_SCRIPT: LazyLock<redis::Script> = LazyLock::new(|| {
    redis::Script::new(&format!(
        "{TOKEN_BUCKET_LUA}{}",
        r#"
        local request_key = KEYS[1]
        local pending_set_key = KEYS[2]
        local bucket_key = KEYS[3]

        local payload = ARGV[1]
        local requests_ttl = tonumber(ARGV[2])
        local request_id = ARGV[3]
        local inflight_ttl = tonumber(ARGV[4])
        local held_count = tonumber(ARGV[5])
        local limited = ARGV[6] ~= nil
        local capacity = tonumber(ARGV[6])
        local window_ms = tonumber(ARGV[7])
        local now_ms = tonumber(ARGV[8])

        local inflight_keys = {}
        for i = 4, 3 + held_count do
            table.insert(inflight_keys, KEYS[i])
        end

        for i = 4, #KEYS do
            if redis.call('EXISTS', KEYS[i]) == 1 then
                return { 'duplicate_inflight', KEYS[i] }
            end
        end

        local units, last_refill_ms
        if limited then
            units, last_refill_ms = refill_bucket(bucket_key, capacity, window_ms, now_ms)
            if units < window_ms then
                return { 'rate_limited' }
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

        if limited then
            store_bucket(bucket_key, units - window_ms, window_ms, last_refill_ms)
        end

        redis.call('SADD', pending_set_key, request_id)
        return { 'created' }
        "#
    ))
});

static BUCKET_HAS_TOKEN_SCRIPT: LazyLock<redis::Script> = LazyLock::new(|| {
    redis::Script::new(&format!(
        "{TOKEN_BUCKET_LUA}{}",
        r#"
        local capacity = tonumber(ARGV[1])
        local window_ms = tonumber(ARGV[2])
        local now_ms = tonumber(ARGV[3])
        local units = refill_bucket(KEYS[1], capacity, window_ms, now_ms)
        if units >= window_ms then
            return 1
        end
        return 0
        "#
    ))
});

/// A token bucket holding at most `capacity` tokens and refilled with
/// `capacity` tokens per `window_ms`, evaluated at `now_ms`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct TokenBucket {
    pub(crate) capacity: u64,
    pub(crate) window_ms: u64,
    pub(crate) now_ms: u64,
}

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
    /// Authenticator management and Recovery Agent updates, counted after validation.
    Leaf(u64),
    /// `recoverAccount` from V3, so a compromised authenticator cannot exhaust it.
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
    /// The token bucket was empty, so nothing was created.
    RateLimited,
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

    /// Atomically creates a queued request, pending entry, and in-flight locks,
    /// taking one token from the account creation bucket when `bucket` is set.
    ///
    /// Returns [`CreateRequestOutcome::DuplicateInflight`] when any held or
    /// blocking lock already exists and [`CreateRequestOutcome::RateLimited`]
    /// when the bucket is empty; neither changes storage, so duplicates do not
    /// consume tokens. Each lock stores the owning request ID. The request record
    /// uses [`REQUESTS_TTL`], while lock entries use [`INFLIGHT_TTL`].
    pub(crate) async fn create_request(
        &self,
        id: &str,
        kind: GatewayRequestKind,
        locks: &InflightLocks,
        updated_at: u64,
        bucket: Option<TokenBucket>,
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

        let mut invocation = CREATE_REQUEST_SCRIPT.prepare_invoke();
        invocation.key(Self::request_key(id));
        invocation.key(PENDING_SET_KEY);
        invocation.key(CREATE_ACCOUNT_BUCKET_KEY);
        for key in locks.held.iter().chain(&locks.blocked_by) {
            invocation.key(key);
        }
        invocation
            .arg(json)
            .arg(REQUESTS_TTL.as_secs())
            .arg(id)
            .arg(INFLIGHT_TTL.as_secs())
            .arg(locks.held.len());
        if let Some(bucket) = bucket {
            invocation
                .arg(bucket.capacity)
                .arg(bucket.window_ms)
                .arg(bucket.now_ms);
        }

        let reply: Vec<String> = invocation.invoke_async(&mut manager).await?;
        match reply.as_slice() {
            [status] if status == "created" => Ok(CreateRequestOutcome::Created),
            [status] if status == "rate_limited" => Ok(CreateRequestOutcome::RateLimited),
            [status, key] if status == "duplicate_inflight" => {
                Ok(CreateRequestOutcome::DuplicateInflight(key.clone()))
            }
            _ => Err(redis::RedisError::from((
                redis::ErrorKind::UnexpectedReturnType,
                "unexpected create_request script reply",
                format!("{reply:?}"),
            ))
            .into()),
        }
    }

    /// Returns whether the account creation bucket holds at least one token,
    /// without taking it.
    ///
    /// The only write is extending the key's expiry when the configured window
    /// is longer than the stored one; tokens and refill state are never changed.
    pub(crate) async fn create_account_bucket_has_token(
        &self,
        bucket: TokenBucket,
    ) -> GatewayResult<bool> {
        let mut manager = self.manager.clone();
        let has_token: i64 = BUCKET_HAS_TOKEN_SCRIPT
            .key(CREATE_ACCOUNT_BUCKET_KEY)
            .arg(bucket.capacity)
            .arg(bucket.window_ms)
            .arg(bucket.now_ms)
            .invoke_async(&mut manager)
            .await?;
        Ok(has_token == 1)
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
        self.claim(ids, "queued", updated_at).await
    }

    /// Like [`Self::claim_queued`], for requests already `Batching`: refreshes their `updated_at`
    /// so the orphan sweeper does not fail them while their batcher still holds them.
    pub(crate) async fn reclaim_batching(
        &self,
        ids: &[String],
        updated_at: u64,
    ) -> GatewayResult<Vec<String>> {
        self.claim(ids, "batching", updated_at).await
    }

    async fn claim(
        &self,
        ids: &[String],
        from_state: &str,
        updated_at: u64,
    ) -> GatewayResult<Vec<String>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }

        let script = redis::Script::new(
            r#"
            local from_state = ARGV[1]
            local updated_at = tonumber(ARGV[2])
            local claimed = {}
            for i, request_key in ipairs(KEYS) do
                local record = redis.call('GET', request_key)
                if record then
                    local decoded = cjson.decode(record)
                    if decoded.status.state == from_state then
                        decoded.status = { state = 'batching' }
                        decoded.updated_at = updated_at
                        redis.call('SET', request_key, cjson.encode(decoded), 'KEEPTTL')
                        table.insert(claimed, ARGV[i + 2])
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
        invocation.arg(from_state);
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

    use std::collections::HashMap;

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
                .create_request(
                    "request-1",
                    GatewayRequestKind::CreateAccount,
                    &lock,
                    10,
                    None
                )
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
                None,
            )
            .await
            .unwrap();
        let outcome = store
            .create_request(
                "request-2",
                GatewayRequestKind::RemoveAuthenticator,
                &shared_lock,
                11,
                None,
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
                None,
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
                None,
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
                    None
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
                    .create_request(&first_id, kind, first, 10, None)
                    .await
                    .unwrap(),
                CreateRequestOutcome::Created
            );
            assert_eq!(
                store
                    .create_request(&second_id, kind, second, 11, None)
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
        let create_kind = GatewayRequestKind::CreateAccount;
        let insert_kind = GatewayRequestKind::InsertAuthenticator;

        store
            .create_request("create", create_kind, &create, 10, None)
            .await
            .unwrap();
        assert_eq!(
            store
                .create_request("insert", insert_kind, &insert, 11, None)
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
                .create_request("insert", insert_kind, &insert, 13, None)
                .await
                .unwrap(),
            CreateRequestOutcome::Created,
        );
        assert_eq!(
            store
                .create_request("create-2", create_kind, &create, 14, None)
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
                None,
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
                None,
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
                None,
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
                    None,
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

        // A reclaim refreshes only the requests still batching.
        let reclaimed = store.reclaim_batching(&ids, 50).await.unwrap();
        assert_eq!(reclaimed, vec!["queued".to_string()]);
        let queued = store.request("queued").await.unwrap().unwrap();
        assert!(matches!(queued.status, GatewayRequestState::Batching));
        assert_eq!(queued.updated_at, 50);
        let failed = store.request("failed").await.unwrap().unwrap();
        assert_eq!(failed.updated_at, 20);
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

    const BUCKET_WINDOW_MS: u64 = 10_000;

    fn bucket(capacity: u64, now_ms: u64) -> TokenBucket {
        TokenBucket {
            capacity,
            window_ms: BUCKET_WINDOW_MS,
            now_ms,
        }
    }

    /// Creates an account request with its own lock, taking a token from `bucket`.
    async fn create_account_with_bucket(
        store: &RequestStore,
        id: &str,
        bucket: TokenBucket,
    ) -> CreateRequestOutcome {
        store
            .create_request(
                id,
                GatewayRequestKind::CreateAccount,
                &held(InflightScope::Create, &format!("lock-{id}")),
                10,
                Some(bucket),
            )
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn create_account_bucket_allows_burst_up_to_capacity() {
        let (store, _redis) = store().await;

        for i in 0..3 {
            assert_eq!(
                create_account_with_bucket(&store, &format!("request-{i}"), bucket(3, 1_000)).await,
                CreateRequestOutcome::Created
            );
        }
        assert!(
            !store
                .create_account_bucket_has_token(bucket(3, 1_000))
                .await
                .unwrap()
        );
        assert_eq!(
            create_account_with_bucket(&store, "request-3", bucket(3, 1_000)).await,
            CreateRequestOutcome::RateLimited
        );

        // A rejected request leaves no trace in storage.
        assert!(store.request("request-3").await.unwrap().is_none());
        assert_eq!(store.pending_request_ids().await.unwrap().len(), 3);
        let mut manager = store.manager.clone();
        let lock_exists: bool = manager
            .exists("gateway:inflight:create:lock-request-3")
            .await
            .unwrap();
        assert!(!lock_exists);
    }

    #[tokio::test]
    async fn create_account_bucket_refills_smoothly() {
        let (store, _redis) = store().await;

        // Capacity 2 per 10s refills one token every 5s.
        for id in ["request-0", "request-1"] {
            assert_eq!(
                create_account_with_bucket(&store, id, bucket(2, 0)).await,
                CreateRequestOutcome::Created
            );
        }
        assert_eq!(
            create_account_with_bucket(&store, "request-2", bucket(2, 4_999)).await,
            CreateRequestOutcome::RateLimited
        );
        assert_eq!(
            create_account_with_bucket(&store, "request-3", bucket(2, 5_000)).await,
            CreateRequestOutcome::Created
        );
        assert_eq!(
            create_account_with_bucket(&store, "request-4", bucket(2, 5_000)).await,
            CreateRequestOutcome::RateLimited
        );

        // A long idle period refills at most to capacity.
        for id in ["request-5", "request-6"] {
            assert_eq!(
                create_account_with_bucket(&store, id, bucket(2, 1_000_000)).await,
                CreateRequestOutcome::Created
            );
        }
        assert_eq!(
            create_account_with_bucket(&store, "request-7", bucket(2, 1_000_000)).await,
            CreateRequestOutcome::RateLimited
        );
    }

    #[tokio::test]
    async fn create_account_bucket_clamps_to_reduced_capacity() {
        let (store, _redis) = store().await;

        assert_eq!(
            create_account_with_bucket(&store, "request-0", bucket(10, 0)).await,
            CreateRequestOutcome::Created
        );

        // Nine tokens remain, but the new capacity holds only two.
        for id in ["request-1", "request-2"] {
            assert_eq!(
                create_account_with_bucket(&store, id, bucket(2, 0)).await,
                CreateRequestOutcome::Created
            );
        }
        assert_eq!(
            create_account_with_bucket(&store, "request-3", bucket(2, 0)).await,
            CreateRequestOutcome::RateLimited
        );
    }

    #[tokio::test]
    async fn create_account_bucket_rescales_when_window_changes() {
        let (store, _redis) = store().await;

        // Drain a 2-token bucket to one token.
        assert_eq!(
            create_account_with_bucket(&store, "request-0", bucket(2, 0)).await,
            CreateRequestOutcome::Created
        );

        // The remaining token survives a window change.
        let longer_window = TokenBucket {
            window_ms: 3_600_000,
            ..bucket(2, 0)
        };
        assert_eq!(
            create_account_with_bucket(&store, "request-1", longer_window).await,
            CreateRequestOutcome::Created
        );
        assert_eq!(
            create_account_with_bucket(&store, "request-2", longer_window).await,
            CreateRequestOutcome::RateLimited
        );
    }

    #[tokio::test]
    async fn create_account_bucket_ignores_backward_clock() {
        let (store, _redis) = store().await;

        for id in ["request-0", "request-1"] {
            assert_eq!(
                create_account_with_bucket(&store, id, bucket(2, 100_000)).await,
                CreateRequestOutcome::Created
            );
        }

        // A replica whose clock lags neither refills nor removes tokens.
        assert_eq!(
            create_account_with_bucket(&store, "request-2", bucket(2, 50_000)).await,
            CreateRequestOutcome::RateLimited
        );
        let mut manager = store.manager.clone();
        let last_refill_ms: Option<String> = manager
            .hget(CREATE_ACCOUNT_BUCKET_KEY, "last_refill_ms")
            .await
            .unwrap();
        assert_eq!(last_refill_ms.as_deref(), Some("100000"));

        // Refill resumes from the latest time seen, not the lagging one.
        assert_eq!(
            create_account_with_bucket(&store, "request-3", bucket(2, 104_999)).await,
            CreateRequestOutcome::RateLimited
        );
        assert_eq!(
            create_account_with_bucket(&store, "request-4", bucket(2, 105_000)).await,
            CreateRequestOutcome::Created
        );
    }

    #[tokio::test]
    async fn create_account_bucket_handles_large_limits_exactly() {
        let (store, _redis) = store().await;

        // The largest limit the config accepts for a one-week window.
        let window_ms = 604_800_000;
        let capacity = (1u64 << 53) / window_ms;
        let large = |now_ms| TokenBucket {
            capacity,
            window_ms,
            now_ms,
        };

        assert_eq!(
            create_account_with_bucket(&store, "request-0", large(0)).await,
            CreateRequestOutcome::Created
        );
        let mut manager = store.manager.clone();
        let units: Option<String> = manager
            .hget(CREATE_ACCOUNT_BUCKET_KEY, "units")
            .await
            .unwrap();
        assert_eq!(units, Some(((capacity - 1) * window_ms).to_string()));
    }

    #[tokio::test]
    async fn create_account_bucket_expires_after_one_window() {
        let (store, _redis) = store().await;

        assert_eq!(
            create_account_with_bucket(&store, "request-0", bucket(2, 0)).await,
            CreateRequestOutcome::Created
        );
        let mut manager = store.manager.clone();
        let ttl_ms: i64 = redis::cmd("PTTL")
            .arg(CREATE_ACCOUNT_BUCKET_KEY)
            .query_async(&mut manager)
            .await
            .unwrap();
        assert!(
            ttl_ms > 0 && ttl_ms <= BUCKET_WINDOW_MS as i64,
            "ttl: {ttl_ms}"
        );
    }

    #[tokio::test]
    async fn malformed_create_account_bucket_starts_full() {
        let (store, _redis) = store().await;
        let mut manager = store.manager.clone();

        for (units, units_per_token, last_refill_ms) in [
            ("nan", "10000", "0"),
            ("-inf", "10000", "0"),
            ("-1", "10000", "0"),
            ("0", "0", "0"),
            ("0", "10000", "nan"),
            ("garbage", "10000", "0"),
        ] {
            let _: () = redis::cmd("HSET")
                .arg(CREATE_ACCOUNT_BUCKET_KEY)
                .arg("units")
                .arg(units)
                .arg("units_per_token")
                .arg(units_per_token)
                .arg("last_refill_ms")
                .arg(last_refill_ms)
                .query_async(&mut manager)
                .await
                .unwrap();

            assert!(
                store
                    .create_account_bucket_has_token(bucket(1, 0))
                    .await
                    .unwrap(),
                "bucket {units}/{units_per_token}/{last_refill_ms} should start full"
            );
            assert_eq!(
                create_account_with_bucket(
                    &store,
                    &format!("request-{units}-{last_refill_ms}-{units_per_token}"),
                    bucket(1, 0)
                )
                .await,
                CreateRequestOutcome::Created
            );
        }
    }

    #[tokio::test]
    async fn duplicate_inflight_does_not_consume_create_account_token() {
        let (store, _redis) = store().await;
        let lock = held(InflightScope::Create, "0x1234");

        let create = |id: &'static str| {
            let store = store.clone();
            let lock = lock.clone();
            async move {
                store
                    .create_request(
                        id,
                        GatewayRequestKind::CreateAccount,
                        &lock,
                        10,
                        Some(bucket(2, 0)),
                    )
                    .await
                    .unwrap()
            }
        };

        assert_eq!(create("request-0").await, CreateRequestOutcome::Created);
        for id in ["request-1", "request-2", "request-3"] {
            assert_eq!(
                create(id).await,
                CreateRequestOutcome::DuplicateInflight("gateway:inflight:create:0x1234".into())
            );
        }
        assert!(
            store
                .create_account_bucket_has_token(bucket(2, 0))
                .await
                .unwrap()
        );
        assert_eq!(
            create_account_with_bucket(&store, "request-4", bucket(2, 0)).await,
            CreateRequestOutcome::Created
        );
    }

    #[tokio::test]
    async fn requests_without_bucket_ignore_exhausted_create_account_bucket() {
        let (store, _redis) = store().await;

        assert_eq!(
            create_account_with_bucket(&store, "request-0", bucket(1, 0)).await,
            CreateRequestOutcome::Created
        );
        assert_eq!(
            create_account_with_bucket(&store, "request-1", bucket(1, 0)).await,
            CreateRequestOutcome::RateLimited
        );

        assert_eq!(
            store
                .create_request(
                    "ops-request",
                    GatewayRequestKind::InsertAuthenticator,
                    &held(InflightScope::Leaf, "7"),
                    10,
                    None
                )
                .await
                .unwrap(),
            CreateRequestOutcome::Created
        );
    }

    #[tokio::test]
    async fn bucket_peek_does_not_consume_tokens() {
        let (store, _redis) = store().await;

        assert!(
            store
                .create_account_bucket_has_token(bucket(1, 0))
                .await
                .unwrap()
        );
        assert!(
            store
                .create_account_bucket_has_token(bucket(1, 0))
                .await
                .unwrap()
        );
        let mut manager = store.manager.clone();
        let exists: bool = manager.exists(CREATE_ACCOUNT_BUCKET_KEY).await.unwrap();
        assert!(!exists);

        assert_eq!(
            create_account_with_bucket(&store, "request-0", bucket(1, 0)).await,
            CreateRequestOutcome::Created
        );
    }

    #[tokio::test]
    async fn create_account_bucket_expiry_follows_window_increase() {
        let (store, _redis) = store().await;

        assert_eq!(
            create_account_with_bucket(&store, "request-0", bucket(1, 0)).await,
            CreateRequestOutcome::Created
        );

        let mut manager = store.manager.clone();
        let state_before: HashMap<String, String> =
            manager.hgetall(CREATE_ACCOUNT_BUCKET_KEY).await.unwrap();

        // Under the longer window, the empty bucket only goes through the pre-check.
        let longer_window_ms = 3_600_000;
        let longer_window = TokenBucket {
            window_ms: longer_window_ms,
            ..bucket(1, 0)
        };
        assert!(
            !store
                .create_account_bucket_has_token(longer_window)
                .await
                .unwrap()
        );

        let state_after: HashMap<String, String> =
            manager.hgetall(CREATE_ACCOUNT_BUCKET_KEY).await.unwrap();
        assert_eq!(
            state_after, state_before,
            "the pre-check must not change tokens"
        );
        let ttl_ms: i64 = redis::cmd("PTTL")
            .arg(CREATE_ACCOUNT_BUCKET_KEY)
            .query_async(&mut manager)
            .await
            .unwrap();
        assert!(
            ttl_ms > BUCKET_WINDOW_MS as i64 && ttl_ms <= longer_window_ms as i64,
            "ttl: {ttl_ms}"
        );
    }
}
