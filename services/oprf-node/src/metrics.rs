//! Metrics definitions for the world-id-oprf-node.
//!
//! This module defines all metrics keys used by the service and
//! provides a helper [`describe_metrics`] to set metadata for
//! each metric using the `metrics` crate.

/// Describe all metrics used by the service.
///
/// This calls the `describe_*` functions from the `metrics` crate to set metadata on the different metrics.
pub fn describe_metrics() {
    auth_module::describe_metrics();
    query_proof::describe_metrics();
    nonce_history::describe_metrics();
    merkle_cache::describe_metrics();
    rp_registry_cache::describe_metrics();
    schema_issuer_cache::describe_metrics();
    taceo_oprf::service::metrics::describe_metrics();
}

pub(crate) mod auth_module {
    use world_id_proof::OprfQueryMode;

    const METRICS_ID_AUTHENTICATION_COUNTER: &str = "taceo.oprf.node.auth";
    const METRICS_ATTRID_AUTH_MODULE: &str = "auth_module";
    const METRICS_ATTR_NULLIFIER_MODULE: &str = "nullifier";
    const METRICS_ATTR_SESSION_MODULE: &str = "session";
    const METRICS_ATTR_CREDENTIAL_BLINDING: &str = "blinding";
    const BILLING_LOOKUP: &str = "taceo.oprf.node.billing.period_lookup_seconds";
    const METRICS_ATTR_BILLING: &str = "billing";
    const METRICS_ATTRID_VERSION: &str = "version";
    const METRICS_ATTR_V1: &str = "v1";
    const METRICS_ATTR_V2: &str = "v2";

    pub(super) fn describe_metrics() {
        metrics::describe_histogram!(
            BILLING_LOOKUP,
            metrics::Unit::Seconds,
            "Duration of the current billing period RPC including failures."
        );
        metrics::describe_counter!(
            METRICS_ID_AUTHENTICATION_COUNTER,
            metrics::Unit::Count,
            "Number of times the authentication modules were hit, by module and module version."
        );
    }

    pub(crate) fn inc_nullifier(mode: OprfQueryMode) {
        inc(METRICS_ATTR_NULLIFIER_MODULE, mode);
    }

    pub(crate) fn inc_session(mode: OprfQueryMode) {
        inc(METRICS_ATTR_SESSION_MODULE, mode);
    }

    /// Counts a billing query (WIP-107). A V1 billing query, sent to the nullifier module, also
    /// counts as a nullifier-module hit; a V2 one has its own route and does not.
    pub(crate) fn inc_billing(mode: OprfQueryMode) {
        inc(METRICS_ATTR_BILLING, mode);
    }

    pub(crate) fn record_billing_lookup(elapsed: std::time::Duration) {
        metrics::histogram!(BILLING_LOOKUP).record(elapsed.as_secs_f64());
    }

    pub(crate) fn inc_issuer_blinding(mode: OprfQueryMode) {
        inc(METRICS_ATTR_CREDENTIAL_BLINDING, mode);
    }

    fn inc(module: &'static str, mode: OprfQueryMode) {
        metrics::counter!(
            METRICS_ID_AUTHENTICATION_COUNTER,
            METRICS_ATTRID_AUTH_MODULE => module,
            METRICS_ATTRID_VERSION => version_attr(mode)
        )
        .increment(1);
    }

    const fn version_attr(mode: OprfQueryMode) -> &'static str {
        match mode {
            OprfQueryMode::V1 => METRICS_ATTR_V1,
            OprfQueryMode::V2 => METRICS_ATTR_V2,
        }
    }
}

pub(crate) mod query_proof {
    use std::time::Duration;

    /// The duration of a `ProveKit` query proof verification alone, without the wait for a
    /// blocking thread.
    const METRICS_ID_PROVEKIT_VERIFICATION_MS: &str =
        "taceo.oprf.node.query_proof.provekit_verification_ms";
    /// V2 requests rejected because every `ProveKit` verification slot was taken.
    const METRICS_ID_PROVEKIT_OVERLOADED: &str = "taceo.oprf.node.query_proof.provekit_overloaded";

    pub(super) fn describe_metrics() {
        metrics::describe_histogram!(
            METRICS_ID_PROVEKIT_VERIFICATION_MS,
            metrics::Unit::Milliseconds,
            "Duration of the ProveKit query proof verification of a request."
        );
        metrics::describe_counter!(
            METRICS_ID_PROVEKIT_OVERLOADED,
            metrics::Unit::Count,
            "V2 requests rejected because every ProveKit verification slot was taken."
        );
    }

    pub(crate) fn record_provekit_verification(duration: Duration) {
        metrics::histogram!(METRICS_ID_PROVEKIT_VERIFICATION_MS)
            .record(duration.as_secs_f64() * 1_000.0);
    }

    pub(crate) fn inc_provekit_overloaded() {
        metrics::counter!(METRICS_ID_PROVEKIT_OVERLOADED).increment(1);
    }
}

pub(crate) mod nonce_history {

    /// Number of stored nonces in the nonce history.
    const METRICS_ID_NODE_NONCE_HISTORY_SIZE: &str = "taceo.oprf.node.nonce_history.size";

    pub(super) fn describe_metrics() {
        metrics::describe_gauge!(
            METRICS_ID_NODE_NONCE_HISTORY_SIZE,
            metrics::Unit::Count,
            "Number of stored nonces in the nonce history."
        );
    }

    pub(crate) fn set(val: u64) {
        metrics::gauge!(METRICS_ID_NODE_NONCE_HISTORY_SIZE).set(val as f64);
    }
}

pub(crate) mod merkle_cache {

    /// Number of stored roots in the `merkle_watcher` cache.
    const METRICS_ID_NODE_MERKLE_WATCHER_CACHE_SIZE: &str =
        "taceo.oprf.node.merkle_watcher_cache.size";
    /// Number hits in the `merkle_watcher` cache.
    const METRICS_ID_NODE_MERKLE_WATCHER_CACHE_HITS: &str =
        "taceo.oprf.node.merkle_watcher_cache.hits";
    /// Number misses in the `merkle_watcher` cache.
    const METRICS_ID_NODE_MERKLE_WATCHER_CACHE_MISSES: &str =
        "taceo.oprf.node.merkle_watcher_cache.misses";

    pub(super) fn describe_metrics() {
        metrics::describe_gauge!(
            METRICS_ID_NODE_MERKLE_WATCHER_CACHE_SIZE,
            metrics::Unit::Count,
            "Number of stored roots in the merkle_watcher cache."
        );

        metrics::describe_counter!(
            METRICS_ID_NODE_MERKLE_WATCHER_CACHE_HITS,
            metrics::Unit::Count,
            "Number of hits in the merkle_watcher cache."
        );

        metrics::describe_counter!(
            METRICS_ID_NODE_MERKLE_WATCHER_CACHE_MISSES,
            metrics::Unit::Count,
            "Number of misses in the merkle_watcher cache."
        );
    }

    pub(crate) fn set(val: u64) {
        metrics::gauge!(METRICS_ID_NODE_MERKLE_WATCHER_CACHE_SIZE).set(val as f64);
    }

    pub(crate) fn hit() {
        metrics::counter!(METRICS_ID_NODE_MERKLE_WATCHER_CACHE_HITS).increment(1);
    }

    pub(crate) fn miss() {
        metrics::counter!(METRICS_ID_NODE_MERKLE_WATCHER_CACHE_MISSES).increment(1);
    }
}

pub(crate) mod rp_registry_cache {

    /// Number of stored RPs in the `rp_registry_watcher` cache.
    const METRICS_ID_NODE_RP_REGISTRY_WATCHER_CACHE_SIZE: &str =
        "taceo.oprf.node.rp_registry_watcher_cache.size";
    /// Number of misses in the `rp_registry_watcher` cache.
    const METRICS_ID_NODE_RP_REGISTRY_WATCHER_CACHE_MISSES: &str =
        "taceo.oprf.node.rp_registry_watcher_cache.misses";
    /// Number of hits in the `rp_registry_watcher` cache.
    const METRICS_ID_NODE_RP_REGISTRY_WATCHER_CACHE_HITS: &str =
        "taceo.oprf.node.rp_registry_watcher_cache.hits";

    pub(super) fn describe_metrics() {
        metrics::describe_gauge!(
            METRICS_ID_NODE_RP_REGISTRY_WATCHER_CACHE_SIZE,
            metrics::Unit::Count,
            "Number of stored RPs in the rp_registry_watcher cache."
        );

        metrics::describe_counter!(
            METRICS_ID_NODE_RP_REGISTRY_WATCHER_CACHE_MISSES,
            metrics::Unit::Count,
            "Number of misses in the rp_registry_watcher cache."
        );

        metrics::describe_counter!(
            METRICS_ID_NODE_RP_REGISTRY_WATCHER_CACHE_HITS,
            metrics::Unit::Count,
            "Number of hits in the rp_registry_watcher cache."
        );
    }

    pub(crate) fn set(val: u64) {
        metrics::gauge!(METRICS_ID_NODE_RP_REGISTRY_WATCHER_CACHE_SIZE).set(val as f64);
    }

    pub(crate) fn hit() {
        metrics::counter!(METRICS_ID_NODE_RP_REGISTRY_WATCHER_CACHE_HITS).increment(1);
    }

    pub(crate) fn miss() {
        metrics::counter!(METRICS_ID_NODE_RP_REGISTRY_WATCHER_CACHE_MISSES).increment(1);
    }
}

pub(crate) mod schema_issuer_cache {

    /// Number of stored schema issuers in the `schema_issuer_registry_watcher` cache.
    const METRICS_ID_NODE_SCHEMA_ISSUER_REGISTRY_WATCHER_CACHE_SIZE: &str =
        "taceo.oprf.node.schema_issuer_registry_watcher_cache.size";
    /// Number of misses in the `schema_issuer_registry_watcher` cache.
    const METRICS_ID_NODE_SCHEMA_ISSUER_REGISTRY_WATCHER_CACHE_MISSES: &str =
        "taceo.oprf.node.schema_issuer_registry_watcher_cache.misses";

    /// Number of hits in the `schema_issuer_registry_watcher` cache.
    const METRICS_ID_NODE_SCHEMA_ISSUER_REGISTRY_WATCHER_CACHE_HITS: &str =
        "taceo.oprf.node.schema_issuer_registry_watcher_cache.hits";

    pub(super) fn describe_metrics() {
        metrics::describe_gauge!(
            METRICS_ID_NODE_SCHEMA_ISSUER_REGISTRY_WATCHER_CACHE_SIZE,
            metrics::Unit::Count,
            "Number of stored schema issuers in the schema_issuer_registry_watcher cache."
        );

        metrics::describe_counter!(
            METRICS_ID_NODE_SCHEMA_ISSUER_REGISTRY_WATCHER_CACHE_HITS,
            metrics::Unit::Count,
            "Number of hits in the schema_issuer_registry_watcher cache."
        );

        metrics::describe_counter!(
            METRICS_ID_NODE_SCHEMA_ISSUER_REGISTRY_WATCHER_CACHE_MISSES,
            metrics::Unit::Count,
            "Number of misses in the schema_issuer_registry_watcher cache."
        );
    }

    pub(crate) fn set(val: u64) {
        metrics::gauge!(METRICS_ID_NODE_SCHEMA_ISSUER_REGISTRY_WATCHER_CACHE_SIZE).set(val as f64);
    }

    pub(crate) fn hit() {
        metrics::counter!(METRICS_ID_NODE_SCHEMA_ISSUER_REGISTRY_WATCHER_CACHE_HITS).increment(1);
    }

    pub(crate) fn miss() {
        metrics::counter!(METRICS_ID_NODE_SCHEMA_ISSUER_REGISTRY_WATCHER_CACHE_MISSES).increment(1);
    }
}
