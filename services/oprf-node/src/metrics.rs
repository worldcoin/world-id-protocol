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
    const METRICS_ID_AUTHENTICATION_COUNTER: &str = "taceo.oprf.node.auth";
    const METRICS_ATTRID_AUTH_MODULE: &str = "auth_module";
    const METRICS_ATTRID_VERSION: &str = "version";
    const BILLING_LOOKUP: &str = "taceo.oprf.node.billing.period_lookup_seconds";

    /// The module a request is counted as a hit of.
    #[derive(Clone, Copy)]
    pub(crate) enum Module {
        Nullifier,
        Session,
        CredentialBlinding,
        /// A billing query (WIP-107). A V1 one is sent to the nullifier module, so it also counts
        /// as a hit of [`Self::Nullifier`]; a V2 one does not.
        Billing,
    }

    impl Module {
        const fn label(self) -> &'static str {
            match self {
                Self::Nullifier => "nullifier",
                Self::Session => "session",
                Self::CredentialBlinding => "blinding",
                Self::Billing => "billing",
            }
        }
    }

    /// The version of the route a request was sent to.
    #[derive(Clone, Copy)]
    pub(crate) enum Version {
        V1,
        V2,
    }

    impl Version {
        const fn label(self) -> &'static str {
            match self {
                Self::V1 => "v1",
                Self::V2 => "v2",
            }
        }
    }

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

    pub(crate) fn record_billing_lookup(elapsed: std::time::Duration) {
        metrics::histogram!(BILLING_LOOKUP).record(elapsed.as_secs_f64());
    }

    /// Counts a request that reached `module` on a route of `version`.
    pub(crate) fn inc(module: Module, version: Version) {
        metrics::counter!(
            METRICS_ID_AUTHENTICATION_COUNTER,
            METRICS_ATTRID_AUTH_MODULE => module.label(),
            METRICS_ATTRID_VERSION => version.label()
        )
        .increment(1);
    }
}

pub(crate) mod query_proof {
    use std::time::Duration;

    /// The duration of a `ProveKit` query proof verification alone, without the wait for a
    /// blocking thread.
    const METRICS_ID_PROVEKIT_VERIFICATION_MS: &str =
        "taceo.oprf.node.query_proof.provekit_verification_ms";

    pub(super) fn describe_metrics() {
        metrics::describe_histogram!(
            METRICS_ID_PROVEKIT_VERIFICATION_MS,
            metrics::Unit::Milliseconds,
            "Duration of the ProveKit query proof verification of a request."
        );
    }

    pub(crate) fn record_provekit_verification(duration: Duration) {
        metrics::histogram!(METRICS_ID_PROVEKIT_VERIFICATION_MS)
            .record(duration.as_secs_f64() * 1_000.0);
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
