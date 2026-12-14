//! Configuration types and CLI/environment parsing for the OPRF node.

use std::{
    num::{NonZeroU64, NonZeroUsize},
    time::Duration,
};

use alloy::primitives::Address;
use serde::Deserialize;
use taceo_nodes_common::web3::{self};
use taceo_oprf::service::{VersionReq, config::OprfNodeServiceConfig};

/// The configuration for the OPRF node.
#[derive(Clone, Debug, Deserialize)]
#[non_exhaustive]
pub struct WorldOprfNodeConfig {
    /// The address of the `WorldIDRegistry` smart contract
    pub world_id_registry_contract: Address,

    /// The address of the `RpRegistry` smart contract
    pub rp_registry_contract: Address,

    /// The address of the `CredentialSchemaIssuerRegistry` smart contract
    pub credential_schema_issuer_registry_contract: Address,

    /// The URLs of all OPRF nodes, this one included, as a client knows them
    ///
    /// The delegate endpoints of the `ProveKit` modules run the OPRF protocol with these nodes on
    /// behalf of a client.
    pub nodes: Vec<String>,

    /// The OPRF service config
    #[serde(rename = "oprf")]
    pub node_config: OprfNodeServiceConfig,

    /// The blockchain RPC config
    #[serde(rename = "rpc")]
    pub rpc_provider_config: web3::HttpRpcProviderConfig,

    /// Cache configuration for the `MerkleWatcher`
    #[serde(default)]
    pub merkle_cache_config: WatcherCacheConfig,

    /// Cache configuration for the `RpRegistryWatcher`
    #[serde(default)]
    pub rp_cache_config: WatcherCacheConfig,

    /// Cache configuration for the `SchemaIssuerRegistryWatcher`
    #[serde(default)]
    pub issuer_cache_config: WatcherCacheConfig,

    /// Maximum delta between the received `created_at` and the node's local time.
    #[serde(
        default = "WorldOprfNodeConfig::default_created_at_max_difference",
        with = "humantime_serde"
    )]
    pub created_at_max_difference: Duration,

    /// Maximum allowed delta between `expires_at` and `created_at` on RP signatures.
    #[serde(
        default = "WorldOprfNodeConfig::default_expires_at_max_difference",
        with = "humantime_serde"
    )]
    pub expires_at_max_difference: Duration,

    /// Max time for an `eth_call` to an unknown contract.
    ///
    /// During runtime, the nodes may perform `eth_call`s to unknown contracts (i.e. wip101 verification). To prevent malicious contracts to `DoS` attack, we wrap these calls in a timeout.
    #[serde(
        default = "WorldOprfNodeConfig::default_timeout_external_eth_call",
        with = "humantime_serde"
    )]
    pub timeout_external_eth_call: Duration,

    /// How many `ProveKit` query proofs of `ProveKit` requests may be verified at once, each on its
    /// own blocking thread. Defaults to the available CPUs; a `ProveKit` request beyond it is
    /// rejected as overloaded instead of queueing. Keep it well below 512, the size of the blocking
    /// thread pool.
    #[serde(default)]
    pub max_concurrent_provekit_verifications: Option<NonZeroUsize>,

    /// The WIP-107 Billing Contract whose billing queries the node accepts.
    ///
    /// While unset, the node rejects every billing query, so leaving it unset disables billing.
    #[serde(default)]
    pub billing: Option<BillingContractConfig>,
}

/// The WIP-107 Billing Contract a node accepts billing queries for.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Deserialize)]
#[non_exhaustive]
pub struct BillingContractConfig {
    /// The chain hosting the Billing Contract.
    pub chain_id: u64,
    /// The Billing Contract's address.
    pub contract: Address,
}

impl BillingContractConfig {
    /// Creates the configuration of the Billing Contract `contract` on chain `chain_id`.
    #[must_use]
    pub const fn new(chain_id: u64, contract: Address) -> Self {
        Self { chain_id, contract }
    }

    /// Rejects a zero chain ID or contract address, which no billing query could match.
    ///
    /// # Errors
    /// Returns an error naming the zero field.
    pub fn validate(&self) -> eyre::Result<()> {
        eyre::ensure!(self.chain_id != 0, "billing.chain_id must not be zero");
        eyre::ensure!(
            self.contract != Address::ZERO,
            "billing.contract must not be the zero address"
        );
        Ok(())
    }
}

/// Cache configuration for a registry watcher.
#[derive(Copy, Clone, Debug, Deserialize)]
#[non_exhaustive]
pub struct WatcherCacheConfig {
    /// Maximum size of the cache.
    ///
    /// Will drop old entries if this capacity is reached.
    #[serde(default = "WatcherCacheConfig::default_max_cache_size")]
    pub max_cache_size: NonZeroU64,
    /// TTL of the cache.
    ///
    /// Will drop entries that are older than this time.
    #[serde(
        default = "WatcherCacheConfig::default_time_to_live",
        with = "humantime_serde"
    )]
    pub time_to_live: Duration,

    /// TTI of the cache.
    ///
    /// Will drop entries that are not accessed (read/write) for this time.
    #[serde(default, with = "humantime_serde")]
    pub time_to_idle: Option<Duration>,
}

impl WatcherCacheConfig {
    /// Default maximum size of the cache
    const fn default_max_cache_size() -> NonZeroU64 {
        NonZeroU64::new(1000).expect("1000 is non-zero")
    }

    /// Default time-to-live for cache entries
    const fn default_time_to_live() -> Duration {
        Duration::from_mins(10)
    }

    /// Initialize with default values for all fields
    const fn with_default_values() -> Self {
        Self {
            max_cache_size: Self::default_max_cache_size(),
            time_to_live: Self::default_time_to_live(),
            time_to_idle: None,
        }
    }

    /// Builds a [`moka::future::Cache`] with this configuration.
    pub(crate) fn build_cache<K, V>(&self) -> moka::future::Cache<K, V>
    where
        K: std::hash::Hash + Eq + Send + Sync + 'static,
        V: Clone + Send + Sync + 'static,
    {
        let builder = moka::future::Cache::builder()
            .max_capacity(self.max_cache_size.get())
            .time_to_live(self.time_to_live);
        if let Some(time_to_idle) = self.time_to_idle {
            builder.time_to_idle(time_to_idle).build()
        } else {
            builder.build()
        }
    }
}

impl Default for WatcherCacheConfig {
    fn default() -> Self {
        Self::with_default_values()
    }
}

impl WorldOprfNodeConfig {
    /// Default maximum allowed difference between received and node timestamp
    const fn default_created_at_max_difference() -> Duration {
        Duration::from_mins(5)
    }

    /// Default difference for `expires_at` and `created_at` on RP signatures. Difference must not be larger than this value.
    const fn default_expires_at_max_difference() -> Duration {
        Duration::from_mins(30)
    }

    /// Default timeout for an `eth_call` to an unknown contract.
    const fn default_timeout_external_eth_call() -> Duration {
        Duration::from_secs(10)
    }

    /// Initialize with default values for all optional fields.
    #[must_use]
    #[allow(
        clippy::needless_pass_by_value,
        reason = "We want to consume the contracts"
    )]
    pub fn with_default_values(
        environment: taceo_oprf::service::Environment,
        version_req: VersionReq,
        contracts: WorldIdNodeContracts,
        nodes: Vec<String>,
        rpc_provider_config: web3::HttpRpcProviderConfig,
    ) -> Self {
        let WorldIdNodeContracts {
            world_id_registry_contract,
            rp_registry_contract,
            credential_schema_issuer_registry_contract,
        } = contracts;
        Self {
            world_id_registry_contract,
            rp_registry_contract,
            credential_schema_issuer_registry_contract,
            nodes,
            rpc_provider_config,
            created_at_max_difference: Self::default_created_at_max_difference(),
            expires_at_max_difference: Self::default_expires_at_max_difference(),
            timeout_external_eth_call: Self::default_timeout_external_eth_call(),
            max_concurrent_provekit_verifications: None,
            node_config: OprfNodeServiceConfig::with_default_values(environment, version_req),
            rp_cache_config: WatcherCacheConfig::default(),
            issuer_cache_config: WatcherCacheConfig::default(),
            merkle_cache_config: WatcherCacheConfig::default(),
            billing: None,
        }
    }
}

/// Holds the Ethereum contract addresses used by the World ID node.
///
/// Each field corresponds to a deployed contract that the node interacts with. This struct is primarily used to provide type-safe access to the contracts when initializing the node configuration.
#[allow(
    clippy::exhaustive_structs,
    reason = "If we add another contract it must be a breaking change anyways"
)]
pub struct WorldIdNodeContracts {
    /// Address of the World ID Registry contract.
    pub world_id_registry_contract: Address,
    /// Address of the `RpRegistry` contract.
    pub rp_registry_contract: Address,
    /// Address of the `CredentialSchemaIssuerRegistry` contract.
    pub credential_schema_issuer_registry_contract: Address,
}
