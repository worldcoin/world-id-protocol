use std::{net::SocketAddr, num::NonZeroUsize, str::FromStr, sync::Arc, time::Duration};

use alloy::{primitives::Address, providers::DynProvider};
use clap::Parser;
use thiserror::Error;
use world_id_registries::{
    world_id::WorldIdRegistry::WorldIdRegistryInstance,
    world_id_verifier::WorldIdVerifier::WorldIdVerifierInstance,
};
use world_id_services_common::ProviderArgs;

use crate::{db::DB, routes::ProveKitVerifier, tree::state::TreeState};

/// Small clap wrapper to parse only [`ProviderArgs`] from environment variables.
#[derive(Parser)]
struct ProviderCli {
    #[command(flatten)]
    provider: ProviderArgs,
}

#[derive(Clone)]
pub struct AppState {
    pub db: DB,
    pub registry: Arc<WorldIdRegistryInstance<DynProvider>>,
    pub tree_state: TreeState,
    pub verifier: Arc<WorldIdVerifierInstance<DynProvider>>,
    /// The Billing Contract `GET /billing/billed-rps` serves, if billing is indexed.
    pub billing: Option<BillingConfig>,
    /// What `/verify/provekit` verifies with, if it is enabled.
    pub provekit: Option<ProveKitVerifier>,
}

impl AppState {
    pub fn new(
        db: DB,
        registry: Arc<WorldIdRegistryInstance<DynProvider>>,
        tree_state: TreeState,
        verifier: Arc<WorldIdVerifierInstance<DynProvider>>,
        billing: Option<BillingConfig>,
        provekit: Option<ProveKitVerifier>,
    ) -> Self {
        Self {
            db,
            registry,
            tree_state,
            verifier,
            billing,
            provekit,
        }
    }
}

#[derive(Debug)]
pub enum RunMode {
    /// Only run the indexer (sync chain data and write to DB)
    IndexerOnly { indexer_config: IndexerConfig },
    /// Only serve HTTP endpoint (requires pre-populated DB)
    HttpOnly { http_config: HttpConfig },
    /// Run both indexer and HTTP server (default)
    Both {
        indexer_config: IndexerConfig,
        http_config: HttpConfig,
    },
}

impl RunMode {
    pub fn from_env() -> Result<Self, ConfigError> {
        let str = std::env::var("RUN_MODE").unwrap_or_else(|_| "both".to_string());

        match str.to_lowercase().as_str() {
            "indexer" | "indexer-only" => Ok(Self::IndexerOnly {
                indexer_config: IndexerConfig::from_env(),
            }),
            "http" | "http-only" => Ok(Self::HttpOnly {
                http_config: HttpConfig::from_env()?,
            }),
            "both" | "all" => Ok(Self::Both {
                indexer_config: IndexerConfig::from_env(),
                http_config: HttpConfig::from_env()?,
            }),
            _ => Err(ConfigError::InvalidRunMode(str)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Environment {
    Production,
    Staging,
    Development,
}

impl FromStr for Environment {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "production" => Ok(Self::Production),
            "staging" => Ok(Self::Staging),
            "development" => Ok(Self::Development),
            _ => Err(format!(
                "Invalid environment: '{s}'. Valid options are: 'production', 'staging', or 'development'"
            )),
        }
    }
}

#[derive(Debug)]
pub struct GlobalConfig {
    pub environment: Environment,
    pub run_mode: RunMode,
    pub db_url: String,
    pub provider: ProviderArgs,
    pub registry_address: Address,
    pub tree_cache: TreeCacheConfig,
    /// The WIP-107 Billing Contract to index, if any.
    pub billing: Option<BillingConfig>,
}

/// The WIP-107 Billing Contract whose `BilledRpUpdated` events the indexer syncs and serves at
/// `GET /billing/billed-rps`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BillingConfig {
    /// The Billing Contract's proxy address.
    pub address: Address,
    /// The block to sync from, e.g. the contract's deployment block. Required, so a missing value
    /// does not backfill from genesis.
    pub start_block: u64,
    /// How many blocks below the chain head the sync stays, so every RPC node behind the
    /// provider's fallback has the blocks it reads logs for.
    pub confirmations: u64,
    /// How long the sync waits once it is current.
    pub poll_interval: Duration,
    /// The endpoint answers `503 billing_sync_stale` once the synced block is older than this.
    pub max_sync_age_secs: u64,
}

impl BillingConfig {
    pub const DEFAULT_CONFIRMATIONS: u64 = 5;
    pub const DEFAULT_POLL_INTERVAL_SECS: u64 = 10;
    pub const DEFAULT_MAX_SYNC_AGE_SECS: u64 = 300;

    /// Reads `BILLING_ADDRESS`, `BILLING_START_BLOCK`, `BILLING_CONFIRMATIONS`,
    /// `BILLING_POLL_INTERVAL_SECS` and `BILLING_MAX_SYNC_AGE_SECS`. Billing is not indexed when
    /// `BILLING_ADDRESS` is unset; when it is set, `BILLING_START_BLOCK` is required.
    pub fn from_env() -> Result<Option<Self>, ConfigError> {
        let Ok(address) = std::env::var("BILLING_ADDRESS") else {
            return Ok(None);
        };
        let address = address.parse::<Address>().map_err(|e| {
            ConfigError::InvalidBillingConfig(format!("BILLING_ADDRESS={address}: {e}"))
        })?;
        if address.is_zero() {
            return Err(ConfigError::InvalidBillingConfig(
                "BILLING_ADDRESS cannot be zero".to_string(),
            ));
        }
        let start_block = std::env::var("BILLING_START_BLOCK")
            .map_err(|_| {
                ConfigError::InvalidBillingConfig(
                    "BILLING_START_BLOCK is required with BILLING_ADDRESS".to_string(),
                )
            })?
            .parse()
            .map_err(|e| ConfigError::InvalidBillingConfig(format!("BILLING_START_BLOCK: {e}")))?;
        let poll_interval_secs = billing_u64(
            "BILLING_POLL_INTERVAL_SECS",
            Self::DEFAULT_POLL_INTERVAL_SECS,
        )?;
        if poll_interval_secs == 0 {
            return Err(ConfigError::InvalidBillingConfig(
                "BILLING_POLL_INTERVAL_SECS cannot be zero".to_string(),
            ));
        }
        let max_sync_age_secs =
            billing_u64("BILLING_MAX_SYNC_AGE_SECS", Self::DEFAULT_MAX_SYNC_AGE_SECS)?;
        if max_sync_age_secs <= poll_interval_secs {
            return Err(ConfigError::InvalidBillingConfig(format!(
                "BILLING_MAX_SYNC_AGE_SECS ({max_sync_age_secs}) must exceed BILLING_POLL_INTERVAL_SECS ({poll_interval_secs})"
            )));
        }
        Ok(Some(Self {
            address,
            start_block,
            confirmations: billing_u64("BILLING_CONFIRMATIONS", Self::DEFAULT_CONFIRMATIONS)?,
            poll_interval: Duration::from_secs(poll_interval_secs),
            max_sync_age_secs,
        }))
    }
}

/// `name` as `true` or `false`, or `default` if unset.
fn env_bool(name: &str, default: bool) -> Result<bool, ConfigError> {
    match std::env::var(name) {
        Ok(raw) => raw.parse().map_err(|_| {
            ConfigError::InvalidVerifyConfig(format!("{name}={raw}: expected true or false"))
        }),
        Err(_) => Ok(default),
    }
}

fn billing_u64(name: &str, default: u64) -> Result<u64, ConfigError> {
    match std::env::var(name) {
        Ok(raw) => raw
            .parse()
            .map_err(|e| ConfigError::InvalidBillingConfig(format!("{name}={raw}: {e}"))),
        Err(_) => Ok(default),
    }
}

#[derive(Debug)]
pub struct HttpConfig {
    /// Address of the World ID verifier proxy used by `/verify`.
    pub verifier_address: Address,
    pub http_addr: SocketAddr,
    pub db_poll_interval_secs: u64,
    /// HTTP request timeout in seconds.
    pub request_timeout_secs: u64,
    /// Optional sanity check interval in seconds. If not set, the sanity check will not be run.
    ///
    /// The sanity check calls the `isValidRoot` function on the `WorldIDRegistry` contract to ensure the local Merkle root is valid.
    pub sanity_check_interval_secs: Option<u64>,
    /// Which proof verification routes are served.
    pub verify: VerifyConfig,
}

/// Which proof verification routes the HTTP server serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifyConfig {
    /// Whether `/verify` serves Groth16 proofs through the verifier contract.
    pub groth16_enabled: bool,
    /// Whether `/verify/provekit` serves Noir OPRF Nullifier Proofs.
    pub provekit_enabled: bool,
    /// How many ProveKit verifications may be in flight at once, from the chain read until the
    /// check on its blocking thread ends.
    pub max_concurrent_provekit_verifications: NonZeroUsize,
}

impl Default for VerifyConfig {
    /// Both routes on, one ProveKit verification per CPU.
    fn default() -> Self {
        Self {
            groth16_enabled: true,
            provekit_enabled: true,
            max_concurrent_provekit_verifications: std::thread::available_parallelism()
                .unwrap_or(NonZeroUsize::MIN),
        }
    }
}

impl VerifyConfig {
    fn from_env() -> Result<Self, ConfigError> {
        let default = Self::default();
        let max_concurrent_provekit_verifications =
            match std::env::var("MAX_CONCURRENT_PROVEKIT_VERIFICATIONS") {
                Ok(raw) => raw.parse().map_err(|e| {
                    ConfigError::InvalidVerifyConfig(format!(
                        "MAX_CONCURRENT_PROVEKIT_VERIFICATIONS={raw}: {e}"
                    ))
                })?,
                Err(_) => default.max_concurrent_provekit_verifications,
            };
        Ok(Self {
            groth16_enabled: env_bool("GROTH16_VERIFY_ENABLED", default.groth16_enabled)?,
            provekit_enabled: env_bool("PROVEKIT_VERIFY_ENABLED", default.provekit_enabled)?,
            max_concurrent_provekit_verifications,
        })
    }
}

impl HttpConfig {
    pub fn from_env() -> Result<Self, ConfigError> {
        let http_addr_str =
            std::env::var("HTTP_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".to_string());
        let http_addr = http_addr_str
            .parse()
            .map_err(|e| ConfigError::InvalidHttpAddr(format!("{}: {}", http_addr_str, e)))?;

        let db_poll_interval_str =
            std::env::var("DB_POLL_INTERVAL_SECS").unwrap_or_else(|_| "1".to_string());
        let db_poll_interval_secs = db_poll_interval_str.parse().map_err(|e| {
            ConfigError::InvalidDbPollInterval(format!("{}: {}", db_poll_interval_str, e))
        })?;

        let request_timeout_secs = std::env::var("REQUEST_TIMEOUT_SECS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(10);

        let verifier_address_str =
            std::env::var("VERIFIER_ADDRESS").map_err(|_| ConfigError::MissingVerifierAddress)?;
        let verifier_address = verifier_address_str.parse::<Address>().map_err(|e| {
            ConfigError::InvalidVerifierAddress(format!("{verifier_address_str}: {e}"))
        })?;
        if verifier_address.is_zero() {
            return Err(ConfigError::InvalidVerifierAddress(
                "address cannot be zero".to_string(),
            ));
        }

        let config = Self {
            verifier_address,
            http_addr,
            db_poll_interval_secs,
            request_timeout_secs,
            verify: VerifyConfig::from_env()?,
            sanity_check_interval_secs: std::env::var("SANITY_CHECK_INTERVAL_SECS").ok().and_then(
                |s| {
                    let val = s.parse::<u64>().ok().unwrap_or(0);
                    if val == 0 { None } else { Some(val) }
                },
            ),
        };

        if config.http_addr.port() != 8080 {
            tracing::warn!(
                "Indexer is not running on port 8080, this may not work as expected when running dockerized (image exposes port 8080)"
            );
        }

        tracing::info!(
            "✔️ Http config loaded from env. Running on {}",
            config.http_addr
        );
        Ok(config)
    }
}

#[derive(Debug)]
pub struct IndexerConfig {
    pub start_block: u64,
    pub batch_size: u64,
    pub tree_max_block_age: u64,
    pub blockchain_poll_interval_ms: u64,
    pub max_concurrent_log_requests: usize,
}

impl IndexerConfig {
    pub fn from_env() -> Self {
        let batch_size = std::env::var("BATCH_SIZE")
            .ok()
            .and_then(|raw| match raw.parse::<u64>() {
                Ok(0) => {
                    tracing::warn!("BATCH_SIZE=0 is not allowed; defaulting to BATCH_SIZE=64");
                    None
                }
                Ok(value) => Some(value),
                Err(_) => {
                    tracing::warn!(
                        "Failed to parse BATCH_SIZE into u64; defaulting to BATCH_SIZE=64"
                    );
                    None
                }
            })
            .unwrap_or(64);

        let max_concurrent_log_requests = std::env::var("MAX_CONCURRENT_LOG_REQUESTS")
            .ok()
            .and_then(|raw| match raw.parse::<usize>() {
                Ok(0) => {
                    tracing::warn!("MAX_CONCURRENT_LOG_REQUESTS=0 is not allowed; defaulting to 1");
                    None
                }
                Ok(value) => Some(value),
                Err(_) => {
                    tracing::warn!(
                        "Failed to parse MAX_CONCURRENT_LOG_REQUESTS into usize; defaulting to 1"
                    );
                    None
                }
            })
            .unwrap_or(1);

        let config = Self {
            start_block: std::env::var("START_BLOCK")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0),
            batch_size,
            tree_max_block_age: std::env::var("TREE_MAX_BLOCK_AGE")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(1000),
            blockchain_poll_interval_ms: std::env::var("BLOCKCHAIN_POLL_INTERVAL_MS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(1000),
            max_concurrent_log_requests,
        };
        tracing::info!("✔️ Indexer config loaded from env");
        config
    }
}

#[derive(Debug, Clone)]
pub struct TreeCacheConfig {
    /// Path to mmap cache file (mandatory)
    pub cache_file_path: String,

    /// Depth of the Merkle tree (default: 30)
    pub tree_depth: usize,

    /// HttpOnly mode: interval in seconds to check for cache updates (default: 30)
    pub http_cache_refresh_interval_secs: u64,
}

impl TreeCacheConfig {
    pub fn from_env() -> Result<Self, ConfigError> {
        let cache_file_path =
            std::env::var("TREE_CACHE_FILE").map_err(|_| ConfigError::MissingTreeCacheFile)?;

        let config = Self {
            cache_file_path,
            tree_depth: std::env::var("TREE_DEPTH")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(30),
            http_cache_refresh_interval_secs: std::env::var(
                "TREE_HTTP_CACHE_REFRESH_INTERVAL_SECS",
            )
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(30),
        };

        tracing::info!(
            "✔️ Tree cache config loaded from env. Cache file: {}",
            config.cache_file_path
        );
        Ok(config)
    }
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("TREE_CACHE_FILE environment variable is required")]
    MissingTreeCacheFile,
    #[error("DATABASE_URL environment variable is required")]
    MissingDatabaseUrl,
    #[error("RPC_URL environment variable is required")]
    MissingRpcUrl,
    #[error("REGISTRY_ADDRESS environment variable is required")]
    MissingRegistryAddress,
    #[error(
        "invalid ENVIRONMENT: '{0}'. Valid options are: 'production', 'staging', or 'development'"
    )]
    InvalidEnvironment(String),
    #[error("invalid REGISTRY_ADDRESS: {0}")]
    InvalidRegistryAddress(String),
    #[error(
        "invalid RUN_MODE: '{0}'. Valid options are: 'indexer', 'indexer-only', 'http', 'http-only', 'both', or 'all'"
    )]
    InvalidRunMode(String),
    #[error("VERIFIER_ADDRESS is required when serving HTTP")]
    MissingVerifierAddress,
    #[error("invalid VERIFIER_ADDRESS: {0}")]
    InvalidVerifierAddress(String),
    #[error("invalid HTTP_ADDR: {0}")]
    InvalidHttpAddr(String),
    #[error("invalid DB_POLL_INTERVAL_SECS: {0}")]
    InvalidDbPollInterval(String),
    #[error("provider configuration error: {0}")]
    Provider(String),
    #[error("invalid billing configuration: {0}")]
    InvalidBillingConfig(String),
    #[error("invalid verification configuration: {0}")]
    InvalidVerifyConfig(String),
}

impl GlobalConfig {
    pub fn from_env() -> Result<Self, ConfigError> {
        let environment_str =
            std::env::var("ENVIRONMENT").unwrap_or_else(|_| "development".to_string());
        let environment = environment_str
            .parse()
            .map_err(|_| ConfigError::InvalidEnvironment(environment_str))?;

        let run_mode = RunMode::from_env()?;

        let db_url = std::env::var("DATABASE_URL").map_err(|_| ConfigError::MissingDatabaseUrl)?;

        let provider = ProviderCli::try_parse_from(["indexer"])
            .map_err(|e| ConfigError::Provider(e.to_string()))?
            .provider;
        if provider.http.is_empty() {
            return Err(ConfigError::MissingRpcUrl);
        }

        let registry_address_str =
            std::env::var("REGISTRY_ADDRESS").map_err(|_| ConfigError::MissingRegistryAddress)?;
        let registry_address = registry_address_str.parse::<Address>().map_err(|e| {
            ConfigError::InvalidRegistryAddress(format!("{}: {}", registry_address_str, e))
        })?;
        if registry_address.is_zero() {
            return Err(ConfigError::InvalidRegistryAddress(
                "address cannot be zero".to_string(),
            ));
        }

        let tree_cache = TreeCacheConfig::from_env()?;
        let billing = BillingConfig::from_env()?;

        Ok(Self {
            environment,
            run_mode,
            db_url,
            provider,
            registry_address,
            tree_cache,
            billing,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serial_test::serial;
    use std::env;

    const TEST_VERIFIER_ADDRESS: &str = "0x0000000000000000000000000000000000000001";

    /// Helper to set environment variable for test
    fn set_env(key: &str, value: &str) {
        unsafe {
            env::set_var(key, value);
        }
    }

    /// Clear all config-related environment variables
    fn clear_all_config_env() {
        unsafe {
            // Global config
            env::remove_var("ENVIRONMENT");
            env::remove_var("DATABASE_URL");
            env::remove_var("RPC_URL");
            env::remove_var("REGISTRY_ADDRESS");
            env::remove_var("RUN_MODE");

            // Provider args (parsed via clap)
            env::remove_var("WALLET_PRIVATE_KEY");
            env::remove_var("AWS_KMS_KEY_ID");
            env::remove_var("RPC_REQUESTS_PER_SECOND");
            env::remove_var("RPC_BURST_SIZE");
            env::remove_var("RPC_MAX_RETRIES");
            env::remove_var("RPC_INITIAL_BACKOFF_MS");
            env::remove_var("RPC_MAX_BACKOFF_MS");
            env::remove_var("RPC_TIMEOUT_SECS");

            // HTTP config
            env::remove_var("HTTP_ADDR");
            env::remove_var("VERIFIER_ADDRESS");
            env::remove_var("DB_POLL_INTERVAL_SECS");
            env::remove_var("REQUEST_TIMEOUT_SECS");
            env::remove_var("SANITY_CHECK_INTERVAL_SECS");
            env::remove_var("GROTH16_VERIFY_ENABLED");
            env::remove_var("PROVEKIT_VERIFY_ENABLED");
            env::remove_var("MAX_CONCURRENT_PROVEKIT_VERIFICATIONS");

            // Indexer config
            env::remove_var("START_BLOCK");
            env::remove_var("BATCH_SIZE");
            env::remove_var("BLOCKCHAIN_POLL_INTERVAL_MS");
            env::remove_var("MAX_CONCURRENT_LOG_REQUESTS");
            env::remove_var("TREE_MAX_BLOCK_AGE");

            // Tree cache config
            env::remove_var("TREE_CACHE_FILE");
            env::remove_var("TREE_DEPTH");
            env::remove_var("TREE_HTTP_CACHE_REFRESH_INTERVAL_SECS");

            // Billing config
            env::remove_var("BILLING_ADDRESS");
            env::remove_var("BILLING_START_BLOCK");
            env::remove_var("BILLING_CONFIRMATIONS");
            env::remove_var("BILLING_POLL_INTERVAL_SECS");
            env::remove_var("BILLING_MAX_SYNC_AGE_SECS");
        }
    }

    #[test]
    #[serial]
    fn test_billing_config_is_optional() {
        clear_all_config_env();
        assert_eq!(BillingConfig::from_env().unwrap(), None);
    }

    #[test]
    #[serial]
    fn test_billing_config_from_env() {
        clear_all_config_env();
        set_env(
            "BILLING_ADDRESS",
            "0x00000000000000000000000000000000000000b1",
        );
        set_env("BILLING_START_BLOCK", "1234");
        let address = "0x00000000000000000000000000000000000000b1"
            .parse()
            .unwrap();
        assert_eq!(
            BillingConfig::from_env().unwrap(),
            Some(BillingConfig {
                address,
                start_block: 1234,
                confirmations: BillingConfig::DEFAULT_CONFIRMATIONS,
                poll_interval: Duration::from_secs(BillingConfig::DEFAULT_POLL_INTERVAL_SECS),
                max_sync_age_secs: BillingConfig::DEFAULT_MAX_SYNC_AGE_SECS,
            })
        );

        set_env("BILLING_CONFIRMATIONS", "2");
        set_env("BILLING_POLL_INTERVAL_SECS", "3");
        set_env("BILLING_MAX_SYNC_AGE_SECS", "60");
        assert_eq!(
            BillingConfig::from_env().unwrap(),
            Some(BillingConfig {
                address,
                start_block: 1234,
                confirmations: 2,
                poll_interval: Duration::from_secs(3),
                max_sync_age_secs: 60,
            })
        );
    }

    #[test]
    #[serial]
    fn test_billing_config_rejects_invalid_values() {
        for (name, value) in [
            (
                "BILLING_ADDRESS",
                "0x0000000000000000000000000000000000000000",
            ),
            ("BILLING_START_BLOCK", "latest"),
            ("BILLING_POLL_INTERVAL_SECS", "0"),
            ("BILLING_MAX_SYNC_AGE_SECS", "10"),
        ] {
            clear_all_config_env();
            set_env(
                "BILLING_ADDRESS",
                "0x00000000000000000000000000000000000000b1",
            );
            set_env("BILLING_START_BLOCK", "0");
            set_env(name, value);
            assert!(
                matches!(
                    BillingConfig::from_env(),
                    Err(ConfigError::InvalidBillingConfig(_))
                ),
                "{name}={value} should be rejected"
            );
        }

        clear_all_config_env();
        set_env(
            "BILLING_ADDRESS",
            "0x00000000000000000000000000000000000000b1",
        );
        assert!(
            matches!(
                BillingConfig::from_env(),
                Err(ConfigError::InvalidBillingConfig(_))
            ),
            "BILLING_START_BLOCK should be required"
        );
    }

    #[test]
    fn test_environment_parsing() {
        let prod: Environment = "production".parse().unwrap();
        assert_eq!(prod, Environment::Production);

        let staging: Environment = "staging".parse().unwrap();
        assert_eq!(staging, Environment::Staging);

        let dev: Environment = "development".parse().unwrap();
        assert_eq!(dev, Environment::Development);
    }

    #[test]
    fn test_environment_parsing_case_insensitive() {
        let prod: Environment = "PRODUCTION".parse().unwrap();
        assert_eq!(prod, Environment::Production);

        let staging: Environment = "StAgInG".parse().unwrap();
        assert_eq!(staging, Environment::Staging);
    }

    #[test]
    fn test_invalid_environment_parsing() {
        let result: Result<Environment, _> = "invalid".parse();
        assert!(result.is_err());
    }

    #[test]
    #[serial]
    fn test_run_mode_from_env_indexer_only() {
        clear_all_config_env();

        set_env("RUN_MODE", "indexer");
        set_env("START_BLOCK", "100");
        set_env("TREE_CACHE_FILE", "/tmp/test_cache");

        let mode = RunMode::from_env().expect("Should load RunMode from env.");
        assert!(matches!(mode, RunMode::IndexerOnly { .. }));
    }

    #[test]
    #[serial]
    fn test_run_mode_from_env_http_only() {
        clear_all_config_env();
        set_env("VERIFIER_ADDRESS", TEST_VERIFIER_ADDRESS);

        set_env("RUN_MODE", "http");
        set_env("HTTP_ADDR", "127.0.0.1:8080");
        set_env("TREE_CACHE_FILE", "/tmp/test_cache");

        let mode = RunMode::from_env().expect("Should load RunMode from env.");
        assert!(matches!(mode, RunMode::HttpOnly { .. }));
    }

    #[test]
    #[serial]
    fn test_run_mode_from_env_both() {
        clear_all_config_env();
        set_env("VERIFIER_ADDRESS", TEST_VERIFIER_ADDRESS);

        set_env("RUN_MODE", "both");
        set_env("START_BLOCK", "100");
        set_env("HTTP_ADDR", "127.0.0.1:8080");
        set_env("TREE_CACHE_FILE", "/tmp/test_cache");

        let mode = RunMode::from_env().expect("Should load RunMode from env.");
        assert!(matches!(mode, RunMode::Both { .. }));
    }

    #[test]
    #[serial]
    fn test_run_mode_default() {
        clear_all_config_env();
        set_env("VERIFIER_ADDRESS", TEST_VERIFIER_ADDRESS);
        set_env("START_BLOCK", "100");
        set_env("HTTP_ADDR", "127.0.0.1:8080");
        set_env("TREE_CACHE_FILE", "/tmp/test_cache");

        let mode = RunMode::from_env().expect("Should load RunMode from env.");
        // Default should be "both"
        assert!(matches!(mode, RunMode::Both { .. }));
    }

    #[test]
    #[serial]
    fn test_run_mode_invalid() {
        clear_all_config_env();
        set_env("VERIFIER_ADDRESS", TEST_VERIFIER_ADDRESS);
        set_env("RUN_MODE", "invalid_mode");

        let result = RunMode::from_env();
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(err_msg.contains("invalid RUN_MODE") || err_msg.contains("Invalid"));
    }

    #[test]
    #[serial]
    fn test_http_config_defaults() {
        clear_all_config_env();
        set_env("VERIFIER_ADDRESS", TEST_VERIFIER_ADDRESS);

        set_env("TREE_CACHE_FILE", "/tmp/test_cache");

        let config = HttpConfig::from_env().expect("Should load HttpConfig from env.");

        assert_eq!(
            config.verifier_address,
            TEST_VERIFIER_ADDRESS.parse::<Address>().unwrap()
        );
        assert_eq!(config.http_addr.to_string(), "0.0.0.0:8080");
        assert_eq!(config.db_poll_interval_secs, 1);
        assert_eq!(config.request_timeout_secs, 10);
        assert_eq!(config.sanity_check_interval_secs, None);
        assert!(config.verify.groth16_enabled);
        assert!(config.verify.provekit_enabled);
    }

    #[test]
    #[serial]
    fn test_http_config_verify_flags() {
        clear_all_config_env();
        set_env("VERIFIER_ADDRESS", TEST_VERIFIER_ADDRESS);
        set_env("GROTH16_VERIFY_ENABLED", "false");
        set_env("PROVEKIT_VERIFY_ENABLED", "false");
        set_env("MAX_CONCURRENT_PROVEKIT_VERIFICATIONS", "3");
        let config = HttpConfig::from_env().unwrap();
        assert!(!config.verify.groth16_enabled);
        assert!(!config.verify.provekit_enabled);
        assert_eq!(config.verify.max_concurrent_provekit_verifications.get(), 3);

        for (name, raw) in [
            ("GROTH16_VERIFY_ENABLED", "1"),
            ("PROVEKIT_VERIFY_ENABLED", "yes"),
            ("MAX_CONCURRENT_PROVEKIT_VERIFICATIONS", "0"),
        ] {
            clear_all_config_env();
            set_env("VERIFIER_ADDRESS", TEST_VERIFIER_ADDRESS);
            set_env(name, raw);
            assert!(matches!(
                HttpConfig::from_env(),
                Err(ConfigError::InvalidVerifyConfig(_))
            ));
        }
    }

    #[test]
    #[serial]
    fn test_http_config_requires_valid_verifier_address() {
        clear_all_config_env();
        assert!(matches!(
            HttpConfig::from_env(),
            Err(ConfigError::MissingVerifierAddress)
        ));
        for address in ["invalid", "0x0000000000000000000000000000000000000000"] {
            set_env("VERIFIER_ADDRESS", address);
            assert!(matches!(
                HttpConfig::from_env(),
                Err(ConfigError::InvalidVerifierAddress(_))
            ));
        }
        set_env("RUN_MODE", "indexer");
        assert!(RunMode::from_env().is_ok());
    }

    #[test]
    #[serial]
    fn test_http_config_custom_values() {
        clear_all_config_env();
        set_env("VERIFIER_ADDRESS", TEST_VERIFIER_ADDRESS);

        set_env("TREE_CACHE_FILE", "/tmp/test_cache");
        set_env("HTTP_ADDR", "127.0.0.1:9000");
        set_env("DB_POLL_INTERVAL_SECS", "5");
        set_env("REQUEST_TIMEOUT_SECS", "30");
        set_env("SANITY_CHECK_INTERVAL_SECS", "60");

        let config = HttpConfig::from_env().expect("Should load HttpConfig from env.");

        assert_eq!(config.http_addr.to_string(), "127.0.0.1:9000");
        assert_eq!(config.db_poll_interval_secs, 5);
        assert_eq!(config.request_timeout_secs, 30);
        assert_eq!(config.sanity_check_interval_secs, Some(60));
    }

    #[test]
    #[serial]
    fn test_http_config_sanity_check_disabled_on_zero() {
        clear_all_config_env();
        set_env("VERIFIER_ADDRESS", TEST_VERIFIER_ADDRESS);

        set_env("TREE_CACHE_FILE", "/tmp/test_cache");
        set_env("SANITY_CHECK_INTERVAL_SECS", "0");

        let config = HttpConfig::from_env().expect("Should load HttpConfig from env.");
        assert_eq!(config.sanity_check_interval_secs, None);
    }

    #[test]
    #[serial]
    fn test_indexer_config_defaults() {
        clear_all_config_env();

        let config = IndexerConfig::from_env();

        assert_eq!(config.start_block, 0);
        assert_eq!(config.batch_size, 64);
        assert_eq!(config.tree_max_block_age, 1000);
        assert_eq!(config.blockchain_poll_interval_ms, 1000);
        assert_eq!(config.max_concurrent_log_requests, 1);
    }

    #[test]
    #[serial]
    fn test_indexer_config_custom_values() {
        clear_all_config_env();

        set_env("START_BLOCK", "12345");
        set_env("BATCH_SIZE", "128");
        set_env("TREE_MAX_BLOCK_AGE", "500");
        set_env("BLOCKCHAIN_POLL_INTERVAL_MS", "500");
        set_env("MAX_CONCURRENT_LOG_REQUESTS", "4");

        let config = IndexerConfig::from_env();

        assert_eq!(config.start_block, 12345);
        assert_eq!(config.batch_size, 128);
        assert_eq!(config.tree_max_block_age, 500);
        assert_eq!(config.blockchain_poll_interval_ms, 500);
        assert_eq!(config.max_concurrent_log_requests, 4);
    }

    #[test]
    #[serial]
    fn test_indexer_config_invalid_values_use_defaults() {
        clear_all_config_env();

        set_env("START_BLOCK", "invalid");
        set_env("BATCH_SIZE", "not_a_number");
        set_env("TREE_MAX_BLOCK_AGE", "not_a_number");

        let config = IndexerConfig::from_env();

        // Invalid values should fall back to defaults
        assert_eq!(config.start_block, 0);
        assert_eq!(config.batch_size, 64);
        assert_eq!(config.tree_max_block_age, 1000);
    }

    #[test]
    #[serial]
    fn test_global_config_environment_default() {
        clear_all_config_env();
        set_env("VERIFIER_ADDRESS", TEST_VERIFIER_ADDRESS);
        set_env("DATABASE_URL", "postgresql://localhost/test");
        set_env("RPC_URL", "http://localhost:8545");
        set_env(
            "REGISTRY_ADDRESS",
            "0x0000000000000000000000000000000000000001",
        );
        set_env("TREE_CACHE_FILE", "/tmp/test_cache");
        set_env("HTTP_ADDR", "127.0.0.1:8080");
        set_env("START_BLOCK", "0");

        let config = GlobalConfig::from_env().expect("Should load GlobalConfig from env.");

        // Verify all environment variables were loaded correctly
        assert_eq!(config.environment, Environment::Development);
        assert_eq!(config.db_url, "postgresql://localhost/test");
        assert!(!config.provider.http.is_empty());
        assert_eq!(
            config.registry_address.to_string(),
            "0x0000000000000000000000000000000000000001"
        );
        assert!(matches!(config.run_mode, RunMode::Both { .. }));
    }

    #[test]
    #[serial]
    fn test_global_config_missing_database_url() {
        clear_all_config_env();
        set_env("VERIFIER_ADDRESS", TEST_VERIFIER_ADDRESS);
        set_env("RPC_URL", "http://localhost:8545");
        set_env(
            "REGISTRY_ADDRESS",
            "0x0000000000000000000000000000000000000001",
        );
        set_env("TREE_CACHE_FILE", "/tmp/test_cache");

        let result = GlobalConfig::from_env();
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("DATABASE_URL"));
    }

    #[test]
    #[serial]
    fn test_global_config_missing_rpc_url() {
        clear_all_config_env();
        set_env("VERIFIER_ADDRESS", TEST_VERIFIER_ADDRESS);
        set_env("DATABASE_URL", "postgresql://localhost/test");
        set_env(
            "REGISTRY_ADDRESS",
            "0x0000000000000000000000000000000000000001",
        );
        set_env("TREE_CACHE_FILE", "/tmp/test_cache");

        let result = GlobalConfig::from_env();
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("RPC_URL"));
    }

    #[test]
    #[serial]
    fn test_global_config_missing_registry_address() {
        clear_all_config_env();
        set_env("VERIFIER_ADDRESS", TEST_VERIFIER_ADDRESS);
        set_env("DATABASE_URL", "postgresql://localhost/test");
        set_env("RPC_URL", "http://localhost:8545");
        set_env("TREE_CACHE_FILE", "/tmp/test_cache");

        let result = GlobalConfig::from_env();
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("REGISTRY_ADDRESS"));
    }

    #[test]
    #[serial]
    fn test_global_config_invalid_registry_address() {
        clear_all_config_env();
        set_env("VERIFIER_ADDRESS", TEST_VERIFIER_ADDRESS);
        set_env("DATABASE_URL", "postgresql://localhost/test");
        set_env("RPC_URL", "http://localhost:8545");
        set_env("TREE_CACHE_FILE", "/tmp/test_cache");

        for address in [
            "invalid_address",
            "0x0000000000000000000000000000000000000000",
        ] {
            set_env("REGISTRY_ADDRESS", address);
            assert!(matches!(
                GlobalConfig::from_env(),
                Err(ConfigError::InvalidRegistryAddress(_))
            ));
        }
    }

    #[test]
    #[serial]
    fn test_tree_cache_config_defaults() {
        clear_all_config_env();

        set_env("TREE_CACHE_FILE", "/tmp/test_cache");

        let config = super::TreeCacheConfig::from_env().unwrap();

        assert_eq!(config.cache_file_path, "/tmp/test_cache");
        assert_eq!(config.tree_depth, 30);
        assert_eq!(config.http_cache_refresh_interval_secs, 30);
    }

    #[test]
    #[serial]
    fn test_tree_cache_config_custom_values() {
        clear_all_config_env();

        set_env("TREE_CACHE_FILE", "/custom/path/cache");
        set_env("TREE_DEPTH", "20");
        set_env("TREE_HTTP_CACHE_REFRESH_INTERVAL_SECS", "60");

        let config = super::TreeCacheConfig::from_env().unwrap();

        assert_eq!(config.cache_file_path, "/custom/path/cache");
        assert_eq!(config.tree_depth, 20);
        assert_eq!(config.http_cache_refresh_interval_secs, 60);
    }

    #[test]
    #[serial]
    fn test_tree_cache_config_missing_required_field() {
        clear_all_config_env();

        let result = super::TreeCacheConfig::from_env();
        assert!(
            result.is_err(),
            "Should fail when TREE_CACHE_FILE is missing"
        );
    }

    #[test]
    #[serial]
    fn test_http_addr_parsing() {
        clear_all_config_env();
        set_env("VERIFIER_ADDRESS", TEST_VERIFIER_ADDRESS);

        // Valid formats
        set_env("TREE_CACHE_FILE", "/tmp/test_cache");
        set_env("HTTP_ADDR", "0.0.0.0:8080");
        let config = HttpConfig::from_env().expect("Should load HttpConfig from env.");
        assert_eq!(config.http_addr.to_string(), "0.0.0.0:8080");

        set_env("HTTP_ADDR", "127.0.0.1:3000");
        let config = HttpConfig::from_env().expect("Should load HttpConfig from env.");
        assert_eq!(config.http_addr.to_string(), "127.0.0.1:3000");
    }

    #[test]
    #[serial]
    fn test_http_addr_invalid_format() {
        clear_all_config_env();
        set_env("VERIFIER_ADDRESS", TEST_VERIFIER_ADDRESS);
        set_env("TREE_CACHE_FILE", "/tmp/test_cache");
        set_env("HTTP_ADDR", "invalid:address:format");

        let result = HttpConfig::from_env();
        assert!(result.is_err());
    }

    #[test]
    #[serial]
    fn test_batch_size_validation() {
        clear_all_config_env();

        // Very small batch size
        set_env("BATCH_SIZE", "1");
        let config = IndexerConfig::from_env();
        assert_eq!(config.batch_size, 1);

        // Very large batch size
        set_env("BATCH_SIZE", "10000");
        let config = IndexerConfig::from_env();
        assert_eq!(config.batch_size, 10000);

        // Zero is invalid and should fall back to the default.
        set_env("BATCH_SIZE", "0");
        let config = IndexerConfig::from_env();
        assert_eq!(config.batch_size, 64);
    }

    #[test]
    #[serial]
    fn test_max_concurrent_log_requests_validation() {
        clear_all_config_env();

        set_env("MAX_CONCURRENT_LOG_REQUESTS", "8");
        let config = IndexerConfig::from_env();
        assert_eq!(config.max_concurrent_log_requests, 8);

        set_env("MAX_CONCURRENT_LOG_REQUESTS", "0");
        let config = IndexerConfig::from_env();
        assert_eq!(config.max_concurrent_log_requests, 1);
    }

    #[test]
    #[serial]
    fn test_zero_start_block() {
        clear_all_config_env();

        set_env("START_BLOCK", "0");
        let config = IndexerConfig::from_env();
        assert_eq!(config.start_block, 0);
    }
}
