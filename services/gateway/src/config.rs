use std::net::SocketAddr;

use alloy::primitives::Address;
use clap::Parser;
use world_id_services_common::ProviderArgs;

use crate::error::{GatewayError, GatewayResult};

pub mod defaults {
    pub const MAX_CREATE_BATCH_SIZE: usize = 100;
    pub const MAX_OPS_BATCH_SIZE: usize = 10;
    /// Above a full create batch of single-authenticator accounts, about 12.7M gas.
    pub const MAX_TX_GAS_LIMIT: u64 = 15_000_000;
    pub const REQUEST_TIMEOUT_SECS: u64 = 10;
    pub const LISTEN_ADDR: &str = "0.0.0.0:8081";
    pub const SWEEPER_INTERVAL_SECS: u64 = 30;
    pub const STALE_QUEUED_THRESHOLD_SECS: u64 = 60;
    pub const STALE_SUBMITTED_THRESHOLD_SECS: u64 = 600;
}

/// WorldIDRegistry implementation version to use for gateway request routing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistryVersion {
    V1,
    V2,
    /// V2 plus a recovery nonce separate from authenticator management (Daybreak N6).
    V3,
}

impl RegistryVersion {
    /// Whether the registry uses WIP-102 Recovery Agent updates instead of the V1 timelock.
    pub const fn has_wip102(self) -> bool {
        !matches!(self, Self::V1)
    }
}

impl std::str::FromStr for RegistryVersion {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.to_ascii_lowercase().as_str() {
            "v1" => Ok(Self::V1),
            "v2" => Ok(Self::V2),
            "v3" => Ok(Self::V3),
            _ => Err(format!(
                "invalid registry version: {value}; expected v1, v2 or v3"
            )),
        }
    }
}

/// Batching configuration for transaction submission.
#[derive(Clone, Debug)]
pub struct BatcherConfig {
    pub max_create_batch_size: usize,
    pub max_ops_batch_size: usize,
    pub max_tx_gas_limit: u64,
}

impl Default for BatcherConfig {
    fn default() -> Self {
        Self {
            max_create_batch_size: defaults::MAX_CREATE_BATCH_SIZE,
            max_ops_batch_size: defaults::MAX_OPS_BATCH_SIZE,
            max_tx_gas_limit: defaults::MAX_TX_GAS_LIMIT,
        }
    }
}

/// Rate limiting configuration: at most `max_requests` per `window_secs`.
///
/// Per-leaf limits apply it as a sliding window; the global account creation
/// limit applies it as a token bucket of capacity `max_requests` refilled at
/// `max_requests / window_secs` tokens per second.
///
/// Both fields are always present — the optionality is expressed at the
/// call-site via `Option<RateLimitConfig>`.
#[derive(Clone, Debug)]
pub struct RateLimitConfig {
    pub window_secs: u64,
    pub max_requests: u64,
}

impl RateLimitConfig {
    fn from_args(window_secs: Option<u64>, max_requests: Option<u64>) -> Option<Self> {
        window_secs
            .zip(max_requests)
            .map(|(window_secs, max_requests)| Self {
                window_secs,
                max_requests,
            })
    }

    /// The window in milliseconds, saturating at `u64::MAX`.
    pub fn window_ms(&self) -> u64 {
        self.window_secs.saturating_mul(1000)
    }
}

/// Configuration for the orphan sweeper background task.
#[derive(Clone, Debug)]
pub struct OrphanSweeperConfig {
    pub interval_secs: u64,
    pub stale_queued_threshold_secs: u64,
    pub stale_submitted_threshold_secs: u64,
}

impl Default for OrphanSweeperConfig {
    fn default() -> Self {
        Self {
            interval_secs: defaults::SWEEPER_INTERVAL_SECS,
            stale_queued_threshold_secs: defaults::STALE_QUEUED_THRESHOLD_SECS,
            stale_submitted_threshold_secs: defaults::STALE_SUBMITTED_THRESHOLD_SECS,
        }
    }
}

/// Policy-driven batching configuration.
#[derive(Clone, Debug, clap::Args)]
pub struct BatchPolicyConfig {
    /// Re-evaluation cadence for policy decisions, in milliseconds.
    #[arg(long, env = "BATCH_REEVAL_MS", default_value = "1000")]
    pub reeval_ms: u64,

    /// Hard max wait for queued requests before forcing send, in seconds.
    #[arg(long, env = "BATCH_MAX_WAIT_SECS", default_value = "30")]
    pub max_wait_secs: u64,

    /// EMA alpha for base fee smoothing in [0, 1].
    #[arg(long, env = "BATCH_COST_EMA_ALPHA", default_value = "0.2")]
    pub cost_ema_alpha: f64,

    /// Cost pressure threshold: cost_score >= threshold is considered expensive.
    #[arg(long, env = "BATCH_COST_HIGH_RATIO", default_value = "1.2")]
    pub cost_high_ratio: f64,

    /// Backlog size where urgency size pressure reaches 1.0.
    #[arg(long, env = "BATCH_BACKLOG_HIGH_WATERMARK", default_value = "200")]
    pub backlog_high_watermark: usize,
}

impl Default for BatchPolicyConfig {
    fn default() -> Self {
        Self {
            reeval_ms: 1_000,
            max_wait_secs: 30,
            cost_ema_alpha: 0.2,
            cost_high_ratio: 1.2,
            backlog_high_watermark: 200,
        }
    }
}

#[derive(Clone, Debug, Parser)]
#[command(author, version, about, long_about = None)]
pub struct GatewayConfig {
    /// The address of the `WorldIDRegistry` contract
    #[arg(long, env = "REGISTRY_ADDRESS")]
    pub registry_addr: Address,

    /// Registry implementation version to use for request routing.
    #[arg(long, env = "REGISTRY_VERSION")]
    pub registry_version: RegistryVersion,

    /// The address of the WIP-107 `WorldIDBilling` contract. Unset, `/register-billing` is
    /// unavailable.
    #[arg(long, env = "BILLING_ADDRESS")]
    pub billing_addr: Option<Address>,

    /// The HTTP RPC endpoint to submit transactions
    #[command(flatten)]
    pub provider: ProviderArgs,

    /// Maximum batch size for create account requests
    #[arg(long, env = "MAX_CREATE_BATCH_SIZE", default_value_t = defaults::MAX_CREATE_BATCH_SIZE)]
    pub max_create_batch_size: usize,

    /// Maximum batch size for ops (insert/update/remove/recover) requests
    #[arg(long, env = "MAX_OPS_BATCH_SIZE", default_value_t = defaults::MAX_OPS_BATCH_SIZE)]
    pub max_ops_batch_size: usize,

    /// Highest gas limit of any transaction the gateway sends. Requests that would take a
    /// transaction above it are sent in a later one, or rejected if they need more alone.
    #[arg(long, env = "MAX_TX_GAS_LIMIT", default_value_t = defaults::MAX_TX_GAS_LIMIT)]
    pub max_tx_gas_limit: u64,

    /// HTTP request timeout in seconds
    #[arg(long, env = "REQUEST_TIMEOUT_SECS", default_value_t = defaults::REQUEST_TIMEOUT_SECS)]
    pub request_timeout_secs: u64,

    /// The address and port to listen for HTTP requests
    #[arg(long, env = "LISTEN_ADDR", default_value = defaults::LISTEN_ADDR)]
    pub listen_addr: SocketAddr,

    /// Redis URL for request storage (e.g. redis://localhost:6379)
    #[arg(long, env = "REDIS_URL")]
    pub redis_url: String,

    /// Rate limit window in seconds (sliding window). Requires --rate-limit-max-requests.
    #[arg(
        long = "rate-limit-window-secs",
        env = "RATE_LIMIT_WINDOW_SECS",
        requires = "rate_limit_max_requests"
    )]
    pub rate_limit_window_secs: Option<u64>,

    /// Maximum requests per leaf_index within the rate limit window. Requires --rate-limit-window-secs.
    #[arg(
        long = "rate-limit-max-requests",
        env = "RATE_LIMIT_MAX_REQUESTS",
        requires = "rate_limit_window_secs"
    )]
    pub rate_limit_max_requests: Option<u64>,

    /// Global account creation rate limit window in seconds (token bucket). Requires
    /// --create-account-rate-limit-max-requests.
    #[arg(
        long = "create-account-rate-limit-window-secs",
        env = "CREATE_ACCOUNT_RATE_LIMIT_WINDOW_SECS",
        requires = "create_account_rate_limit_max_requests"
    )]
    pub create_account_rate_limit_window_secs: Option<u64>,

    /// Maximum accounts created across all gateway replicas per window, also the largest
    /// allowed burst. Requires --create-account-rate-limit-window-secs.
    #[arg(
        long = "create-account-rate-limit-max-requests",
        env = "CREATE_ACCOUNT_RATE_LIMIT_MAX_REQUESTS",
        requires = "create_account_rate_limit_window_secs"
    )]
    pub create_account_rate_limit_max_requests: Option<u64>,

    /// How often the orphan sweeper runs, in seconds.
    #[arg(long, env = "ORPHAN_SWEEPER_INTERVAL_SECS", default_value_t = defaults::SWEEPER_INTERVAL_SECS)]
    pub sweeper_interval_secs: u64,

    #[command(flatten)]
    pub batch_policy: BatchPolicyConfig,

    /// Staleness threshold for Queued/Batching requests (seconds).
    #[arg(long, env = "STALE_QUEUED_THRESHOLD_SECS", default_value_t = defaults::STALE_QUEUED_THRESHOLD_SECS)]
    pub stale_queued_threshold_secs: u64,

    /// Staleness threshold for Submitted requests with no receipt (seconds).
    #[arg(long, env = "STALE_SUBMITTED_THRESHOLD_SECS", default_value_t = defaults::STALE_SUBMITTED_THRESHOLD_SECS)]
    pub stale_submitted_threshold_secs: u64,
}

impl GatewayConfig {
    pub fn from_env() -> GatewayResult<Self> {
        let config = Self::parse();
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> GatewayResult<()> {
        if self.provider.signer.signer_config().is_none() {
            return Err(GatewayError::Config(
                "exactly one of --wallet-private-key, --aws-kms-key-id, or \
                 --aws-kms-key-ids must be provided"
                    .to_string(),
            ));
        }

        if self.billing_addr == Some(Address::ZERO) {
            return Err(GatewayError::Config(
                "BILLING_ADDRESS must not be the zero address".to_string(),
            ));
        }

        if self.listen_addr.port() != 8080 {
            tracing::warn!(
                "Gateway is not running on port 8080, this may not work as expected when running dockerized (image exposes port 8080)"
            );
        }

        if !(0.0..=1.0).contains(&self.batch_policy.cost_ema_alpha) {
            return Err(GatewayError::Config(
                "BATCH_COST_EMA_ALPHA must be in the inclusive range [0, 1]".to_string(),
            ));
        }

        if self.batch_policy.reeval_ms == 0 {
            return Err(GatewayError::Config(
                "BATCH_REEVAL_MS must be greater than 0".to_string(),
            ));
        }

        if self.batch_policy.max_wait_secs == 0 {
            return Err(GatewayError::Config(
                "BATCH_MAX_WAIT_SECS must be greater than 0".to_string(),
            ));
        }

        let max_wait_ms = (self.batch_policy.max_wait_secs as u128) * 1000;
        if (self.batch_policy.reeval_ms as u128) > max_wait_ms {
            return Err(GatewayError::Config(
                "BATCH_REEVAL_MS must be less than or equal to BATCH_MAX_WAIT_SECS * 1000"
                    .to_string(),
            ));
        }

        if !self.batch_policy.cost_high_ratio.is_finite() {
            return Err(GatewayError::Config(
                "BATCH_COST_HIGH_RATIO must be a finite number".to_string(),
            ));
        }

        if self.batch_policy.cost_high_ratio <= 0.0 {
            return Err(GatewayError::Config(
                "BATCH_COST_HIGH_RATIO must be greater than 0".to_string(),
            ));
        }

        if self.batch_policy.backlog_high_watermark == 0 {
            return Err(GatewayError::Config(
                "BATCH_BACKLOG_HIGH_WATERMARK must be greater than 0".to_string(),
            ));
        }

        if self.max_tx_gas_limit == 0 {
            return Err(GatewayError::Config(
                "MAX_TX_GAS_LIMIT must be greater than 0".to_string(),
            ));
        }

        if let Some(limit) = self.create_account_rate_limit() {
            validate_create_account_rate_limit(&limit)?;
        }

        if self.sweeper().stale_queued_threshold_secs <= self.batch_policy.max_wait_secs {
            return Err(GatewayError::Config(
                "STALE_QUEUED_THRESHOLD_SECS must be greater than BATCH_MAX_WAIT_SECS".to_string(),
            ));
        }

        Ok(())
    }

    pub fn batcher(&self) -> BatcherConfig {
        BatcherConfig {
            max_create_batch_size: self.max_create_batch_size,
            max_ops_batch_size: self.max_ops_batch_size,
            max_tx_gas_limit: self.max_tx_gas_limit,
        }
    }

    pub fn rate_limit(&self) -> Option<RateLimitConfig> {
        RateLimitConfig::from_args(self.rate_limit_window_secs, self.rate_limit_max_requests)
    }

    pub fn create_account_rate_limit(&self) -> Option<RateLimitConfig> {
        RateLimitConfig::from_args(
            self.create_account_rate_limit_window_secs,
            self.create_account_rate_limit_max_requests,
        )
    }

    pub fn sweeper(&self) -> OrphanSweeperConfig {
        OrphanSweeperConfig {
            interval_secs: self.sweeper_interval_secs,
            stale_queued_threshold_secs: self.stale_queued_threshold_secs,
            stale_submitted_threshold_secs: self.stale_submitted_threshold_secs,
        }
    }
}

/// The token bucket keeps its level in Redis Lua numbers (doubles) as
/// `tokens * window_ms`, which stay exact up to 2^53.
fn validate_create_account_rate_limit(limit: &RateLimitConfig) -> GatewayResult<()> {
    const MAX_BUCKET_UNITS: u64 = 1 << 53;

    if limit.window_secs == 0 {
        return Err(GatewayError::Config(
            "CREATE_ACCOUNT_RATE_LIMIT_WINDOW_SECS must be greater than 0".to_string(),
        ));
    }
    if limit.max_requests == 0 {
        return Err(GatewayError::Config(
            "CREATE_ACCOUNT_RATE_LIMIT_MAX_REQUESTS must be greater than 0".to_string(),
        ));
    }
    let within_bounds = limit
        .window_ms()
        .checked_mul(limit.max_requests)
        .is_some_and(|units| units <= MAX_BUCKET_UNITS);
    if !within_bounds {
        return Err(GatewayError::Config(
            "CREATE_ACCOUNT_RATE_LIMIT_MAX_REQUESTS * CREATE_ACCOUNT_RATE_LIMIT_WINDOW_SECS * 1000 \
             must not exceed 2^53"
                .to_string(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::error::ErrorKind;
    /// Default Anvil test private key (account 0). This is a well-known
    /// development key, not a real secret.
    const TEST_PRIVATE_KEY: &str =
        "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

    const BASE_ARGS: &[&str] = &[
        "test",
        "--registry-addr",
        "0x0000000000000000000000000000000000000001",
        "--registry-version",
        "v1",
        "--rpc-url",
        "http://localhost:8545",
        "--redis-url",
        "redis://localhost:6379",
    ];

    fn parse_with_signer_args(signer_args: &[&str]) -> Result<GatewayConfig, clap::Error> {
        let args: Vec<&str> = BASE_ARGS
            .iter()
            .chain(signer_args.iter())
            .copied()
            .collect();
        GatewayConfig::try_parse_from(args)
    }

    fn parse_valid_config() -> GatewayConfig {
        parse_with_signer_args(&["--wallet-private-key", TEST_PRIVATE_KEY])
            .expect("valid config should parse")
    }

    #[test]
    fn registry_version_parses_v2() {
        let config = GatewayConfig::try_parse_from([
            "test",
            "--registry-addr",
            "0x0000000000000000000000000000000000000001",
            "--registry-version",
            "v2",
            "--rpc-url",
            "http://localhost:8545",
            "--redis-url",
            "redis://localhost:6379",
            "--wallet-private-key",
            TEST_PRIVATE_KEY,
        ])
        .expect("valid config should parse");
        assert_eq!(config.registry_version, RegistryVersion::V2);
    }

    #[test]
    fn registry_version_parses_v3() {
        assert_eq!("V3".parse(), Ok(RegistryVersion::V3));
        assert!(RegistryVersion::V3.has_wip102());
        assert!(!RegistryVersion::V1.has_wip102());
    }

    #[test]
    fn registry_version_is_required() {
        let result = GatewayConfig::try_parse_from([
            "test",
            "--registry-addr",
            "0x0000000000000000000000000000000000000001",
            "--rpc-url",
            "http://localhost:8545",
            "--redis-url",
            "redis://localhost:6379",
            "--wallet-private-key",
            TEST_PRIVATE_KEY,
        ]);
        assert!(result.is_err());
        assert_eq!(
            result.unwrap_err().kind(),
            ErrorKind::MissingRequiredArgument
        );
    }

    #[test]
    fn test_both_options_fails() {
        let result = parse_with_signer_args(&[
            "--wallet-private-key",
            "0xdeadbeef",
            "--aws-kms-key-id",
            "my-key-id",
        ]);
        assert!(result.is_err());

        let err = result.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ArgumentConflict);
    }

    #[test]
    fn test_neither_option_fails_validation() {
        let config = parse_with_signer_args(&[]).expect("clap parsing should succeed");
        let result = config.validate();
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("wallet-private-key") || err.contains("aws-kms-key-id"),
            "error should mention signer options: {err}"
        );
    }

    #[test]
    fn rate_limit_disabled_when_omitted() {
        let config = parse_with_signer_args(&[]).expect("clap parsing should succeed");
        assert!(config.rate_limit().is_none());
    }

    #[test]
    fn rate_limit_enabled_when_both_provided() {
        let config = parse_with_signer_args(&[
            "--rate-limit-window-secs",
            "60",
            "--rate-limit-max-requests",
            "100",
        ])
        .expect("clap parsing should succeed");
        let rl = config.rate_limit().expect("rate_limit should be Some");
        assert_eq!(rl.window_secs, 60);
        assert_eq!(rl.max_requests, 100);
    }

    #[test]
    fn rate_limit_rejects_only_window() {
        let result = parse_with_signer_args(&["--rate-limit-window-secs", "60"]);
        assert!(result.is_err(), "providing only window_secs should fail");
    }

    #[test]
    fn rate_limit_rejects_only_max_requests() {
        let result = parse_with_signer_args(&["--rate-limit-max-requests", "100"]);
        assert!(result.is_err(), "providing only max_requests should fail");
    }

    #[test]
    fn create_account_rate_limit_disabled_when_omitted() {
        let config = parse_valid_config();
        assert!(config.create_account_rate_limit().is_none());
        config.validate().expect("default config should validate");
    }

    #[test]
    fn create_account_rate_limit_enabled_when_both_provided() {
        let config = parse_with_signer_args(&[
            "--wallet-private-key",
            TEST_PRIVATE_KEY,
            "--create-account-rate-limit-window-secs",
            "3600",
            "--create-account-rate-limit-max-requests",
            "1000",
        ])
        .expect("clap parsing should succeed");
        config.validate().expect("config should validate");
        let limit = config
            .create_account_rate_limit()
            .expect("create_account_rate_limit should be Some");
        assert_eq!(limit.window_secs, 3600);
        assert_eq!(limit.max_requests, 1000);
        assert!(config.rate_limit().is_none());
    }

    #[test]
    fn create_account_rate_limit_requires_both_flags() {
        for args in [
            ["--create-account-rate-limit-window-secs", "60"],
            ["--create-account-rate-limit-max-requests", "100"],
        ] {
            let err = parse_with_signer_args(&args).expect_err("a single flag should fail");
            assert_eq!(err.kind(), ErrorKind::MissingRequiredArgument);
        }
    }

    #[test]
    fn create_account_rate_limit_rejects_zero_and_overflowing_values() {
        for (window_secs, max_requests, expected) in [
            (
                0,
                100,
                "CREATE_ACCOUNT_RATE_LIMIT_WINDOW_SECS must be greater than 0",
            ),
            (
                60,
                0,
                "CREATE_ACCOUNT_RATE_LIMIT_MAX_REQUESTS must be greater than 0",
            ),
            (604_800, 100_000_000, "must not exceed 2^53"),
            (u64::MAX, 1, "must not exceed 2^53"),
        ] {
            let mut config = parse_valid_config();
            config.create_account_rate_limit_window_secs = Some(window_secs);
            config.create_account_rate_limit_max_requests = Some(max_requests);

            let err = config.validate().expect_err("config should be rejected");
            assert!(
                err.to_string().contains(expected),
                "unexpected error: {err}"
            );
        }
    }

    #[test]
    fn max_tx_gas_limit_defaults_and_parses() {
        let config = parse_valid_config();
        assert_eq!(config.max_tx_gas_limit, defaults::MAX_TX_GAS_LIMIT);
        assert_eq!(
            config.batcher().max_tx_gas_limit,
            defaults::MAX_TX_GAS_LIMIT
        );

        let config = parse_with_signer_args(&[
            "--wallet-private-key",
            TEST_PRIVATE_KEY,
            "--max-tx-gas-limit",
            "2000000",
        ])
        .expect("clap parsing should succeed");
        config.validate().expect("config should validate");
        assert_eq!(config.batcher().max_tx_gas_limit, 2_000_000);
    }

    #[test]
    fn max_tx_gas_limit_must_be_positive() {
        let mut config = parse_valid_config();
        config.max_tx_gas_limit = 0;

        let err = config.validate().expect_err("config should be rejected");
        assert!(err.to_string().contains("MAX_TX_GAS_LIMIT"), "{err}");
    }

    #[test]
    fn test_reeval_ms_must_not_exceed_max_wait_ms() {
        let mut config = parse_valid_config();
        config.batch_policy.max_wait_secs = 30;
        config.batch_policy.reeval_ms = 31_000;

        let result = config.validate();
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("BATCH_REEVAL_MS"));
    }

    #[test]
    fn test_cost_high_ratio_must_be_finite() {
        let mut config = parse_valid_config();
        config.batch_policy.cost_high_ratio = f64::NAN;

        let result = config.validate();
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("BATCH_COST_HIGH_RATIO"));
        assert!(err.contains("finite"));
    }

    #[test]
    fn test_stale_queued_threshold_must_exceed_max_wait_secs() {
        let mut config = parse_valid_config();
        config.batch_policy.max_wait_secs = 30;
        config.stale_queued_threshold_secs = 30;

        let result = config.validate();
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("STALE_QUEUED_THRESHOLD_SECS"));
    }
}
