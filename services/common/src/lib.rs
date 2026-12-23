//! Common utilities and types shared across multiple services.
pub mod alloy;
pub mod axum;

pub use self::{
    alloy::{
        provider::{
            ProviderArgs, ProviderError, ProviderResult, ProviderWallet, SignerArgs, SignerConfig,
        },
        provider_layers::{
            METRICS_RPC_ENDPOINT_LATENCY_MS, METRICS_RPC_ENDPOINT_REQUESTS, RetryConfig,
            describe_provider_transport_metrics,
        },
        tx_fillers::{GasLimitExceeded, gas_limit_with_margin},
    },
    axum::server_layers::{
        Deprecation, DeprecationLayer, DeprecationService, METRICS_DEPRECATED_ENDPOINT_REQUESTS,
        METRICS_HTTP_LATENCY_MS, V1RecoveryAgentMethodsDeprecation,
        V1RecoveryAgentMethodsDeprecationLayer, cors_layer, describe_deprecated_endpoint_metrics,
        describe_http_request_metrics, request_latency_middleware, timeout_layer, trace_layer,
    },
};

// Re-export alloy NonceManager trait so downstream crates can implement it
// without taking a direct alloy dependency on the filler internals.
pub use ::alloy::providers::fillers::NonceManager;
