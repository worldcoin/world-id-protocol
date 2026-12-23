use ::alloy::{
    network::{Network, TransactionBuilder},
    providers::{
        Provider, SendableTx,
        fillers::{FillerControlFlow, TxFiller},
    },
    transports::{RpcError, TransportError, TransportResult},
};
use thiserror::Error;

/// Fallback gas limit used when `eth_estimateGas` returns a JSON-RPC error
/// because the transaction would revert on-chain.
///
/// The fallback only needs to cover the cost of a basic revert while still
/// allowing the transaction to be submitted to avoid nonce gaps.
pub(crate) const GAS_ESTIMATION_FALLBACK: u64 = 500_000;

const GAS_ESTIMATION_MARGIN_NUMERATOR: u64 = 120;
const GAS_ESTIMATION_MARGIN_DENOMINATOR: u64 = 100;

/// The gas limit to send a transaction with for an `eth_estimateGas` estimate: the estimate plus a
/// 20% margin.
pub const fn gas_limit_with_margin(estimate: u64) -> u64 {
    estimate.saturating_mul(GAS_ESTIMATION_MARGIN_NUMERATOR) / GAS_ESTIMATION_MARGIN_DENOMINATOR
}

/// A transaction needs a higher gas limit than the provider's maximum, so it is not sent.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[error("transaction needs a gas limit of {gas_limit}, above the maximum of {max_gas_limit}")]
pub struct GasLimitExceeded {
    pub gas_limit: u64,
    pub max_gas_limit: u64,
}

impl GasLimitExceeded {
    /// Returns the [`GasLimitExceeded`] that failed filling a transaction, if that is what `error`
    /// is.
    pub fn from_transport_error(error: &TransportError) -> Option<&Self> {
        match error {
            RpcError::LocalUsageError(source) => source.downcast_ref(),
            _ => None,
        }
    }
}

/// A transaction filler that populates missing gas limits via
/// `eth_estimateGas`, with a fallback when estimation fails.
///
/// Two error cases are handled differently:
///
/// - **Execution revert** (`eth_estimateGas` returned a JSON-RPC `ErrorResp`
///   because the transaction would fail on-chain): the filler uses
///   [`GAS_ESTIMATION_FALLBACK`] and logs a warning, allowing the transaction
///   to be submitted so the revert is recorded and nonce gaps are avoided.
///
/// - **Transport / RPC error** (network failure, timeout, malformed response,
///   etc.): the error is propagated to the caller so it can be retried or
///   surfaced appropriately.
///
/// With a `max_gas_limit`, the gas limit never exceeds it: the fallback is lowered to it, and a
/// transaction whose estimate with margin is above it fails with [`GasLimitExceeded`] instead of
/// being sent with a gas limit it would likely run out of.
///
/// This filler only sets `gas_limit`, leaving gas price / fee fields to the
/// standard alloy `GasFiller`.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct GasEstimateWithFallbackFiller {
    max_gas_limit: Option<u64>,
}

impl GasEstimateWithFallbackFiller {
    pub(crate) const fn new(max_gas_limit: Option<u64>) -> Self {
        Self { max_gas_limit }
    }

    fn fallback(&self) -> u64 {
        self.max_gas_limit.map_or(GAS_ESTIMATION_FALLBACK, |max| {
            max.min(GAS_ESTIMATION_FALLBACK)
        })
    }
}

impl<N> TxFiller<N> for GasEstimateWithFallbackFiller
where
    N: Network,
    N::TransactionRequest: TransactionBuilder,
{
    type Fillable = u64;

    fn status(&self, tx: &N::TransactionRequest) -> FillerControlFlow {
        if tx.gas_limit().is_some() {
            FillerControlFlow::Finished
        } else {
            FillerControlFlow::Ready
        }
    }

    fn fill_sync(&self, _tx: &mut SendableTx<N>) {}

    async fn prepare<P>(
        &self,
        provider: &P,
        tx: &N::TransactionRequest,
    ) -> TransportResult<Self::Fillable>
    where
        P: Provider<N>,
    {
        let gas_limit = match provider.estimate_gas(tx.clone()).await {
            Ok(estimate) => {
                let gas_limit = gas_limit_with_margin(estimate);
                if let Some(max_gas_limit) = self.max_gas_limit
                    && gas_limit > max_gas_limit
                {
                    tracing::warn!(
                        estimate,
                        gas_limit,
                        max_gas_limit,
                        "transaction needs a gas limit above the maximum, not sending it"
                    );
                    return Err(RpcError::local_usage(GasLimitExceeded {
                        gas_limit,
                        max_gas_limit,
                    }));
                }
                gas_limit
            }
            // JSON-RPC error: the node ran the transaction and it reverted.
            // Use the fallback so we can still submit and record the failure.
            Err(RpcError::ErrorResp(error)) => {
                let gas_limit = self.fallback();
                tracing::warn!(
                    %error,
                    gas_limit,
                    "eth_estimateGas returned an execution error, \
                     transaction will likely revert — using fallback gas limit"
                );
                gas_limit
            }
            // Transport / infrastructure error: propagate so the caller can
            // retry or surface the failure.
            Err(error) => return Err(error),
        };

        Ok(gas_limit)
    }

    async fn fill(
        &self,
        gas_limit: Self::Fillable,
        mut tx: SendableTx<N>,
    ) -> TransportResult<SendableTx<N>> {
        if let Some(builder) = tx.as_mut_builder() {
            builder.set_gas_limit(gas_limit);
        }

        Ok(tx)
    }
}

#[cfg(test)]
mod tests {
    use ::alloy::{
        network::{Ethereum, TransactionBuilder},
        providers::{
            ProviderBuilder,
            fillers::{FillerControlFlow, TxFiller},
        },
        rpc::types::TransactionRequest,
        transports::mock::Asserter,
    };

    use super::{GAS_ESTIMATION_FALLBACK, GasEstimateWithFallbackFiller, GasLimitExceeded};

    fn gas_limit_of(tx: ::alloy::providers::SendableTx<Ethereum>) -> u64 {
        tx.try_into_request()
            .unwrap()
            .gas
            .expect("gas limit should be set")
    }

    #[test]
    fn status_is_finished_when_gas_limit_is_already_set() {
        let tx = TransactionRequest::default().with_gas_limit(123_456);
        assert_eq!(
            <GasEstimateWithFallbackFiller as TxFiller<Ethereum>>::status(
                &GasEstimateWithFallbackFiller::default(),
                &tx,
            ),
            FillerControlFlow::Finished
        );
    }

    #[tokio::test]
    async fn scales_estimated_gas_limit_by_twenty_percent() {
        let asserter = Asserter::new();
        asserter.push_success(&210_000u64);

        let provider = ProviderBuilder::default()
            .filler(GasEstimateWithFallbackFiller::default())
            .connect_mocked_client(asserter.clone());

        let filled_tx = provider.fill(TransactionRequest::default()).await.unwrap();

        assert_eq!(gas_limit_of(filled_tx), 252_000);
        assert!(
            asserter.read_q().is_empty(),
            "all mock responses should be used"
        );
    }

    #[tokio::test]
    async fn falls_back_on_execution_revert_error() {
        let asserter = Asserter::new();
        // push_failure_msg pushes a JSON-RPC ErrorPayload → RpcError::ErrorResp
        asserter.push_failure_msg("execution reverted");

        let provider = ProviderBuilder::default()
            .filler(GasEstimateWithFallbackFiller::default())
            .connect_mocked_client(asserter.clone());

        let filled_tx = provider.fill(TransactionRequest::default()).await.unwrap();

        assert_eq!(gas_limit_of(filled_tx), GAS_ESTIMATION_FALLBACK);
        assert!(
            asserter.read_q().is_empty(),
            "all mock responses should be used"
        );
    }

    #[tokio::test]
    async fn propagates_transport_error() {
        let asserter = Asserter::new();
        // Empty asserter queue → MockTransport returns TransportErrorKind::Custom
        // which surfaces as RpcError::Transport — not ErrorResp.

        let provider = ProviderBuilder::default()
            .filler(GasEstimateWithFallbackFiller::default())
            .connect_mocked_client(asserter.clone());

        let result: Result<::alloy::providers::SendableTx<Ethereum>, _> =
            provider.fill(TransactionRequest::default()).await;

        assert!(
            result.is_err(),
            "transport errors must be propagated, not swallowed"
        );
    }

    #[tokio::test]
    async fn rejects_estimate_above_max_gas_limit() {
        let asserter = Asserter::new();
        asserter.push_success(&210_000u64);

        let provider = ProviderBuilder::default()
            .filler(GasEstimateWithFallbackFiller::new(Some(251_999)))
            .connect_mocked_client(asserter.clone());

        let error = provider
            .fill(TransactionRequest::default())
            .await
            .map(gas_limit_of)
            .expect_err("a gas limit above the maximum must not be filled");

        assert_eq!(
            GasLimitExceeded::from_transport_error(&error),
            Some(&GasLimitExceeded {
                gas_limit: 252_000,
                max_gas_limit: 251_999,
            })
        );
    }

    #[tokio::test]
    async fn fills_estimate_at_max_gas_limit() {
        let asserter = Asserter::new();
        asserter.push_success(&210_000u64);

        let provider = ProviderBuilder::default()
            .filler(GasEstimateWithFallbackFiller::new(Some(252_000)))
            .connect_mocked_client(asserter.clone());

        let filled_tx = provider.fill(TransactionRequest::default()).await.unwrap();

        assert_eq!(gas_limit_of(filled_tx), 252_000);
    }

    #[tokio::test]
    async fn fallback_never_exceeds_max_gas_limit() {
        let asserter = Asserter::new();
        asserter.push_failure_msg("execution reverted");

        let provider = ProviderBuilder::default()
            .filler(GasEstimateWithFallbackFiller::new(Some(100_000)))
            .connect_mocked_client(asserter.clone());

        let filled_tx = provider.fill(TransactionRequest::default()).await.unwrap();

        assert_eq!(gas_limit_of(filled_tx), 100_000);
    }
}
