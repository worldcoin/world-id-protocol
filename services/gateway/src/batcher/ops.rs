//! Operations batcher for insert/remove/recover/update operations.
//!
//! This batcher collects operations and submits them via Multicall3. Before sending, it simulates
//! the batch with `allowFailure` set, so an operation that reverts (for example one claiming an
//! authenticator address an earlier operation in the batch, or another transaction, already took)
//! fails on its own instead of reverting the whole batch. Gas estimation is handled by the
//! `GasEstimateWithFallbackFiller` in the shared provider stack.

use std::sync::Arc;

use alloy::{
    primitives::{Address, Bytes, address},
    providers::DynProvider,
};
use tokio::sync::mpsc;
use world_id_registries::world_id::WorldIdRegistry::WorldIdRegistryInstance;

use crate::request_tracker::BacklogScope;

use super::{
    BatchSend, BatchSubmitStrategy, BatcherEnvelope, GenericBatcherRunner, PendingBatchTx,
    RejectedRequest,
};

pub(super) const MULTICALL3_ADDR: Address = address!("0xca11bde05977b3631167028862be2a173976ca11");

alloy::sol! {
    #[allow(missing_docs)]
    #[sol(rpc)]
    contract Multicall3 {
        struct Call3 { address target; bool allowFailure; bytes callData; }
        struct Result { bool success; bytes returnData; }
        function aggregate3(Call3[] calldata calls) payable returns (Result[] memory returnData);
    }
}

#[derive(Clone)]
pub struct OpsBatcherHandle {
    pub tx: mpsc::Sender<OpsEnvelope>,
}

/// Envelope for ops batcher containing pre-computed calldata for a single
/// registry operation.
#[derive(Debug)]
pub struct OpsEnvelope {
    pub id: String,
    pub calldata: Bytes,
}

impl BatcherEnvelope for OpsEnvelope {
    fn request_id(&self) -> &str {
        &self.id
    }
}

pub(crate) struct OpsStrategy {
    /// The gateway's signer, the sender of the batch transactions.
    sender: Address,
}

impl OpsStrategy {
    pub(crate) const fn new(sender: Address) -> Self {
        Self { sender }
    }
}

impl BatchSubmitStrategy<OpsEnvelope> for OpsStrategy {
    fn batch_type(&self) -> &'static str {
        "ops"
    }

    fn backlog_scope(&self) -> BacklogScope {
        BacklogScope::Ops
    }

    async fn send_batch(
        &self,
        registry: &WorldIdRegistryInstance<Arc<DynProvider>>,
        batch: Vec<OpsEnvelope>,
    ) -> BatchSend {
        let mc = Multicall3::new(MULTICALL3_ADDR, registry.provider().clone());
        let calls = |batch: &[OpsEnvelope], allow_failure: bool| -> Vec<Multicall3::Call3> {
            batch
                .iter()
                .map(|envelope| Multicall3::Call3 {
                    target: *registry.address(),
                    allowFailure: allow_failure,
                    callData: envelope.calldata.clone(),
                })
                .collect()
        };

        let simulated = mc
            .aggregate3(calls(&batch, true))
            .from(self.sender)
            .call()
            .await;
        let results = match simulated {
            Ok(results) => results,
            Err(error) => {
                return BatchSend {
                    rejected: Vec::new(),
                    outcome: Err(error),
                };
            }
        };
        let (batch, rejected) = drop_failed(batch, &results);
        if batch.is_empty() {
            return BatchSend {
                rejected,
                outcome: Ok(None),
            };
        }

        // Calls that fail now revert the whole batch, so its receipt status is each call's
        // outcome. No explicit gas limit: the GasEstimateWithFallbackFiller estimates the batch.
        let sent = mc.aggregate3(calls(&batch, false)).send().await;
        BatchSend {
            rejected,
            outcome: sent.map(|builder| Some(PendingBatchTx::new(builder))),
        }
    }
}

/// Splits `batch` into the operations that succeeded in simulation and rejections for those that
/// failed.
///
/// A failed call's state changes are rolled back, so the operations after it ran as if it was not
/// in the batch: the survivors, in order, succeed together.
fn drop_failed(
    batch: Vec<OpsEnvelope>,
    results: &[Multicall3::Result],
) -> (Vec<OpsEnvelope>, Vec<RejectedRequest>) {
    if results.len() != batch.len() {
        tracing::error!(
            batch_size = batch.len(),
            results = results.len(),
            "Multicall3 simulation returned a result count that does not match the batch; sending it unfiltered"
        );
        return (batch, Vec::new());
    }

    let mut kept = Vec::with_capacity(batch.len());
    let mut rejected = Vec::new();
    for (envelope, result) in batch.into_iter().zip(results) {
        if result.success {
            kept.push(envelope);
        } else {
            let error = format!(
                "operation reverted in batch simulation, data: \"{}\"",
                result.returnData
            );
            rejected.push(RejectedRequest::reverted(envelope.id, error));
        }
    }
    (kept, rejected)
}

pub type OpsBatcherRunner = GenericBatcherRunner<OpsEnvelope, OpsStrategy>;

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use alloy::{
        network::{EthereumWallet, TransactionBuilder as _},
        primitives::U256,
        providers::{Provider as _, ProviderBuilder},
        rpc::types::TransactionRequest,
        signers::local::PrivateKeySigner,
        sol_types::Eip712Domain,
    };
    use tokio::sync::Mutex;
    use world_id_primitives::api_types::{
        GatewayErrorCode, GatewayRequestKind, GatewayRequestState,
    };
    use world_id_registries::world_id::{domain, sign_insert_authenticator};
    use world_id_test_utils::anvil::TestAnvil;

    use super::*;
    use crate::{
        RequestTracker,
        batcher::{claim_requests, send_claimed},
    };

    const COMMITMENT: u64 = 100;

    struct Harness {
        anvil: TestAnvil,
        registry: WorldIdRegistryInstance<Arc<DynProvider>>,
        domain: Eip712Domain,
        tracker: RequestTracker,
        _redis: testcontainers_modules::testcontainers::ContainerAsync<
            testcontainers_modules::redis::Redis,
        >,
        /// Authenticator of the account at leaf `i + 1`.
        owners: Vec<PrivateKeySigner>,
    }

    impl Harness {
        async fn new(accounts: u64) -> Self {
            let anvil = TestAnvil::spawn_auto_mine_with_multicall3().await.unwrap();
            let deployer = anvil.signer(0).unwrap();
            let address = anvil
                .deploy_world_id_registry_v2(deployer.clone())
                .await
                .unwrap();
            let mut owners = Vec::new();
            for seed in 1..=accounts {
                let owner = PrivateKeySigner::random();
                anvil
                    .create_account(
                        address,
                        deployer.clone(),
                        owner.address(),
                        U256::from(seed),
                        U256::from(COMMITMENT),
                    )
                    .await;
                owners.push(owner);
            }
            let provider = ProviderBuilder::new()
                .wallet(EthereumWallet::from(deployer))
                .connect(anvil.endpoint())
                .await
                .unwrap()
                .erased();
            let chain_id = provider.get_chain_id().await.unwrap();
            let (_redis, redis_url) = world_id_test_utils::redis_testcontainer().await.unwrap();
            Self {
                registry: WorldIdRegistryInstance::new(address, Arc::new(provider)),
                domain: domain(chain_id, address),
                tracker: RequestTracker::new(redis_url, None, 60).await,
                anvil,
                _redis,
                owners,
            }
        }

        fn sender(&self) -> Address {
            self.anvil.signer(0).unwrap().address()
        }

        /// Calldata inserting `new_address` as authenticator `pubkey_id` of the account at `leaf`.
        fn insert(&self, leaf: u64, new_address: Address, pubkey_id: u32, nonce: u64) -> Bytes {
            let new_pubkey = U256::from(1_000 + leaf);
            let new_commitment = U256::from(COMMITMENT + leaf);
            let signature = sign_insert_authenticator(
                &self.owners[leaf as usize - 1],
                leaf,
                new_address,
                pubkey_id,
                new_pubkey,
                new_commitment,
                U256::from(nonce),
                &self.domain,
            )
            .unwrap();
            self.registry
                .insertAuthenticator(
                    leaf,
                    new_address,
                    pubkey_id,
                    new_pubkey,
                    U256::from(COMMITMENT),
                    new_commitment,
                    Bytes::copy_from_slice(&signature.as_bytes()),
                    U256::from(nonce),
                )
                .calldata()
                .clone()
        }

        /// Sends `batch` the way the ops batcher does and waits until every request is terminal.
        async fn run(&self, batch: Vec<(&str, Bytes)>) -> Vec<GatewayRequestState> {
            let mut envelopes = Vec::new();
            for (id, calldata) in batch {
                self.tracker
                    .new_request_with_id(
                        id.to_string(),
                        GatewayRequestKind::InsertAuthenticator,
                        vec![],
                    )
                    .await
                    .unwrap();
                envelopes.push(OpsEnvelope {
                    id: id.to_string(),
                    calldata,
                });
            }
            let (envelopes, ids) = claim_requests(&self.tracker, "ops", envelopes)
                .await
                .unwrap();
            let strategy = OpsStrategy::new(self.sender());
            send_claimed(
                &self.tracker,
                &Mutex::new(()),
                "ops",
                ids.clone(),
                strategy.send_batch(&self.registry, envelopes),
            )
            .await;

            tokio::time::timeout(Duration::from_secs(30), async {
                loop {
                    let mut statuses = Vec::new();
                    for id in &ids {
                        statuses.push(self.tracker.snapshot(id).await.unwrap().status);
                    }
                    if statuses.iter().all(|status| {
                        matches!(
                            status,
                            GatewayRequestState::Finalized { .. }
                                | GatewayRequestState::Failed { .. }
                        )
                    }) {
                        return statuses;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .expect("requests did not reach a terminal state")
        }

        async fn nonce(&self, leaf: u64) -> u64 {
            self.registry
                .getSignatureNonce(leaf)
                .call()
                .await
                .unwrap()
                .to()
        }
    }

    fn error_code(status: &GatewayRequestState) -> Option<GatewayErrorCode> {
        match status {
            GatewayRequestState::Failed { error_code, .. } => error_code.clone(),
            _ => None,
        }
    }

    /// Two operations claiming the same fresh authenticator address and one whose account was
    /// changed on-chain after it was accepted fail on their own; the rest of the batch lands.
    #[tokio::test]
    async fn reverting_operations_fail_alone() {
        let harness = Harness::new(4).await;
        let fresh = PrivateKeySigner::random().address();

        let stale = harness.insert(3, PrivateKeySigner::random().address(), 2, 0);
        let front_run = harness.insert(3, PrivateKeySigner::random().address(), 1, 0);
        let other_replica = ProviderBuilder::new()
            .wallet(EthereumWallet::from(harness.anvil.signer(1).unwrap()))
            .connect(harness.anvil.endpoint())
            .await
            .unwrap();
        let receipt = other_replica
            .send_transaction(
                TransactionRequest::default()
                    .with_to(*harness.registry.address())
                    .with_input(front_run),
            )
            .await
            .unwrap()
            .get_receipt()
            .await
            .unwrap();
        assert!(receipt.status());

        let statuses = harness
            .run(vec![
                ("claims-fresh", harness.insert(1, fresh, 1, 0)),
                ("claims-fresh-again", harness.insert(2, fresh, 1, 0)),
                ("stale-nonce", stale),
                (
                    "unrelated",
                    harness.insert(4, PrivateKeySigner::random().address(), 1, 0),
                ),
            ])
            .await;

        assert!(matches!(statuses[0], GatewayRequestState::Finalized { .. }));
        assert!(
            matches!(
                error_code(&statuses[1]),
                Some(GatewayErrorCode::AuthenticatorAlreadyExists)
            ),
            "{:?}",
            statuses[1]
        );
        assert!(
            matches!(
                error_code(&statuses[2]),
                Some(GatewayErrorCode::MismatchedSignatureNonce)
            ),
            "{:?}",
            statuses[2]
        );
        assert!(matches!(statuses[3], GatewayRequestState::Finalized { .. }));
        assert_eq!(harness.nonce(1).await, 1);
        assert_eq!(harness.nonce(2).await, 0);
        assert_eq!(harness.nonce(3).await, 1);
        assert_eq!(harness.nonce(4).await, 1);
    }

    /// A batch whose every operation reverts fails them all without sending a transaction.
    #[tokio::test]
    async fn batch_of_reverting_operations_sends_nothing() {
        let harness = Harness::new(2).await;
        let provider = harness.registry.provider();
        let nonce_before = provider
            .get_transaction_count(harness.sender())
            .await
            .unwrap();

        let statuses = harness
            .run(vec![
                (
                    "a",
                    harness.insert(1, PrivateKeySigner::random().address(), 1, 5),
                ),
                (
                    "b",
                    harness.insert(2, PrivateKeySigner::random().address(), 1, 5),
                ),
            ])
            .await;

        for status in &statuses {
            assert!(
                matches!(
                    error_code(status),
                    Some(GatewayErrorCode::MismatchedSignatureNonce)
                ),
                "{:?}",
                status
            );
        }
        let nonce_after = provider
            .get_transaction_count(harness.sender())
            .await
            .unwrap();
        assert_eq!(nonce_before, nonce_after, "no transaction may be sent");
    }
}
