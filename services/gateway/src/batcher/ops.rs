//! Operations batcher for insert/remove/recover/update operations.
//!
//! This batcher collects operations and submits them via Multicall3. Before sending, it simulates
//! the batch with `allowFailure` set, so an operation that reverts (for example one claiming an
//! authenticator address an earlier operation in the batch, or another transaction, already took)
//! fails on its own instead of reverting the whole batch. The operations left are then sent with
//! their estimated gas limit, deferring the ones that would take it above the maximum.

use std::sync::Arc;

use alloy::{
    primitives::{Address, Bytes, address},
    providers::DynProvider,
};
use tokio::{sync::mpsc, time::Instant};
use world_id_registries::world_id::WorldIdRegistry::WorldIdRegistryInstance;
use world_id_services_common::gas_limit_with_margin;

use crate::request_tracker::BacklogScope;

use super::{
    BatchSend, BatchSubmitStrategy, BatcherEnvelope, GasLimiter, GenericBatcherRunner,
    PendingBatchTx, RejectedRequest, fit_gas_limit,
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
    /// Sent in a transaction of its own.
    pub isolated: bool,
}

impl BatcherEnvelope for OpsEnvelope {
    fn request_id(&self) -> &str {
        &self.id
    }

    fn isolated(&self) -> bool {
        self.isolated
    }
}

pub(crate) struct OpsStrategy {
    /// The gateway's signer, the sender of the batch transactions.
    sender: Address,
    max_gas_limit: u64,
}

impl OpsStrategy {
    pub(crate) const fn new(sender: Address, max_gas_limit: u64) -> Self {
        Self {
            sender,
            max_gas_limit,
        }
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
    ) -> BatchSend<OpsEnvelope> {
        let multicall = BatchMulticall {
            mc: Multicall3::new(MULTICALL3_ADDR, registry.provider().clone()),
            registry: *registry.address(),
            sender: self.sender,
        };

        let started = Instant::now();
        let simulated = multicall.aggregate3(&batch, true).call().await;
        let simulation = started.elapsed();

        let mut rejected = Vec::new();
        let mut deferred = Vec::new();
        let outcome = async {
            let batch = drop_failed(batch, &simulated?, &mut rejected);
            if batch.is_empty() {
                return Ok(None);
            }
            // Calls that fail now revert the whole batch, so its receipt status is each call's
            // outcome.
            let gas_limit = multicall.gas_limit(&batch).await?;
            let Some((batch, gas_limit)) = fit_gas_limit(
                batch,
                gas_limit,
                self.max_gas_limit,
                &multicall,
                &mut rejected,
                &mut deferred,
            )
            .await?
            else {
                return Ok(None);
            };
            let builder = multicall
                .aggregate3(&batch, false)
                .gas(gas_limit)
                .send()
                .await?;
            Ok(Some(PendingBatchTx::new(builder)))
        }
        .await;
        BatchSend {
            rejected,
            deferred,
            outcome,
            simulation,
        }
    }
}

/// A batch's `aggregate3` call to the registry.
struct BatchMulticall {
    mc: Multicall3::Multicall3Instance<Arc<DynProvider>>,
    registry: Address,
    sender: Address,
}

impl BatchMulticall {
    fn aggregate3(
        &self,
        batch: &[OpsEnvelope],
        allow_failure: bool,
    ) -> alloy::contract::SolCallBuilder<&Arc<DynProvider>, Multicall3::aggregate3Call> {
        let calls = batch
            .iter()
            .map(|envelope| Multicall3::Call3 {
                target: self.registry,
                allowFailure: allow_failure,
                callData: envelope.calldata.clone(),
            })
            .collect();
        self.mc.aggregate3(calls).from(self.sender)
    }
}

impl GasLimiter<OpsEnvelope> for BatchMulticall {
    async fn gas_limit(&self, batch: &[OpsEnvelope]) -> Result<u64, alloy::contract::Error> {
        let estimate = self.aggregate3(batch, false).estimate_gas().await?;
        Ok(gas_limit_with_margin(estimate))
    }
}

/// Keeps the operations that succeeded in simulation and rejects into `rejected` those that
/// failed.
///
/// A failed call's state changes are rolled back, so the operations after it ran as if it was not
/// in the batch: the survivors, in order, succeed together.
fn drop_failed(
    batch: Vec<OpsEnvelope>,
    results: &[Multicall3::Result],
    rejected: &mut Vec<RejectedRequest>,
) -> Vec<OpsEnvelope> {
    if results.len() != batch.len() {
        tracing::error!(
            batch_size = batch.len(),
            results = results.len(),
            "Multicall3 simulation returned a result count that does not match the batch; sending it unfiltered"
        );
        return batch;
    }

    let mut kept = Vec::with_capacity(batch.len());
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
    kept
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
        batcher::{claim_requests, reclaim_deferred, send_claimed},
        config::defaults::MAX_TX_GAS_LIMIT,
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
                tracker: RequestTracker::new(redis_url, None, None, 60).await,
                anvil,
                _redis,
                owners,
            }
        }

        fn sender(&self) -> Address {
            self.anvil.signer(0).unwrap().address()
        }

        /// Calldata inserting `new_address` as authenticator `pubkey_id` of the account at `leaf`,
        /// signed for the account's current signature nonce.
        async fn insert(&self, leaf: u64, new_address: Address, pubkey_id: u32) -> Bytes {
            let nonce = self.registry.getSignatureNonce(leaf).call().await.unwrap();
            let new_pubkey = U256::from(1_000 + leaf);
            let new_commitment = U256::from(COMMITMENT + leaf);
            let signature = sign_insert_authenticator(
                &self.owners[leaf as usize - 1],
                leaf,
                new_address,
                pubkey_id,
                new_pubkey,
                new_commitment,
                nonce,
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
                    nonce,
                )
                .calldata()
                .clone()
        }

        /// Inserts an authenticator into the account at `leaf` directly on-chain, from another
        /// signer, which bumps the account's signature nonce.
        async fn front_run(&self, leaf: u64) {
            let calldata = self
                .insert(leaf, PrivateKeySigner::random().address(), 1)
                .await;
            let other_replica = ProviderBuilder::new()
                .wallet(EthereumWallet::from(self.anvil.signer(1).unwrap()))
                .connect(self.anvil.endpoint())
                .await
                .unwrap();
            let receipt = other_replica
                .send_transaction(
                    TransactionRequest::default()
                        .with_to(*self.registry.address())
                        .with_input(calldata),
                )
                .await
                .unwrap()
                .get_receipt()
                .await
                .unwrap();
            assert!(receipt.status());
        }

        /// Sends `batch` the way the ops batcher does and waits until every request is terminal.
        async fn run(&self, batch: Vec<(&str, Bytes)>) -> Vec<GatewayRequestState> {
            self.run_with_max_gas_limit(batch, MAX_TX_GAS_LIMIT).await
        }

        async fn run_with_max_gas_limit(
            &self,
            batch: Vec<(&str, Bytes)>,
            max_gas_limit: u64,
        ) -> Vec<GatewayRequestState> {
            let mut envelopes = Vec::new();
            for (id, calldata) in batch {
                self.tracker
                    .new_request_with_id(
                        id.to_string(),
                        GatewayRequestKind::InsertAuthenticator,
                        Default::default(),
                    )
                    .await
                    .unwrap();
                envelopes.push(OpsEnvelope {
                    id: id.to_string(),
                    calldata,
                    isolated: false,
                });
            }
            let ids: Vec<String> = envelopes.iter().map(|e| e.id.clone()).collect();
            let strategy = OpsStrategy::new(self.sender(), max_gas_limit);
            let mut claimed = claim_requests(&self.tracker, "ops", envelopes).await;
            while let Some((envelopes, claimed_ids)) = claimed {
                let deferred = send_claimed(
                    &self.tracker,
                    &Mutex::new(()),
                    "ops",
                    claimed_ids,
                    strategy.send_batch(&self.registry, envelopes),
                )
                .await;
                claimed = reclaim_deferred(&self.tracker, "ops", deferred).await;
            }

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

        /// Creates an account whose Recovery Agent is a contract that burns about 3.4M gas before
        /// approving any signature, and returns the calldata recovering it.
        async fn recovery_with_costly_agent(&self) -> (u64, Bytes) {
            let provider = self.registry.provider();
            let agent = provider
                .send_transaction(
                    TransactionRequest::default()
                        .with_deploy_code(Bytes::from_static(&GAS_BURNING_ERC1271_INITCODE)),
                )
                .await
                .unwrap()
                .get_receipt()
                .await
                .unwrap()
                .contract_address
                .expect("the Recovery Agent is deployed");
            let leaf = self.registry.getNextLeafIndex().call().await.unwrap();
            let owner = PrivateKeySigner::random().address();
            self.registry
                .createAccount(
                    agent,
                    vec![owner],
                    vec![U256::from(leaf)],
                    U256::from(COMMITMENT),
                )
                .send()
                .await
                .unwrap()
                .get_receipt()
                .await
                .unwrap();
            let nonce = self.registry.getSignatureNonce(leaf).call().await.unwrap();
            let calldata = self
                .registry
                .recoverAccount(
                    leaf,
                    PrivateKeySigner::random().address(),
                    U256::from(2_000 + leaf),
                    U256::from(COMMITMENT),
                    U256::from(COMMITMENT + leaf),
                    Bytes::from(vec![0; 65]),
                    nonce,
                )
                .calldata()
                .clone();
            (leaf, calldata)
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

    /// Initcode of an ERC-1271 contract that spins through 2^17 loop iterations, about 3.4M gas,
    /// and then approves any signature.
    const GAS_BURNING_ERC1271_INITCODE: [u8; 41] = [
        // Copies the 30-byte runtime below to memory and returns it.
        0x60, 0x1e, 0x80, 0x60, 0x0b, 0x60, 0x00, 0x39, 0x60, 0x00, 0xf3,
        // Counts down from 2^17.
        0x62, 0x02, 0x00, 0x00, 0x5b, 0x60, 0x01, 0x90, 0x03, 0x80, 0x60, 0x04, 0x57, 0x50,
        // Returns the `isValidSignature` magic value.
        0x63, 0x16, 0x26, 0xba, 0x7e, 0x60, 0xe0, 0x1b, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00,
        0xf3,
    ];

    fn tx_hash(status: &GatewayRequestState) -> &str {
        match status {
            GatewayRequestState::Finalized { tx_hash } => tx_hash,
            other => panic!("request should be finalized, got {other:?}"),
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

        let stale = harness
            .insert(3, PrivateKeySigner::random().address(), 2)
            .await;
        harness.front_run(3).await;

        let statuses = harness
            .run(vec![
                ("claims-fresh", harness.insert(1, fresh, 1).await),
                ("claims-fresh-again", harness.insert(2, fresh, 1).await),
                ("stale-nonce", stale),
                (
                    "unrelated",
                    harness
                        .insert(4, PrivateKeySigner::random().address(), 1)
                        .await,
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
        let mut stale = Vec::new();
        for leaf in [1, 2] {
            stale.push(
                harness
                    .insert(leaf, PrivateKeySigner::random().address(), 2)
                    .await,
            );
            harness.front_run(leaf).await;
        }
        let provider = harness.registry.provider();
        let nonce_before = provider
            .get_transaction_count(harness.sender())
            .await
            .unwrap();

        let statuses = harness
            .run(vec![("a", stale.remove(0)), ("b", stale.remove(0))])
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

    /// Operations that would take the batch transaction above the maximum gas limit go out in
    /// later transactions instead of failing.
    #[tokio::test]
    async fn batch_above_max_gas_limit_is_split() {
        let harness = Harness::new(3).await;
        let mut batch = Vec::new();
        for (id, leaf) in [("a", 1), ("b", 2), ("c", 3)] {
            batch.push((
                id,
                harness
                    .insert(leaf, PrivateKeySigner::random().address(), 1)
                    .await,
            ));
        }

        // One insertion needs about 0.7M gas and each further one about 0.4M.
        let statuses = harness.run_with_max_gas_limit(batch, 900_000).await;

        let hashes: std::collections::HashSet<&str> = statuses.iter().map(tx_hash).collect();
        assert_eq!(hashes.len(), 3, "each operation is sent on its own");
        for leaf in 1..=3 {
            assert_eq!(harness.nonce(leaf).await, 1);
        }
    }

    /// An operation needing more than the maximum gas limit alone is rejected, and the rest of its
    /// batch is still sent.
    #[tokio::test]
    async fn operation_above_max_gas_limit_fails_alone() {
        let harness = Harness::new(2).await;
        let (recovered, recovery) = harness.recovery_with_costly_agent().await;

        let statuses = harness
            .run_with_max_gas_limit(
                vec![
                    (
                        "before",
                        harness
                            .insert(1, PrivateKeySigner::random().address(), 1)
                            .await,
                    ),
                    ("costly-recovery", recovery),
                    (
                        "after",
                        harness
                            .insert(2, PrivateKeySigner::random().address(), 1)
                            .await,
                    ),
                ],
                2_000_000,
            )
            .await;

        tx_hash(&statuses[0]);
        assert!(
            matches!(
                &statuses[1],
                GatewayRequestState::Failed {
                    error,
                    error_code: Some(GatewayErrorCode::BadRequest),
                } if error.contains("above the maximum of 2000000")
            ),
            "{:?}",
            statuses[1]
        );
        tx_hash(&statuses[2]);
        assert_eq!(harness.nonce(recovered).await, 0);
        assert_eq!(harness.nonce(1).await, 1);
        assert_eq!(harness.nonce(2).await, 1);
    }
}
