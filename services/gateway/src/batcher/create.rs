use std::sync::Arc;

use alloy::{primitives::Address, providers::DynProvider};
use tokio::sync::mpsc;
use world_id_primitives::{
    TREE_DEPTH,
    api_types::{CreateAccountRequest, GatewayErrorCode},
};
use world_id_registries::world_id::WorldIdRegistry::{self, WorldIdRegistryInstance};

use crate::request_tracker::BacklogScope;

use super::{
    BatchSend, BatchSubmitStrategy, BatcherEnvelope, GenericBatcherRunner, PendingBatchTx,
    RejectedRequest, revert_message,
};

/// Upper bound on the extra gas `insertMany` can need per tree level when the
/// batch lands at a later leaf index than the one it was estimated at.
///
/// Another signer can insert leaves between our `eth_estimateGas` and our
/// inclusion. Per level, shifting the batch start can add one parent node
/// (a Poseidon2 hash, ~7.1k, plus a zero-to-nonzero SSTORE, 22.1k), turn the
/// level's one overwritten node into a fresh write (22.1k instead of 5k), and
/// add two cold sibling reads (2 x 2.1k). That is ~50.5k; round up to 55k.
const TREE_INSERT_HEADROOM_PER_LEVEL: u64 = 55_000;

/// Gas added on top of the `createManyAccounts` estimate. The extra work is
/// bounded by the tree depth, not by the batch size, so a fixed headroom is
/// both safe for small batches and cheap for large ones (unused gas is not
/// charged).
const TREE_INSERT_HEADROOM: u64 = TREE_DEPTH as u64 * TREE_INSERT_HEADROOM_PER_LEVEL;

#[derive(Clone)]
pub struct CreateBatcherHandle {
    pub tx: mpsc::Sender<CreateReqEnvelope>,
}

#[derive(Debug)]
pub struct CreateReqEnvelope {
    pub id: String,
    pub req: CreateAccountRequest,
}

impl BatcherEnvelope for CreateReqEnvelope {
    fn request_id(&self) -> &str {
        &self.id
    }
}

/// Most `eth_estimateGas` probes one batch may spend isolating requests that revert. A batch with
/// one bad request among the default 100 needs about 9.
const MAX_SIMULATIONS_PER_BATCH: usize = 32;

pub(crate) struct CreateStrategy {
    /// The gateway's signer, which pays any registration fee `createManyAccounts` charges.
    sender: Address,
}

impl CreateStrategy {
    pub(crate) const fn new(sender: Address) -> Self {
        Self { sender }
    }
}

impl BatchSubmitStrategy<CreateReqEnvelope> for CreateStrategy {
    fn batch_type(&self) -> &'static str {
        "create"
    }

    fn backlog_scope(&self) -> BacklogScope {
        BacklogScope::Create
    }

    async fn send_batch(
        &self,
        registry: &WorldIdRegistryInstance<Arc<DynProvider>>,
        batch: Vec<CreateReqEnvelope>,
    ) -> BatchSend {
        let mut rejected = Vec::new();
        let estimated = match self.drop_reverting(registry, batch, &mut rejected).await {
            Ok(estimated) => estimated,
            Err(error) => {
                return BatchSend {
                    rejected,
                    outcome: Err(error),
                };
            }
        };
        let Some((batch, estimate)) = estimated else {
            return BatchSend {
                rejected,
                outcome: Ok(None),
            };
        };

        let sent = self
            .call(registry, &batch)
            .gas(estimate.saturating_add(TREE_INSERT_HEADROOM))
            .send()
            .await;
        BatchSend {
            rejected,
            outcome: sent.map(|builder| Some(PendingBatchTx::new(builder))),
        }
    }
}

/// Outcome of estimating gas for a candidate batch.
enum Probe {
    Passes(u64),
    Reverts(String),
}

impl CreateStrategy {
    /// Estimates gas for `batch`, rejecting into `rejected` each request that makes
    /// `createManyAccounts` revert. Returns the rest with their estimate, or `None` when none is
    /// left.
    ///
    /// `createManyAccounts` is all-or-nothing, so a revert does not say which request caused it.
    /// The first reverting request is the one that turns a passing prefix into a reverting one,
    /// found by bisecting the requests not yet known to pass; then the rest is probed again. Each
    /// probe runs the requests in their final order, so conflicts between them are caught too.
    async fn drop_reverting(
        &self,
        registry: &WorldIdRegistryInstance<Arc<DynProvider>>,
        batch: Vec<CreateReqEnvelope>,
        rejected: &mut Vec<RejectedRequest>,
    ) -> Result<Option<(Vec<CreateReqEnvelope>, u64)>, alloy::contract::Error> {
        // `passing` passed together, at `passing_estimate`, the last time it was probed.
        let mut passing: Vec<CreateReqEnvelope> = Vec::new();
        let mut passing_estimate = None;
        let mut pending = batch;
        let mut probes = 0;
        loop {
            if pending.is_empty() && passing.is_empty() {
                return Ok(None);
            }
            if probes >= MAX_SIMULATIONS_PER_BATCH {
                let error = format!(
                    "could not isolate reverting account creations within {MAX_SIMULATIONS_PER_BATCH} simulations"
                );
                let undetermined = match passing_estimate {
                    Some(estimate) if !passing.is_empty() => {
                        rejected.extend(pending.into_iter().map(|e| exhausted(e, &error)));
                        return Ok(Some((passing, estimate)));
                    }
                    _ => passing.into_iter().chain(pending),
                };
                rejected.extend(undetermined.map(|e| exhausted(e, &error)));
                return Ok(None);
            }

            let candidate: Vec<&CreateReqEnvelope> = passing.iter().chain(&pending).collect();
            probes += 1;
            let mut revert = match self.probe(registry, &candidate).await? {
                Probe::Passes(estimate) => {
                    passing.extend(pending);
                    return Ok(Some((passing, estimate)));
                }
                Probe::Reverts(revert) => revert,
            };
            if pending.is_empty() {
                // State changed since `passing` passed; isolate again from scratch.
                pending = std::mem::take(&mut passing);
                passing_estimate = None;
                continue;
            }

            // `passing` + `pending[..lo]` passes at `lo_estimate`, `passing` + `pending[..hi]`
            // reverts with `revert`.
            let (mut lo, mut hi, mut lo_estimate) = (0, pending.len(), passing_estimate);
            while hi - lo > 1 && probes < MAX_SIMULATIONS_PER_BATCH {
                let mid = lo + (hi - lo) / 2;
                let candidate: Vec<&CreateReqEnvelope> =
                    passing.iter().chain(&pending[..mid]).collect();
                probes += 1;
                match self.probe(registry, &candidate).await? {
                    Probe::Passes(estimate) => {
                        lo = mid;
                        lo_estimate = Some(estimate);
                    }
                    Probe::Reverts(error) => {
                        hi = mid;
                        revert = error;
                    }
                }
            }
            if hi - lo > 1 {
                continue;
            }

            let rest = pending.split_off(hi);
            let culprit = pending.pop().expect("hi is at least 1");
            rejected.push(RejectedRequest::reverted(culprit.id, revert));
            passing.extend(pending);
            passing_estimate = lo_estimate;
            pending = rest;
        }
    }

    /// Estimates gas for `createManyAccounts` over `batch`, telling a revert apart from an RPC
    /// failure.
    async fn probe(
        &self,
        registry: &WorldIdRegistryInstance<Arc<DynProvider>>,
        batch: &[&CreateReqEnvelope],
    ) -> Result<Probe, alloy::contract::Error> {
        match self.call(registry, batch).estimate_gas().await {
            Ok(estimate) => Ok(Probe::Passes(estimate)),
            Err(error) => match revert_message(&error) {
                Some(revert) => Ok(Probe::Reverts(revert)),
                None => Err(error),
            },
        }
    }

    fn call<'a, E: std::borrow::Borrow<CreateReqEnvelope>>(
        &self,
        registry: &'a WorldIdRegistryInstance<Arc<DynProvider>>,
        batch: &[E],
    ) -> alloy::contract::SolCallBuilder<
        &'a Arc<DynProvider>,
        WorldIdRegistry::createManyAccountsCall,
    > {
        let mut recovery_addresses = Vec::with_capacity(batch.len());
        let mut auths = Vec::with_capacity(batch.len());
        let mut pubkeys = Vec::with_capacity(batch.len());
        let mut commits = Vec::with_capacity(batch.len());
        for envelope in batch {
            let req = &envelope.borrow().req;
            recovery_addresses.push(req.recovery_address.unwrap_or(Address::ZERO));
            auths.push(req.authenticator_addresses.clone());
            pubkeys.push(req.authenticator_pubkeys.clone());
            commits.push(req.offchain_signer_commitment);
        }
        registry
            .createManyAccounts(recovery_addresses, auths, pubkeys, commits)
            .from(self.sender)
    }
}

fn exhausted(envelope: CreateReqEnvelope, error: &str) -> RejectedRequest {
    RejectedRequest {
        id: envelope.id,
        error: error.to_owned(),
        code: GatewayErrorCode::InternalServerError,
    }
}

pub type CreateBatcherRunner = GenericBatcherRunner<CreateReqEnvelope, CreateStrategy>;

#[cfg(test)]
mod tests {
    use alloy::{
        network::EthereumWallet,
        primitives::{Address, U256},
        providers::{Provider, ProviderBuilder},
    };
    use world_id_test_utils::anvil::TestAnvil;

    use super::*;

    fn account(seed: u64) -> CreateAccountRequest {
        CreateAccountRequest {
            recovery_address: None,
            authenticator_addresses: vec![Address::left_padding_from(&seed.to_be_bytes())],
            authenticator_pubkeys: vec![U256::from(seed)],
            offchain_signer_commitment: U256::from(seed),
        }
    }

    fn envelope(seed: u64) -> CreateReqEnvelope {
        CreateReqEnvelope {
            id: seed.to_string(),
            req: account(seed),
        }
    }

    fn strategy(anvil: &TestAnvil) -> CreateStrategy {
        CreateStrategy::new(anvil.signer(0).unwrap().address())
    }

    fn sent(send: BatchSend) -> PendingBatchTx {
        assert!(send.rejected.is_empty(), "no request should be rejected");
        send.outcome.unwrap().expect("a transaction should be sent")
    }

    async fn registry_for(
        anvil: &TestAnvil,
        signer: usize,
        address: Address,
    ) -> WorldIdRegistryInstance<Arc<DynProvider>> {
        let provider = ProviderBuilder::new()
            .wallet(EthereumWallet::from(anvil.signer(signer).unwrap()))
            .connect(anvil.endpoint())
            .await
            .unwrap()
            .erased();
        WorldIdRegistryInstance::new(address, Arc::new(provider))
    }

    /// Reproduces a stage incident where two gateway replicas inserted into
    /// the tree in the same block. The batch was estimated with leaves 510
    /// and 511 (siblings) but landed at 511 and 512, which sit in different
    /// 512-leaf subtrees, so `insertMany` did far more work than estimated.
    #[tokio::test]
    async fn create_batch_survives_concurrent_insert_across_subtree_boundary() {
        let anvil = TestAnvil::spawn_auto_mine().unwrap();
        let address = anvil
            .deploy_world_id_registry_v2(anvil.signer(0).unwrap())
            .await
            .unwrap();
        let gateway = registry_for(&anvil, 0, address).await;
        let other_replica = registry_for(&anvil, 1, address).await;

        // Leaf indices start at 1, so this fills leaves 1..=509.
        for chunk in (1..=509u64).collect::<Vec<_>>().chunks(102) {
            sent(
                strategy(&anvil)
                    .send_batch(&gateway, chunk.iter().copied().map(envelope).collect())
                    .await,
            )
            .builder
            .get_receipt()
            .await
            .unwrap();
        }

        let provider = gateway.provider();
        let () = provider
            .raw_request("evm_setAutomine".into(), (false,))
            .await
            .unwrap();

        let ours = sent(
            strategy(&anvil)
                .send_batch(&gateway, vec![envelope(510), envelope(511)])
                .await,
        );

        let other = account(512);
        let theirs = other_replica
            .createManyAccounts(
                vec![Address::ZERO],
                vec![other.authenticator_addresses],
                vec![other.authenticator_pubkeys],
                vec![other.offchain_signer_commitment],
            )
            .gas(5_000_000)
            .max_priority_fee_per_gas(100_000_000_000)
            .max_fee_per_gas(200_000_000_000)
            .send()
            .await
            .unwrap();

        let _: String = provider.raw_request("evm_mine".into(), ()).await.unwrap();

        let theirs = theirs.get_receipt().await.unwrap();
        let ours = ours.builder.get_receipt().await.unwrap();
        assert!(theirs.status());
        assert_eq!(theirs.block_number, ours.block_number);
        assert!(theirs.transaction_index < ours.transaction_index);
        assert!(
            ours.status(),
            "batch reverted after using {} gas",
            ours.gas_used
        );
    }

    /// One account creation in a batch is invalidated on-chain before the batch is sent, and two
    /// others claim the same address: only the account claimed on-chain and the second claimant
    /// fail, and the rest are created.
    #[tokio::test]
    async fn reverting_creates_fail_alone() {
        let anvil = TestAnvil::spawn_auto_mine().unwrap();
        let address = anvil
            .deploy_world_id_registry_v2(anvil.signer(0).unwrap())
            .await
            .unwrap();
        let gateway = registry_for(&anvil, 0, address).await;
        let other_replica = registry_for(&anvil, 1, address).await;

        let taken = account(2);
        other_replica
            .createManyAccounts(
                vec![Address::ZERO],
                vec![taken.authenticator_addresses],
                vec![taken.authenticator_pubkeys],
                vec![taken.offchain_signer_commitment],
            )
            .send()
            .await
            .unwrap()
            .get_receipt()
            .await
            .unwrap();
        let next_leaf = gateway.getNextLeafIndex().call().await.unwrap();

        let duplicate = CreateReqEnvelope {
            id: "duplicate".to_string(),
            req: CreateAccountRequest {
                offchain_signer_commitment: U256::from(99),
                ..account(3)
            },
        };
        let send = strategy(&anvil)
            .send_batch(
                &gateway,
                vec![
                    envelope(1),
                    envelope(2),
                    envelope(3),
                    duplicate,
                    envelope(4),
                ],
            )
            .await;

        let rejected: Vec<(&str, &GatewayErrorCode)> = send
            .rejected
            .iter()
            .map(|r| (r.id.as_str(), &r.code))
            .collect();
        assert!(
            matches!(
                rejected.as_slice(),
                [
                    ("2", GatewayErrorCode::AuthenticatorAlreadyExists),
                    ("duplicate", GatewayErrorCode::AuthenticatorAlreadyExists),
                ]
            ),
            "{rejected:?}"
        );
        let receipt = send
            .outcome
            .unwrap()
            .expect("the surviving creates are sent")
            .builder
            .get_receipt()
            .await
            .unwrap();
        assert!(receipt.status());
        assert_eq!(
            gateway.getNextLeafIndex().call().await.unwrap(),
            next_leaf + 3
        );
    }

    /// A batch whose every creation reverts sends no transaction.
    #[tokio::test]
    async fn batch_of_reverting_creates_sends_nothing() {
        let anvil = TestAnvil::spawn_auto_mine().unwrap();
        let address = anvil
            .deploy_world_id_registry_v2(anvil.signer(0).unwrap())
            .await
            .unwrap();
        let gateway = registry_for(&anvil, 0, address).await;
        sent(
            strategy(&anvil)
                .send_batch(&gateway, vec![envelope(1), envelope(2)])
                .await,
        )
        .builder
        .get_receipt()
        .await
        .unwrap();
        let nonce_before = gateway
            .provider()
            .get_transaction_count(anvil.signer(0).unwrap().address())
            .await
            .unwrap();

        let send = strategy(&anvil)
            .send_batch(&gateway, vec![envelope(1), envelope(2)])
            .await;

        assert_eq!(send.rejected.len(), 2);
        assert!(matches!(send.outcome, Ok(None)));
        let nonce_after = gateway
            .provider()
            .get_transaction_count(anvil.signer(0).unwrap().address())
            .await
            .unwrap();
        assert_eq!(nonce_before, nonce_after);
    }
}
