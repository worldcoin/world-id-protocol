use std::{sync::Arc, time::Duration};

use alloy::{primitives::Address, providers::DynProvider, sol_types::SolError as _};
use tokio::{sync::mpsc, time::Instant};
use world_id_primitives::{TREE_DEPTH, api_types::CreateAccountRequest};
use world_id_registries::world_id::WorldIdRegistry::{self, WorldIdRegistryInstance};

use crate::request_tracker::BacklogScope;

use super::{
    BatchSend, BatchSubmitStrategy, BatcherEnvelope, GasLimiter, GenericBatcherRunner,
    PendingBatchTx, RejectedRequest, fit_gas_limit, revert_message,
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

/// Most simulation calls isolating one batch's reverting requests may take. A batch with one bad
/// request among the default 100 needs 9.
const MAX_PROBES_PER_BATCH: usize = 64;

/// Longest one batch's simulation, including fitting it within the maximum gas limit, may hold
/// the send lock, which every other batch waits on. Kept well below the orphan sweeper's default
/// 60s threshold for requests stuck in `Batching`.
const SIMULATION_DEADLINE: Duration = Duration::from_secs(15);

pub(crate) struct CreateStrategy {
    /// The gateway's signer, which pays any registration fee `createManyAccounts` charges.
    sender: Address,
    max_gas_limit: u64,
}

impl CreateStrategy {
    pub(crate) const fn new(sender: Address, max_gas_limit: u64) -> Self {
        Self {
            sender,
            max_gas_limit,
        }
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
    ) -> BatchSend<CreateReqEnvelope> {
        let started = Instant::now();
        let prober = RegistryProber {
            strategy: self,
            registry,
        };
        let mut rejected = Vec::new();
        let isolated = drop_reverting(
            batch,
            &mut rejected,
            ProbeBudget {
                left: MAX_PROBES_PER_BATCH,
                deadline: started + SIMULATION_DEADLINE,
            },
            &prober,
        )
        .await;
        let simulation = started.elapsed();

        let mut deferred = Vec::new();
        let outcome = async {
            let Some((batch, estimate)) = isolated? else {
                return Ok(None);
            };
            let ids: Vec<String> = batch.iter().map(|e| e.id.clone()).collect();
            let fitted = tokio::time::timeout_at(
                started + SIMULATION_DEADLINE,
                fit_gas_limit(
                    batch,
                    estimate.saturating_add(TREE_INSERT_HEADROOM),
                    self.max_gas_limit,
                    &prober,
                    &mut rejected,
                    &mut deferred,
                ),
            )
            .await;
            let Ok(fitted) = fitted else {
                let error = format!(
                    "could not fit account creations within the maximum gas limit within \
                     {SIMULATION_DEADLINE:?}"
                );
                rejected.extend(
                    ids.into_iter()
                        .map(|id| RejectedRequest::undetermined(id, error.clone())),
                );
                return Ok(None);
            };
            let Some((batch, gas_limit)) = fitted? else {
                return Ok(None);
            };
            let builder = self.call(registry, &batch).gas(gas_limit).send().await?;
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

impl CreateStrategy {
    fn call<'a>(
        &self,
        registry: &'a WorldIdRegistryInstance<Arc<DynProvider>>,
        batch: &[CreateReqEnvelope],
    ) -> alloy::contract::SolCallBuilder<
        &'a Arc<DynProvider>,
        WorldIdRegistry::createManyAccountsCall,
    > {
        let mut recovery_addresses = Vec::with_capacity(batch.len());
        let mut auths = Vec::with_capacity(batch.len());
        let mut pubkeys = Vec::with_capacity(batch.len());
        let mut commits = Vec::with_capacity(batch.len());
        for CreateReqEnvelope { req, .. } in batch {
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

alloy::sol! {
    error ERC20InsufficientBalance(address sender, uint256 balance, uint256 needed);
    error ERC20InsufficientAllowance(address spender, uint256 allowance, uint256 needed);
    error SafeERC20FailedOperation(address token);
}

/// Reverts of paying the registration fee for a batch this long, which no request causes.
const FEE_REVERTS: [[u8; 4]; 4] = [
    WorldIdRegistry::InsufficientFunds::SELECTOR,
    ERC20InsufficientBalance::SELECTOR,
    ERC20InsufficientAllowance::SELECTOR,
    SafeERC20FailedOperation::SELECTOR,
];

/// Returns `batch` without the requests that make it revert, which are rejected into `rejected`,
/// together with the gas [`Prober::estimate`] for the rest, or `None` when no request is left.
///
/// A batch is all-or-nothing, so a revert does not say which request caused it. The first
/// reverting request is the one that turns a passing prefix of the batch into a reverting one: it
/// is found by bisecting with [`Prober::check`], rejected, and the rest is estimated again. Every
/// probe runs the requests in their final order, so conflicts between them are caught too, and
/// the batch is sent only once an estimate of exactly that batch passes.
///
/// When the signer cannot pay the registration fee for the whole batch, the first request it
/// cannot pay for and every one after it fail with that revert, and the prefix it covers is still
/// sent. Requests left when the budget is spent fail as undetermined.
async fn drop_reverting<E: BatcherEnvelope>(
    mut batch: Vec<E>,
    rejected: &mut Vec<RejectedRequest>,
    mut budget: ProbeBudget,
    prober: &impl Prober<E>,
) -> Result<Option<(Vec<E>, u64)>, alloy::contract::Error> {
    // `batch[..passing]` passed together when last probed.
    let mut passing = 0;
    'isolate: loop {
        if batch.is_empty() {
            return Ok(None);
        }
        let mut revert = match budget.run(prober.estimate(&batch)).await? {
            Some(Ok(estimate)) => return Ok(Some((batch, estimate))),
            Some(Err(revert)) => revert,
            None => break,
        };
        if passing == batch.len() {
            // The state changed since the prefix passed.
            passing = 0;
        }

        // `batch[..passing]` passes and `batch[..hi]` reverts with `revert`. A prefix that passed
        // in an earlier round is probed again before a request after it is blamed.
        let mut hi = batch.len();
        let mut verified = passing == 0;
        loop {
            while hi - passing > 1 {
                let mid = passing + (hi - passing) / 2;
                match budget.run(prober.check(&batch[..mid])).await? {
                    Some(Ok(())) => {
                        passing = mid;
                        verified = true;
                    }
                    Some(Err(error)) => {
                        hi = mid;
                        revert = error;
                    }
                    None => break 'isolate,
                }
            }
            if verified {
                break;
            }
            match budget.run(prober.check(&batch[..passing])).await? {
                Some(Ok(())) => break,
                Some(Err(error)) => {
                    (passing, hi, revert) = (0, passing, error);
                    verified = true;
                }
                None => break 'isolate,
            }
        }

        let culprit = RejectedRequest::reverted(batch[passing].request_id().to_owned(), revert);
        if is_fee_revert(&culprit.error) {
            rejected.extend(batch.drain(passing + 1..).map(|e| {
                RejectedRequest::reverted(e.request_id().to_owned(), culprit.error.clone())
            }));
        }
        batch.remove(passing);
        rejected.push(culprit);
    }

    let error = format!(
        "could not isolate reverting account creations within {MAX_PROBES_PER_BATCH} simulations \
         and {SIMULATION_DEADLINE:?}"
    );
    rejected.extend(
        batch
            .iter()
            .map(|e| RejectedRequest::undetermined(e.request_id().to_owned(), error.clone())),
    );
    Ok(None)
}

fn is_fee_revert(revert: &str) -> bool {
    FEE_REVERTS
        .iter()
        .any(|selector| revert.contains(&format!("0x{}", hex::encode(selector))))
}

/// Simulates a batch of requests.
trait Prober<E> {
    /// Estimates the gas the batch needs, which fails if it reverts.
    fn estimate(&self, batch: &[E]) -> impl Future<Output = Probed<u64>> + Send;

    /// Checks whether the batch reverts, more cheaply than estimating it.
    fn check(&self, batch: &[E]) -> impl Future<Output = Probed<()>> + Send;
}

struct RegistryProber<'a> {
    strategy: &'a CreateStrategy,
    registry: &'a WorldIdRegistryInstance<Arc<DynProvider>>,
}

impl Prober<CreateReqEnvelope> for RegistryProber<'_> {
    async fn estimate(&self, batch: &[CreateReqEnvelope]) -> Probed<u64> {
        probed(
            self.strategy
                .call(self.registry, batch)
                .estimate_gas()
                .await,
        )
    }

    async fn check(&self, batch: &[CreateReqEnvelope]) -> Probed<()> {
        probed(
            self.strategy
                .call(self.registry, batch)
                .call()
                .await
                .map(drop),
        )
    }
}

impl GasLimiter<CreateReqEnvelope> for RegistryProber<'_> {
    async fn gas_limit(&self, batch: &[CreateReqEnvelope]) -> Result<u64, alloy::contract::Error> {
        let estimate = self
            .strategy
            .call(self.registry, batch)
            .estimate_gas()
            .await?;
        Ok(estimate.saturating_add(TREE_INSERT_HEADROOM))
    }
}

/// A simulation's result: `Ok(Err(revert))` when the call reverted, `Err` when the RPC failed.
type Probed<T> = Result<Result<T, String>, alloy::contract::Error>;

fn probed<T>(result: Result<T, alloy::contract::Error>) -> Probed<T> {
    match result {
        Ok(value) => Ok(Ok(value)),
        Err(error) => match revert_message(&error) {
            Some(revert) => Ok(Err(revert)),
            None => Err(error),
        },
    }
}

/// The simulation calls and time left for isolating one batch's reverting requests.
struct ProbeBudget {
    left: usize,
    deadline: Instant,
}

impl ProbeBudget {
    /// Runs `probe`, or returns `None` once the budget is spent, including when `probe` runs past
    /// the deadline.
    async fn run<T>(
        &mut self,
        probe: impl Future<Output = Probed<T>>,
    ) -> Result<Option<Result<T, String>>, alloy::contract::Error> {
        if self.left == 0 {
            return Ok(None);
        }
        self.left -= 1;
        match tokio::time::timeout_at(self.deadline, probe).await {
            Ok(probed) => probed.map(Some),
            Err(_elapsed) => Ok(None),
        }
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
    use world_id_primitives::api_types::GatewayErrorCode;
    use world_id_test_utils::anvil::TestAnvil;

    use super::*;
    use crate::config::defaults::MAX_TX_GAS_LIMIT;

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
        CreateStrategy::new(anvil.signer(0).unwrap().address(), MAX_TX_GAS_LIMIT)
    }

    fn sent(send: BatchSend<CreateReqEnvelope>) -> PendingBatchTx {
        assert!(send.rejected.is_empty(), "no request should be rejected");
        assert!(send.deferred.is_empty(), "no request should be deferred");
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

    /// A batch above the maximum gas limit sends its longest prefix within it and defers the
    /// rest.
    #[tokio::test]
    async fn batch_above_max_gas_limit_defers_the_rest() {
        let anvil = TestAnvil::spawn_auto_mine().unwrap();
        let address = anvil
            .deploy_world_id_registry_v2(anvil.signer(0).unwrap())
            .await
            .unwrap();
        let gateway = registry_for(&anvil, 0, address).await;
        let next_leaf = gateway.getNextLeafIndex().call().await.unwrap();
        let two_accounts = RegistryProber {
            strategy: &strategy(&anvil),
            registry: &gateway,
        }
        .gas_limit(&[envelope(1), envelope(2)])
        .await
        .unwrap();

        let send = CreateStrategy::new(anvil.signer(0).unwrap().address(), two_accounts)
            .send_batch(&gateway, (1..=4).map(envelope).collect())
            .await;

        assert!(send.rejected.is_empty());
        let deferred: Vec<&str> = send.deferred.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(deferred, ["3", "4"]);
        let receipt = send
            .outcome
            .unwrap()
            .expect("the prefix is sent")
            .builder
            .get_receipt()
            .await
            .unwrap();
        assert!(receipt.status());
        assert_eq!(
            gateway.getNextLeafIndex().call().await.unwrap(),
            next_leaf + 2
        );
    }

    /// An account creation needing more than the maximum gas limit alone is rejected, and the
    /// rest of its batch is deferred.
    #[tokio::test]
    async fn create_above_max_gas_limit_alone_is_rejected() {
        let anvil = TestAnvil::spawn_auto_mine().unwrap();
        let address = anvil
            .deploy_world_id_registry_v2(anvil.signer(0).unwrap())
            .await
            .unwrap();
        let gateway = registry_for(&anvil, 0, address).await;
        let one_account = RegistryProber {
            strategy: &strategy(&anvil),
            registry: &gateway,
        }
        .gas_limit(&[envelope(1)])
        .await
        .unwrap();

        let send = CreateStrategy::new(anvil.signer(0).unwrap().address(), one_account - 1)
            .send_batch(&gateway, vec![envelope(1), envelope(2)])
            .await;

        let rejected: Vec<(&str, &GatewayErrorCode)> = send
            .rejected
            .iter()
            .map(|r| (r.id.as_str(), &r.code))
            .collect();
        assert!(
            matches!(rejected.as_slice(), [("1", GatewayErrorCode::BadRequest)]),
            "{rejected:?}"
        );
        let deferred: Vec<&str> = send.deferred.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(deferred, ["2"]);
        assert!(send.outcome.unwrap().is_none(), "nothing is sent");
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

    mod isolation {
        use std::{
            collections::HashSet,
            sync::atomic::{AtomicUsize, Ordering},
        };

        use world_id_primitives::api_types::GatewayErrorCode;
        use world_id_registries::world_id::WorldIdRegistry::{
            AuthenticatorAddressAlreadyInUse, InsufficientFunds,
        };

        use super::super::ERC20InsufficientAllowance;

        use super::super::*;

        struct Request(&'static str);

        impl BatcherEnvelope for Request {
            fn request_id(&self) -> &str {
                self.0
            }
        }

        fn revert(selector: [u8; 4]) -> String {
            format!("execution reverted, data: \"0x{}\"", hex::encode(selector))
        }

        /// Reverts whenever `reverts` says the candidate does, counting every probe. Estimates a
        /// batch's gas as its length.
        struct FakeProber<F> {
            reverts: F,
            probes: AtomicUsize,
        }

        impl<F: Fn(&[&str]) -> Option<String> + Sync> FakeProber<F> {
            fn outcome(&self, batch: &[Request]) -> Result<(), String> {
                self.probes.fetch_add(1, Ordering::Relaxed);
                let ids: Vec<&str> = batch.iter().map(|r| r.0).collect();
                (self.reverts)(&ids).map_or(Ok(()), Err)
            }
        }

        impl<F: Fn(&[&str]) -> Option<String> + Sync> Prober<Request> for FakeProber<F> {
            async fn estimate(&self, batch: &[Request]) -> Probed<u64> {
                Ok(self.outcome(batch).map(|()| batch.len() as u64))
            }

            async fn check(&self, batch: &[Request]) -> Probed<()> {
                Ok(self.outcome(batch))
            }
        }

        fn budget(probes: usize) -> ProbeBudget {
            ProbeBudget {
                left: probes,
                deadline: Instant::now() + Duration::from_secs(60),
            }
        }

        async fn isolate(
            ids: &[&'static str],
            probes: usize,
            reverts: impl Fn(&[&str]) -> Option<String> + Sync,
        ) -> (Option<Vec<String>>, Vec<RejectedRequest>, usize) {
            let mut rejected = Vec::new();
            let prober = FakeProber {
                reverts,
                probes: AtomicUsize::new(0),
            };
            let kept = drop_reverting(
                ids.iter().copied().map(Request).collect(),
                &mut rejected,
                budget(probes),
                &prober,
            )
            .await
            .unwrap();
            let kept = kept.map(|(batch, estimate)| {
                assert_eq!(estimate, batch.len() as u64, "estimate of the batch sent");
                batch.into_iter().map(|r| r.0.to_string()).collect()
            });
            (kept, rejected, prober.probes.into_inner())
        }

        /// Reverts with `AuthenticatorAddressAlreadyInUse` when a candidate contains any of `bad`.
        fn any_of(bad: &'static [&'static str]) -> impl Fn(&[&str]) -> Option<String> {
            move |ids| {
                ids.iter()
                    .any(|id| bad.contains(id))
                    .then(|| revert(AuthenticatorAddressAlreadyInUse::SELECTOR))
            }
        }

        fn rejected_ids(rejected: &[RejectedRequest]) -> HashSet<&str> {
            rejected.iter().map(|r| r.id.as_str()).collect()
        }

        const IDS: [&str; 8] = ["a", "b", "c", "d", "e", "f", "g", "h"];

        #[tokio::test]
        async fn passing_batch_costs_one_probe() {
            let (kept, rejected, probes) = isolate(&IDS, 64, any_of(&[])).await;
            assert_eq!(kept.unwrap(), IDS);
            assert!(rejected.is_empty());
            assert_eq!(probes, 1);
        }

        #[tokio::test]
        async fn rejects_only_reverting_requests_wherever_they_are() {
            for bad in [&["a"][..], &["h"], &["d", "e"], &["a", "h"]] {
                let bad: &'static [&'static str] = Box::leak(bad.to_vec().into_boxed_slice());
                let (kept, rejected, _) = isolate(&IDS, 64, any_of(bad)).await;
                let expected: Vec<&str> = IDS.into_iter().filter(|id| !bad.contains(id)).collect();
                assert_eq!(kept.unwrap(), expected, "bad: {bad:?}");
                assert_eq!(rejected_ids(&rejected), bad.iter().copied().collect());
                assert!(
                    rejected
                        .iter()
                        .all(|r| matches!(r.code, GatewayErrorCode::AuthenticatorAlreadyExists))
                );
            }
        }

        /// Two requests that only revert together lose the later one.
        #[tokio::test]
        async fn rejects_the_later_of_two_conflicting_requests() {
            let conflict = |ids: &[&str]| {
                (ids.contains(&"b") && ids.contains(&"f"))
                    .then(|| revert(AuthenticatorAddressAlreadyInUse::SELECTOR))
            };
            let (kept, rejected, _) = isolate(&IDS, 64, conflict).await;
            assert_eq!(kept.unwrap(), ["a", "b", "c", "d", "e", "g", "h"]);
            assert_eq!(rejected_ids(&rejected), HashSet::from(["f"]));
        }

        /// A revert without a recognised selector is blamed on the request alone, so the creates
        /// after it are still sent.
        #[tokio::test]
        async fn unrecognised_revert_fails_only_its_request() {
            let (kept, rejected, _) = isolate(&IDS, 64, |ids: &[&str]| {
                ids.contains(&"c").then(|| "execution reverted".to_string())
            })
            .await;
            assert_eq!(kept.unwrap(), ["a", "b", "d", "e", "f", "g", "h"]);
            assert_eq!(rejected_ids(&rejected), HashSet::from(["c"]));
        }

        /// A fee balance or allowance that covers only part of the batch sends that part and
        /// fails the rest with the fee revert, in one round of bisection.
        #[tokio::test]
        async fn fee_shortfall_sends_the_prefix_it_covers() {
            for selector in [
                InsufficientFunds::SELECTOR,
                ERC20InsufficientAllowance::SELECTOR,
            ] {
                let covers_five = |ids: &[&str]| (ids.len() > 5).then(|| revert(selector));
                let (kept, rejected, probes) = isolate(&IDS, 64, covers_five).await;
                assert_eq!(kept.unwrap(), ["a", "b", "c", "d", "e"]);
                assert_eq!(rejected_ids(&rejected), HashSet::from(["f", "g", "h"]));
                assert_eq!(
                    probes, 5,
                    "one estimate, three bisection steps, one final estimate"
                );
            }
        }

        /// Later rounds bisect only past the prefix that already passed, so several bad
        /// requests fit the budget of a full default batch.
        #[tokio::test]
        async fn later_rounds_skip_the_passing_prefix() {
            let ids: Vec<&'static str> = (0..100)
                .map(|i| &*Box::leak(format!("r{i}").into_boxed_str()))
                .collect();
            let bad: &'static [&'static str] = Box::leak(
                ["r90", "r92", "r94", "r96", "r98", "r99"]
                    .to_vec()
                    .into_boxed_slice(),
            );
            let (kept, rejected, probes) = isolate(&ids, MAX_PROBES_PER_BATCH, any_of(bad)).await;
            assert_eq!(kept.unwrap().len(), 94);
            assert_eq!(rejected_ids(&rejected), bad.iter().copied().collect());
            assert!(probes <= 40, "used {probes} probes");
        }

        /// A request in the passing prefix that starts reverting between rounds is blamed, not
        /// the request after the prefix.
        #[tokio::test]
        async fn prefix_that_stops_passing_is_rechecked() {
            let calls = AtomicUsize::new(0);
            let (kept, rejected, _) = isolate(&IDS, 64, |ids: &[&str]| {
                // The first round takes 4 probes; "b" reverts from then on.
                let b_reverts = calls.fetch_add(1, Ordering::Relaxed) >= 4;
                let bad = ids.iter().any(|id| ["f", "h"].contains(id))
                    || (b_reverts && ids.contains(&"b"));
                bad.then(|| revert(AuthenticatorAddressAlreadyInUse::SELECTOR))
            })
            .await;
            assert_eq!(kept.unwrap(), ["a", "c", "d", "e", "g"]);
            assert_eq!(rejected_ids(&rejected), HashSet::from(["b", "f", "h"]));
        }

        #[tokio::test]
        async fn spent_budget_fails_the_rest_as_undetermined() {
            let (kept, rejected, probes) = isolate(&IDS, 3, any_of(&["h"])).await;
            assert!(kept.is_none());
            assert_eq!(probes, 3);
            assert_eq!(rejected_ids(&rejected), IDS.into_iter().collect());
            assert!(
                rejected
                    .iter()
                    .all(|r| matches!(r.code, GatewayErrorCode::InternalServerError))
            );
        }

        struct Unreachable;

        impl Prober<Request> for Unreachable {
            async fn estimate(&self, _: &[Request]) -> Probed<u64> {
                Err(alloy::contract::Error::ContractNotDeployed)
            }

            async fn check(&self, _: &[Request]) -> Probed<()> {
                Err(alloy::contract::Error::ContractNotDeployed)
            }
        }

        #[tokio::test]
        async fn rpc_failure_is_not_a_revert() {
            let mut rejected = Vec::new();
            let result =
                drop_reverting(vec![Request("a")], &mut rejected, budget(64), &Unreachable).await;
            assert!(result.is_err());
            assert!(rejected.is_empty());
        }
    }
}
