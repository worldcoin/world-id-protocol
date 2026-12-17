use std::{sync::Arc, time::Duration};

use crate::{
    auth::{
        rp_module::{RelyingParty, wip101},
        rp_registry_watcher::RpRegistry::RpRegistryInstance,
    },
    config::WatcherCacheConfig,
    metrics,
};
use alloy::{
    primitives::{Address, U256},
    providers::{CallItemBuilder, DynProvider, Failure, Provider},
    sol_types::SolError,
};
use eyre::Context;
use moka::future::Cache;
use taceo_nodes_common::web3;
use taceo_oprf::types::OprfKeyId;
use tracing::instrument;
use world_id_primitives::{oprf::WorldIdRequestAuthError, rp::RpId};

// Copied from IRpRegistry.sol.
//
// For brevity we only copy the methods that are relevant for the watcher
alloy::sol! {
    #[sol(rpc)]
    interface RpRegistry {
        struct RelyingParty {
            bool initialized;
            bool active;
            address manager;
            address signer;
            uint160 oprfKeyId;
            string unverifiedWellKnownDomain;
        }

        error RpIdDoesNotExist();
        error RpIdInactive();

        function getRp(uint64 rpId) external view returns (RelyingParty memory);
    }
}

/// Error returned by the [`RpRegistryWatcher`] implementation.
#[derive(Debug, thiserror::Error)]
pub(crate) enum RpRegistryWatcherError {
    /// Unknown RP.
    #[error("unknown rp: {rp} at block #{block} with timestamp: {timestamp}")]
    UnknownRp {
        rp: RpId,
        block: U256,
        timestamp: U256,
    },
    /// Timeout while doing wip101 check
    #[error("timeout during wip101 account check for: {0}")]
    Timeout(RpId),
    /// Inactive RP.
    #[error("inactive rp: {rp} at block #{block} with timestamp: {timestamp}")]
    InactiveRp {
        rp: RpId,
        block: U256,
        timestamp: U256,
    },
    /// Internal Error
    #[error("Internal error: {0:?}")]
    Internal(#[from] eyre::Report),
}

impl From<&RpRegistryWatcherError> for WorldIdRequestAuthError {
    fn from(value: &RpRegistryWatcherError) -> Self {
        match value {
            RpRegistryWatcherError::UnknownRp { .. } => Self::UnknownRp,
            RpRegistryWatcherError::InactiveRp { .. } => Self::InactiveRp,
            RpRegistryWatcherError::Timeout(_) => Self::Wip101AccountCheckTimeout,
            RpRegistryWatcherError::Internal(_) => Self::Internal,
        }
    }
}

/// Validates and caches RPs from the `RpRegistry` contract.
///
/// RPs are lazily loaded: the cache starts empty and entries are fetched from
/// chain on first request, then cached for the configured TTL.
///
/// WIP-101 §3.4 bounds how long a node can reuse a signer and active status
/// after a registry update.
#[derive(Clone)]
pub(crate) struct RpRegistryWatcher {
    rp_store: Cache<RpId, RelyingParty>,
    rp_registry_contract: RpRegistryInstance<DynProvider>,
    timeout_external_eth_call: Duration,
    http_rpc_provider: web3::HttpRpcProvider,
}

impl RpRegistryWatcher {
    const MAX_TTL: Duration = Duration::from_mins(10);

    #[instrument(level = "info", skip_all)]
    pub(crate) fn init(
        rp_registry_address: Address,
        http_rpc_provider: web3::HttpRpcProvider,
        timeout_external_eth_call: Duration,
        mut cache_config: WatcherCacheConfig,
    ) -> Self {
        if cache_config.time_to_live > Self::MAX_TTL {
            tracing::warn!(
                configured = ?cache_config.time_to_live,
                maximum = ?Self::MAX_TTL,
                "Capping RP registry cache TTL at the WIP-101 limit"
            );
            cache_config.time_to_live = Self::MAX_TTL;
        }
        Self {
            rp_store: cache_config.build_cache(),
            rp_registry_contract: RpRegistry::new(rp_registry_address, http_rpc_provider.inner()),
            timeout_external_eth_call,
            http_rpc_provider,
        }
    }

    #[instrument(level = "debug", skip_all, fields(rp_id=%rp_id))]
    pub(crate) async fn get_rp(
        &self,
        rp_id: RpId,
    ) -> Result<RelyingParty, Arc<RpRegistryWatcherError>> {
        let entry = self
            .rp_store
            .entry(rp_id)
            .or_try_insert_with(self.fetch_rp_from_chain(rp_id))
            .await?;
        let rp = if entry.is_fresh() {
            let rp = entry.into_value();
            metrics::rp_registry_cache::set(self.rp_store.entry_count());
            metrics::rp_registry_cache::miss();
            tracing::trace!("rp {rp_id}/{} loaded from chain", rp.account_type);
            rp
        } else {
            metrics::rp_registry_cache::hit();
            entry.into_value()
        };

        tracing::trace!("returning {rp_id}/{}", rp.account_type);
        Ok(rp)
    }

    #[instrument(level = "debug", skip_all, fields(rp_id=%rp_id))]
    async fn fetch_rp_from_chain(
        &self,
        rp_id: RpId,
    ) -> Result<RelyingParty, RpRegistryWatcherError> {
        tracing::trace!("rp {rp_id} not found in store, querying RpRegistry...");
        let rp_id_u64 = rp_id.into_inner();
        let get_rp_call =
            CallItemBuilder::new(self.rp_registry_contract.getRp(rp_id_u64)).allow_failure(true);
        let (get_rp_result, current_block, timestamp) = self
            .rp_registry_contract
            .provider()
            .multicall()
            .add_call(get_rp_call)
            .get_block_number()
            .get_current_block_timestamp()
            .aggregate3()
            .await
            .context("while doing fetch-rp multi-call")?;

        let current_block = current_block.context("block_number failed but allow-failure=false")?;
        let timestamp = timestamp.context("timestamp_block failed but allow-failure=false")?;

        let rp = match get_rp_result {
            Ok(rp) => rp,
            Err(Failure { return_data, .. }) => {
                if RpRegistry::RpIdDoesNotExist::abi_decode(&return_data).is_ok() {
                    return Err(RpRegistryWatcherError::UnknownRp {
                        rp: rp_id,
                        block: current_block,
                        timestamp,
                    });
                }
                if RpRegistry::RpIdInactive::abi_decode(&return_data).is_ok() {
                    return Err(RpRegistryWatcherError::InactiveRp {
                        rp: rp_id,
                        block: current_block,
                        timestamp,
                    });
                }
                return Err(RpRegistryWatcherError::Internal(eyre::eyre!(
                    "unknown error selector from get_rp: {return_data:#?}"
                )));
            }
        };

        tracing::trace!("checking if RP is EOA or smart contract..");

        let account_type = tokio::time::timeout(
            self.timeout_external_eth_call,
            wip101::account_check(rp.signer, &self.http_rpc_provider),
        )
        .await
        .map_err(|_| RpRegistryWatcherError::Timeout(rp_id))?
        .context("while performing WIP101 check")?;

        let relying_party = RelyingParty {
            signer: rp.signer,
            oprf_key_id: OprfKeyId::new(rp.oprfKeyId),
            account_type,
        };

        Ok(relying_party)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::signers::local::LocalSigner;
    use rand::Rng;
    use world_id_primitives::rp::RpId;
    use world_id_test_utils::{anvil::TestAnvil, fixtures};

    use crate::{auth::tests::build_http_provider, config::WatcherCacheConfig};

    /// Deploys only what the watcher needs (RP registry) and registers one RP.
    async fn setup(
        ttl: Duration,
    ) -> eyre::Result<(RpRegistryWatcher, TestAnvil, fixtures::RpFixture, Address)> {
        let anvil = TestAnvil::spawn_auto_mine_with_multicall3().await?;
        let deployer = anvil.signer(0)?;
        let oprf_key_registry = anvil
            .deploy_mock_oprf_key_registry(deployer.clone())
            .await?;
        let rp_registry = anvil
            .deploy_rp_registry(deployer.clone(), oprf_key_registry)
            .await?;

        let rp_fixture = fixtures::generate_rp_fixture();
        let rp_signer = LocalSigner::from_signing_key(rp_fixture.signing_key.clone());

        anvil
            .register_rp(
                rp_registry,
                deployer,
                rp_fixture.world_rp_id,
                rp_signer.address(),
                rp_signer.address(),
                "test.domain".to_string(),
            )
            .await?;
        let http_rpc_provider = build_http_provider(&anvil.instance);

        let watcher = RpRegistryWatcher::init(
            rp_registry,
            http_rpc_provider,
            Duration::from_secs(10),
            WatcherCacheConfig {
                time_to_live: ttl,
                ..Default::default()
            },
        );

        Ok((watcher, anvil, rp_fixture, rp_registry))
    }

    #[tokio::test]
    async fn test_known_rp_returned() -> eyre::Result<()> {
        let (watcher, _anvil, rp_fixture, _) = setup(Duration::from_secs(10)).await?;

        let rp = watcher
            .get_rp(rp_fixture.world_rp_id)
            .await
            .expect("known RP should be returned");

        let expected_signer =
            LocalSigner::from_signing_key(rp_fixture.signing_key.clone()).address();
        assert_eq!(rp.signer, expected_signer);

        assert!(
            watcher.rp_store.contains_key(&rp_fixture.world_rp_id),
            "Cache should have stored RP"
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_unknown_rp_rejected() -> eyre::Result<()> {
        let (watcher, _anvil, _, _) = setup(Duration::from_secs(10)).await?;

        let unknown_id = RpId::new(rand::thread_rng().r#gen::<u64>());
        let err = watcher
            .get_rp(unknown_id)
            .await
            .expect_err("unknown RP should be rejected");
        assert!(
            matches!(err.as_ref(), RpRegistryWatcherError::UnknownRp{ rp : is_id, ..} if *is_id == unknown_id),
            "expected UnknownRp, got: {err:?}"
        );
        assert!(
            !watcher.rp_store.contains_key(&unknown_id),
            "Cache should have not stored RP"
        );
        Ok(())
    }

    #[tokio::test]
    async fn deactivated_rp_is_rejected_after_cache_expiry() -> eyre::Result<()> {
        let ttl = Duration::from_millis(100);
        let (watcher, anvil, rp_fixture, rp_registry) = setup(ttl).await?;
        watcher.get_rp(rp_fixture.world_rp_id).await?;
        assert!(watcher.rp_store.contains_key(&rp_fixture.world_rp_id));

        let deployer = anvil.signer(0)?;
        let rp_signer = LocalSigner::from_signing_key(rp_fixture.signing_key.clone());

        anvil
            .update_rp(
                rp_registry,
                deployer,
                rp_signer.clone(),
                rp_fixture.world_rp_id,
                true, // toggle_active deactivates the RP
                rp_signer.address(),
                rp_signer.address(),
                "test.domain".to_string(),
            )
            .await?;

        tokio::time::sleep(ttl).await;
        let err = watcher
            .get_rp(rp_fixture.world_rp_id)
            .await
            .expect_err("inactive RP should be rejected");
        assert!(
            matches!(err.as_ref(), RpRegistryWatcherError::InactiveRp{rp:inactive,..} if *inactive == rp_fixture.world_rp_id),
            "expected InactiveRp, got: {err:?}"
        );

        assert!(
            !watcher.rp_store.contains_key(&rp_fixture.world_rp_id),
            "Inactive RP should not be in cache"
        );
        Ok(())
    }

    #[tokio::test]
    async fn rp_cache_caps_longer_ttls_at_ten_minutes() -> eyre::Result<()> {
        let (watcher, _anvil, _, _) = setup(Duration::from_secs(601)).await?;
        assert_eq!(
            watcher.rp_store.policy().time_to_live(),
            Some(Duration::from_mins(10))
        );
        Ok(())
    }

    #[tokio::test]
    async fn rotated_signer_is_loaded_after_cache_expiry() -> eyre::Result<()> {
        let ttl = Duration::from_millis(100);
        let (watcher, anvil, rp_fixture, registry) = setup(ttl).await?;
        assert_eq!(watcher.rp_store.policy().time_to_live(), Some(ttl));

        let rp1 = watcher.get_rp(rp_fixture.world_rp_id).await?;
        assert!(
            watcher.rp_store.contains_key(&rp_fixture.world_rp_id),
            "RP should be in cache"
        );
        let manager = LocalSigner::from_signing_key(rp_fixture.signing_key.clone());
        let new_signer = anvil.signer(1)?.address();
        anvil
            .update_rp(
                registry,
                anvil.signer(0)?,
                manager.clone(),
                rp_fixture.world_rp_id,
                false,
                manager.address(),
                new_signer,
                "test.domain".to_string(),
            )
            .await?;
        tokio::time::sleep(ttl).await;
        assert!(
            !watcher.rp_store.contains_key(&rp_fixture.world_rp_id),
            "RP should NOT be in cache anymore"
        );
        let rp2 = watcher.get_rp(rp_fixture.world_rp_id).await?;
        assert_ne!(rp1.signer, new_signer);
        assert_eq!(rp2.signer, new_signer);
        assert_eq!(rp1.oprf_key_id, rp2.oprf_key_id);
        Ok(())
    }
}
