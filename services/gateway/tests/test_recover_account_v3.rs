//! E2E test for `recover-account` against a V3 registry, whose recovery signatures use
//! the nonce from `getRecoveryNonce` instead of the management nonce.

#![recursion_limit = "256"]

use std::time::Duration;

use alloy::{
    primitives::{Address, U256},
    signers::local::PrivateKeySigner,
};
use reqwest::StatusCode;
use world_id_primitives::api_types::{
    GatewayErrorCode, GatewayRequestId, GatewayStatusResponse, InsertAuthenticatorRequest,
    RecoverAccountRequest,
};
use world_id_registries::world_id::{
    WorldIdRegistryV3, domain as ag_domain, sign_insert_authenticator, sign_recover_account,
};

use crate::common::{TestGateway, authenticator_pubkey, spawn_test_gateway_v3, wait_for_finalized};

mod common;

const LEAF_INDEX: u64 = 1;

// A management operation that lands between signing and submitting the recovery changes
// both the management nonce and the leaf. Neither may invalidate the recovery signature.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_survives_management_operation_signed_after_it() {
    let gw = spawn_test_gateway_v3(None).await;
    let manager = PrivateKeySigner::random();
    let recovery_agent = PrivateKeySigner::random();
    let provider = alloy::providers::ProviderBuilder::new()
        .connect_http(gw.rpc_url.parse().expect("invalid anvil endpoint url"));
    let registry = WorldIdRegistryV3::new(gw.registry_addr, provider.clone());
    let domain = ag_domain(gw.chain_id, gw.registry_addr);

    post_and_finalize(
        &gw,
        "create-account",
        &serde_json::json!({
            "recovery_address": recovery_agent.address().to_string(),
            "authenticator_addresses": [manager.address().to_string()],
            "authenticator_pubkeys": [authenticator_pubkey(100).to_string()],
            "offchain_signer_commitment": "0x1",
        }),
    )
    .await;
    wait_for_authenticator(&registry, manager.address()).await;

    let recovery_nonce = registry.getRecoveryNonce(LEAF_INDEX).call().await.unwrap();
    let new_authenticator = PrivateKeySigner::random().address();
    let recovery_signature = sign_recover_account(
        &recovery_agent,
        LEAF_INDEX,
        new_authenticator,
        authenticator_pubkey(300),
        U256::from(3),
        recovery_nonce,
        &domain,
    )
    .await
    .unwrap();

    let inserted_authenticator = Address::repeat_byte(0xa2);
    let management_nonce = U256::ZERO;
    let insert_signature = sign_insert_authenticator(
        &manager,
        LEAF_INDEX,
        inserted_authenticator,
        1,
        authenticator_pubkey(200),
        U256::from(2),
        management_nonce,
        &domain,
    )
    .unwrap();
    post_and_finalize(
        &gw,
        "insert-authenticator",
        &InsertAuthenticatorRequest {
            leaf_index: LEAF_INDEX,
            new_authenticator_address: inserted_authenticator,
            old_offchain_signer_commitment: U256::from(1),
            new_offchain_signer_commitment: U256::from(2),
            signature: insert_signature,
            nonce: management_nonce,
            pubkey_id: 1,
            new_authenticator_pubkey: authenticator_pubkey(200),
        },
    )
    .await;
    wait_for_authenticator(&registry, inserted_authenticator).await;

    post_and_finalize(
        &gw,
        "recover-account",
        &RecoverAccountRequest {
            leaf_index: LEAF_INDEX,
            new_authenticator_address: new_authenticator,
            // Stale on purpose: V3 reads the current leaf instead.
            old_offchain_signer_commitment: U256::from(1),
            new_offchain_signer_commitment: U256::from(3),
            signature: recovery_signature,
            nonce: recovery_nonce,
            new_authenticator_pubkey: Some(authenticator_pubkey(300)),
        },
    )
    .await;

    wait_for_authenticator(&registry, new_authenticator).await;
    let next_recovery_nonce = registry.getRecoveryNonce(LEAF_INDEX).call().await.unwrap();
    assert_eq!(
        next_recovery_nonce.as_limbs()[..3],
        (recovery_nonce + U256::from(1)).as_limbs()[..3],
        "recovery must advance the recovery sequence"
    );
}

// A management operation in flight must not hold off a recovery: both land, the recovery last.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_is_accepted_while_management_operation_is_in_flight() {
    let account = Account::create(spawn_test_gateway_v3(Some(3_000)).await).await;

    let management_id = post(&account.gw, "insert-authenticator", &account.insert(0))
        .await
        .expect("management operation should be accepted");
    let (recovery, new_authenticator) = account.signed_recovery().await;
    let recovery_id = post(&account.gw, "recover-account", &recovery)
        .await
        .expect("recovery should not wait for the in-flight management operation");

    let management_tx =
        wait_for_finalized(&account.gw.client, &account.gw.base_url, &management_id).await;
    let recovery_tx =
        wait_for_finalized(&account.gw.client, &account.gw.base_url, &recovery_id).await;
    assert_ne!(
        management_tx, recovery_tx,
        "a recovery is sent in a transaction of its own"
    );
    wait_for_authenticator(&account.registry, new_authenticator).await;
    assert_eq!(
        account
            .registry
            .getRecoveryCounter(LEAF_INDEX)
            .call()
            .await
            .unwrap(),
        1
    );
}

// A management operation accepted while a recovery is in flight could land after it and revert,
// taking the other calls of its batch down with it, so it is rejected until the recovery is done.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn management_operation_is_rejected_while_recovery_is_in_flight() {
    let account = Account::create(spawn_test_gateway_v3(Some(3_000)).await).await;

    let (recovery, _) = account.signed_recovery().await;
    let recovery_id = post(&account.gw, "recover-account", &recovery)
        .await
        .expect("recovery should be accepted");
    let (status, body) = post(&account.gw, "insert-authenticator", &account.insert(0))
        .await
        .expect_err("management operation should be rejected while a recovery is in flight");
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let error: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        error["code"],
        serde_json::to_value(GatewayErrorCode::DuplicateRequestInFlight).unwrap()
    );

    let tx_hash = wait_for_finalized(&account.gw.client, &account.gw.base_url, &recovery_id).await;
    assert!(!tx_hash.is_empty(), "recovery should be finalized");
}

/// An account with one manager authenticator and a Recovery Agent, created through the gateway.
struct Account {
    gw: TestGateway,
    manager: PrivateKeySigner,
    recovery_agent: PrivateKeySigner,
    registry: WorldIdRegistryV3::WorldIdRegistryV3Instance<alloy::providers::RootProvider>,
}

impl Account {
    async fn create(gw: TestGateway) -> Self {
        let manager = PrivateKeySigner::random();
        let recovery_agent = PrivateKeySigner::random();
        let provider = alloy::providers::ProviderBuilder::new()
            .disable_recommended_fillers()
            .connect_http(gw.rpc_url.parse().expect("invalid anvil endpoint url"));
        let registry = WorldIdRegistryV3::new(gw.registry_addr, provider);
        post_and_finalize(
            &gw,
            "create-account",
            &serde_json::json!({
                "recovery_address": recovery_agent.address().to_string(),
                "authenticator_addresses": [manager.address().to_string()],
                "authenticator_pubkeys": [authenticator_pubkey(100).to_string()],
                "offchain_signer_commitment": "0x1",
            }),
        )
        .await;
        wait_for_authenticator(&registry, manager.address()).await;
        Self {
            gw,
            manager,
            recovery_agent,
            registry,
        }
    }

    fn domain(&self) -> alloy::sol_types::Eip712Domain {
        ag_domain(self.gw.chain_id, self.gw.registry_addr)
    }

    /// Inserts a fresh authenticator at pubkey id 1, signed with management nonce `nonce`.
    fn insert(&self, nonce: u64) -> InsertAuthenticatorRequest {
        let inserted = PrivateKeySigner::random().address();
        let signature = sign_insert_authenticator(
            &self.manager,
            LEAF_INDEX,
            inserted,
            1,
            authenticator_pubkey(200),
            U256::from(2),
            U256::from(nonce),
            &self.domain(),
        )
        .unwrap();
        InsertAuthenticatorRequest {
            leaf_index: LEAF_INDEX,
            new_authenticator_address: inserted,
            old_offchain_signer_commitment: U256::from(1),
            new_offchain_signer_commitment: U256::from(2),
            signature,
            nonce: U256::from(nonce),
            pubkey_id: 1,
            new_authenticator_pubkey: authenticator_pubkey(200),
        }
    }

    /// Returns a recovery signed for the current recovery nonce and its new authenticator.
    async fn signed_recovery(&self) -> (RecoverAccountRequest, Address) {
        let nonce = self
            .registry
            .getRecoveryNonce(LEAF_INDEX)
            .call()
            .await
            .unwrap();
        let new_authenticator = PrivateKeySigner::random().address();
        let signature = sign_recover_account(
            &self.recovery_agent,
            LEAF_INDEX,
            new_authenticator,
            authenticator_pubkey(300),
            U256::from(3),
            nonce,
            &self.domain(),
        )
        .await
        .unwrap();
        let request = RecoverAccountRequest {
            leaf_index: LEAF_INDEX,
            new_authenticator_address: new_authenticator,
            old_offchain_signer_commitment: U256::from(1),
            new_offchain_signer_commitment: U256::from(3),
            signature,
            nonce,
            new_authenticator_pubkey: Some(authenticator_pubkey(300)),
        };
        (request, new_authenticator)
    }
}

async fn post_and_finalize<T: serde::Serialize>(gw: &TestGateway, route: &str, body: &T) {
    let id = post(gw, route, body)
        .await
        .unwrap_or_else(|(status, body)| panic!("{route} failed: status={status}, body={body}"));
    let tx_hash = wait_for_finalized(&gw.client, &gw.base_url, &id).await;
    assert!(
        !tx_hash.is_empty(),
        "{route} should return a finalized tx hash"
    );
}

async fn post<T: serde::Serialize>(
    gw: &TestGateway,
    route: &str,
    body: &T,
) -> Result<GatewayRequestId, (StatusCode, String)> {
    let resp = gw
        .client
        .post(format!("{}/{route}", gw.base_url))
        .json(body)
        .send()
        .await
        .unwrap();
    let status = resp.status();
    if status != StatusCode::OK {
        return Err((status, resp.text().await.unwrap_or_default()));
    }
    let accepted: GatewayStatusResponse = resp.json().await.unwrap();
    Ok(accepted.request_id)
}

async fn wait_for_authenticator<P: alloy::providers::Provider>(
    registry: &WorldIdRegistryV3::WorldIdRegistryV3Instance<P>,
    authenticator: Address,
) {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while registry
        .getPackedAccountData(authenticator)
        .call()
        .await
        .unwrap()
        == U256::ZERO
    {
        assert!(
            std::time::Instant::now() < deadline,
            "timeout waiting for authenticator {authenticator}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}
