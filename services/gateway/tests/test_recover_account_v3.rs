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
    GatewayStatusResponse, InsertAuthenticatorRequest, RecoverAccountRequest,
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
    let gw = spawn_test_gateway_v3().await;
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

async fn post_and_finalize<T: serde::Serialize>(gw: &TestGateway, route: &str, body: &T) {
    let resp = gw
        .client
        .post(format!("{}/{route}", gw.base_url))
        .json(body)
        .send()
        .await
        .unwrap();
    let status = resp.status();
    if status != StatusCode::OK {
        let body = resp.text().await.unwrap_or_default();
        panic!("{route} failed: status={status}, body={body}");
    }
    let accepted: GatewayStatusResponse = resp.json().await.unwrap();
    let tx_hash = wait_for_finalized(&gw.client, &gw.base_url, &accepted.request_id).await;
    assert!(
        !tx_hash.is_empty(),
        "{route} should return a finalized tx hash"
    );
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
