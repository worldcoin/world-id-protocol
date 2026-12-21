#![cfg(feature = "integration-tests")]
#![recursion_limit = "256"]

use alloy::{
    primitives::{Address, U256},
    providers::ProviderBuilder,
    signers::local::PrivateKeySigner,
    sol_types::Eip712Domain,
};
use reqwest::StatusCode;
use serde::Serialize;
use world_id_gateway::RegistryVersion;
use world_id_primitives::api_types::{
    ExecuteRecoveryAgentUpdateRequest, GatewayStatusResponse, InsertAuthenticatorRequest,
    UpdateAuthenticatorRequest,
};
use world_id_registries::world_id::{
    WorldIdRegistry, domain, sign_insert_authenticator, sign_update_authenticator,
};

use crate::common::{
    RateLimit, TestGateway, authenticator_pubkey,
    spawn_test_gateway_with_create_account_rate_limit, spawn_test_gateway_with_rate_limit,
    wait_for_finalized,
};

mod common;

#[tokio::test]
async fn test_rate_limit_ignores_rejected_requests() {
    let gw = spawn_test_gateway_with_rate_limit(
        RegistryVersion::V1,
        RateLimit {
            window_secs: 600,
            max_requests: 2,
        },
    )
    .await;
    let mut victim = Account::create(&gw).await;
    let attacker = PrivateKeySigner::random();

    for _ in 0..3 {
        let forged = victim.insert_request_signed(&gw, &attacker, victim.nonce);
        assert_rejected(post(&gw, "insert-authenticator", &forged).await).await;

        let wrong_nonce =
            victim.insert_request_signed(&gw, &victim.signer, victim.nonce + U256::from(1));
        assert_rejected(post(&gw, "insert-authenticator", &wrong_nonce).await).await;

        let premature_execute = ExecuteRecoveryAgentUpdateRequest {
            leaf_index: victim.leaf_index,
        };
        assert_rejected(post(&gw, "execute-recovery-agent-update", &premature_execute).await).await;
    }

    victim.submit_insert(&gw).await;
    victim.submit_insert(&gw).await;

    let update = victim.update_request(&gw);
    let resp = post(&gw, "update-authenticator", &update).await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["code"], "rate_limit_exceeded");
    assert!(
        body["message"]
            .as_str()
            .unwrap()
            .contains("maximum 2 requests per 600 seconds")
    );
}

#[tokio::test]
async fn test_rate_limit_is_per_leaf_index() {
    let gw = spawn_test_gateway_with_rate_limit(
        RegistryVersion::V2,
        RateLimit {
            window_secs: 600,
            max_requests: 1,
        },
    )
    .await;
    let mut first = Account::create(&gw).await;
    let mut second = Account::create(&gw).await;

    first.submit_insert(&gw).await;
    let resp = post(&gw, "insert-authenticator", &first.insert_request(&gw)).await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);

    second.submit_insert(&gw).await;
}

#[tokio::test]
async fn test_create_account_rate_limit_ignores_rejected_requests() {
    let gw = spawn_test_gateway_with_create_account_rate_limit(
        RegistryVersion::V2,
        RateLimit {
            window_secs: 3600,
            max_requests: 2,
        },
    )
    .await;

    // Requests failing pre-flight checks take no tokens.
    for _ in 0..3 {
        assert_rejected(post(&gw, "create-account", &signup(1, "0x0")).await).await;
    }

    let resp = post(&gw, "create-account", &signup(1, "0x1")).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let accepted: GatewayStatusResponse = resp.json().await.unwrap();
    wait_for_finalized(&gw.client, &gw.base_url, &accepted.request_id).await;

    // Requests failing simulation take no tokens.
    for _ in 0..3 {
        assert_rejected(post(&gw, "create-account", &signup(1, "0x1")).await).await;
    }

    let resp = post(&gw, "create-account", &signup(2, "0x1")).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = post(&gw, "create-account", &signup(3, "0x1")).await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["code"], "rate_limit_exceeded");
    assert!(
        body["message"]
            .as_str()
            .unwrap()
            .contains("Account creation rate limit exceeded: maximum 2 accounts per 3600 seconds")
    );
}

/// A create-account body with one authenticator derived from `seed`.
fn signup(seed: u8, offchain_signer_commitment: &str) -> serde_json::Value {
    serde_json::json!({
        "authenticator_addresses": [Address::from([seed; 20]).to_string()],
        "authenticator_pubkeys": [authenticator_pubkey(u32::from(seed)).to_string()],
        "offchain_signer_commitment": offchain_signer_commitment,
    })
}

/// An account created through the gateway, tracking the state its next valid request needs.
struct Account {
    signer: PrivateKeySigner,
    leaf_index: u64,
    nonce: U256,
    offchain_signer_commitment: U256,
    next_pubkey_id: u32,
}

impl Account {
    async fn create(gw: &TestGateway) -> Self {
        let signer = PrivateKeySigner::random();
        let provider = ProviderBuilder::new()
            .connect_http(gw.rpc_url.parse().expect("invalid anvil endpoint url"));
        let registry = WorldIdRegistry::new(gw.registry_addr, provider);
        let leaf_index = registry.getNextLeafIndex().call().await.unwrap();

        let body = serde_json::json!({
            "recovery_address": signer.address().to_string(),
            "authenticator_addresses": [signer.address().to_string()],
            "authenticator_pubkeys": [authenticator_pubkey(100).to_string()],
            "offchain_signer_commitment": "0x1",
        });
        let resp = post(gw, "create-account", &body).await;
        assert_eq!(resp.status(), StatusCode::OK, "create-account failed");
        let accepted: GatewayStatusResponse = resp.json().await.unwrap();
        wait_for_finalized(&gw.client, &gw.base_url, &accepted.request_id).await;

        Self {
            signer,
            leaf_index,
            nonce: U256::ZERO,
            offchain_signer_commitment: U256::from(1),
            next_pubkey_id: 1,
        }
    }

    /// Inserts a fresh authenticator, waits for it to land, and advances the account's state.
    async fn submit_insert(&mut self, gw: &TestGateway) {
        let resp = post(gw, "insert-authenticator", &self.insert_request(gw)).await;
        if resp.status() != StatusCode::OK {
            panic!(
                "insert-authenticator failed: status={}, body={}",
                resp.status(),
                resp.text().await.unwrap_or_default()
            );
        }
        let accepted: GatewayStatusResponse = resp.json().await.unwrap();
        wait_for_finalized(&gw.client, &gw.base_url, &accepted.request_id).await;

        self.nonce += U256::from(1);
        self.offchain_signer_commitment += U256::from(1);
        self.next_pubkey_id += 1;
    }

    /// A valid insert for the account's current state.
    fn insert_request(&self, gw: &TestGateway) -> InsertAuthenticatorRequest {
        self.insert_request_signed(gw, &self.signer, self.nonce)
    }

    fn insert_request_signed(
        &self,
        gw: &TestGateway,
        signer: &PrivateKeySigner,
        nonce: U256,
    ) -> InsertAuthenticatorRequest {
        let new_authenticator_address = PrivateKeySigner::random().address();
        let new_authenticator_pubkey = authenticator_pubkey(100 + self.next_pubkey_id);
        let new_offchain_signer_commitment = self.offchain_signer_commitment + U256::from(1);
        let signature = sign_insert_authenticator(
            signer,
            self.leaf_index,
            new_authenticator_address,
            self.next_pubkey_id,
            new_authenticator_pubkey,
            new_offchain_signer_commitment,
            nonce,
            &registry_domain(gw),
        )
        .unwrap();

        InsertAuthenticatorRequest {
            leaf_index: self.leaf_index,
            new_authenticator_address,
            pubkey_id: self.next_pubkey_id,
            new_authenticator_pubkey,
            old_offchain_signer_commitment: self.offchain_signer_commitment,
            new_offchain_signer_commitment,
            signature,
            nonce,
        }
    }

    /// Replaces the account's original authenticator (pubkey slot 0) with a fresh one.
    fn update_request(&self, gw: &TestGateway) -> UpdateAuthenticatorRequest {
        let new_authenticator_address = PrivateKeySigner::random().address();
        let new_authenticator_pubkey = authenticator_pubkey(1000);
        let new_offchain_signer_commitment = self.offchain_signer_commitment + U256::from(1);
        let signature = sign_update_authenticator(
            &self.signer,
            self.leaf_index,
            self.signer.address(),
            new_authenticator_address,
            0,
            new_authenticator_pubkey,
            new_offchain_signer_commitment,
            self.nonce,
            &registry_domain(gw),
        )
        .unwrap();

        UpdateAuthenticatorRequest {
            leaf_index: self.leaf_index,
            old_authenticator_address: self.signer.address(),
            new_authenticator_address,
            pubkey_id: 0,
            new_authenticator_pubkey,
            old_offchain_signer_commitment: self.offchain_signer_commitment,
            new_offchain_signer_commitment,
            signature,
            nonce: self.nonce,
        }
    }
}

fn registry_domain(gw: &TestGateway) -> Eip712Domain {
    domain(gw.chain_id, gw.registry_addr)
}

async fn post(gw: &TestGateway, path: &str, body: &impl Serialize) -> reqwest::Response {
    gw.client
        .post(format!("{}/{path}", gw.base_url))
        .json(body)
        .send()
        .await
        .unwrap()
}

async fn assert_rejected(resp: reqwest::Response) {
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "unexpected response: {body}"
    );
}
