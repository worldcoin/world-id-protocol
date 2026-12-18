#![cfg(feature = "integration-tests")]
#![recursion_limit = "256"]

use alloy::{primitives::U256, signers::local::PrivateKeySigner, sol_types::Eip712Domain};
use reqwest::StatusCode;
use serde::Serialize;
use world_id_gateway::{
    BatchPolicyConfig, GatewayConfig, RegistryVersion, defaults, spawn_gateway_for_tests,
};
use world_id_primitives::api_types::{
    ExecuteRecoveryAgentUpdateRequest, GatewayStatusResponse, InsertAuthenticatorRequest,
    UpdateAuthenticatorRequest,
};
use world_id_registries::world_id::{
    WorldIdRegistry, domain, sign_insert_authenticator, sign_update_authenticator,
};
use world_id_services_common::{ProviderArgs, SignerArgs};
use world_id_test_utils::anvil::TestAnvil;

use crate::common::{
    GW_PRIVATE_KEY, TestGateway, authenticator_pubkey, start_redis, wait_for_finalized,
    wait_http_ready,
};

mod common;

#[tokio::test]
async fn test_rejected_requests_do_not_consume_quota() {
    let gw = spawn_rate_limited_gateway(RegistryVersion::V1, 60, 2).await;
    let mut victim = Account::create(&gw).await;
    let attacker = PrivateKeySigner::random();

    for _ in 0..3 {
        let forged = victim.insert_request(&gw, &attacker, victim.nonce);
        assert_rejected(post(&gw, "insert-authenticator", &forged).await).await;

        let stale_nonce = victim.insert_request(&gw, &victim.signer, victim.nonce + U256::from(1));
        assert_rejected(post(&gw, "insert-authenticator", &stale_nonce).await).await;

        let premature_execute = ExecuteRecoveryAgentUpdateRequest {
            leaf_index: victim.leaf_index,
        };
        assert_rejected(post(&gw, "execute-recovery-agent-update", &premature_execute).await).await;
    }

    for _ in 0..2 {
        let insert = victim.insert_request(&gw, &victim.signer, victim.nonce);
        victim
            .submit_and_finalize(&gw, "insert-authenticator", &insert)
            .await;
    }

    let update = victim.update_request(&gw);
    let resp = post(&gw, "update-authenticator", &update).await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["code"], "rate_limit_exceeded");
    assert!(
        body["message"]
            .as_str()
            .unwrap()
            .contains("maximum 2 requests per 60 seconds")
    );
}

#[tokio::test]
async fn test_rate_limit_is_per_leaf_index() {
    let gw = spawn_rate_limited_gateway(RegistryVersion::V2, 60, 1).await;
    let mut first = Account::create(&gw).await;
    let mut second = Account::create(&gw).await;

    let insert = first.insert_request(&gw, &first.signer, first.nonce);
    first
        .submit_and_finalize(&gw, "insert-authenticator", &insert)
        .await;

    let insert = first.insert_request(&gw, &first.signer, first.nonce);
    let resp = post(&gw, "insert-authenticator", &insert).await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);

    let insert = second.insert_request(&gw, &second.signer, second.nonce);
    second
        .submit_and_finalize(&gw, "insert-authenticator", &insert)
        .await;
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
        let provider = alloy::providers::ProviderBuilder::new()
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

    fn insert_request(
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

    /// Submits a request built from the account's current state, waits for it to land, and
    /// advances that state.
    async fn submit_and_finalize(&mut self, gw: &TestGateway, path: &str, body: &impl Serialize) {
        let resp = post(gw, path, body).await;
        if resp.status() != StatusCode::OK {
            panic!(
                "{path} failed: status={}, body={}",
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

async fn spawn_rate_limited_gateway(
    registry_version: RegistryVersion,
    window_secs: u64,
    max_requests: u64,
) -> TestGateway {
    let anvil = TestAnvil::spawn_with_multicall3()
        .await
        .expect("failed to spawn anvil with Multicall3");
    let deployer = anvil.signer(0).unwrap();
    let registry_addr = match registry_version {
        RegistryVersion::V1 => anvil.deploy_world_id_registry(deployer).await,
        RegistryVersion::V2 => anvil.deploy_world_id_registry_v2(deployer).await,
    }
    .unwrap();
    let rpc_url = anvil.endpoint().to_string();
    let chain_id = anvil.instance.chain_id();
    let (redis_url, redis) = start_redis().await;

    let cfg = GatewayConfig {
        registry_addr,
        registry_version,
        billing_addr: None,
        provider: ProviderArgs {
            http: vec![rpc_url.parse().unwrap()],
            signer: SignerArgs::from_wallet(GW_PRIVATE_KEY.to_string()),
            ..Default::default()
        },
        max_create_batch_size: 10,
        max_ops_batch_size: 10,
        listen_addr: (std::net::Ipv4Addr::LOCALHOST, 0).into(),
        redis_url: redis_url.clone(),
        request_timeout_secs: 10,
        rate_limit_window_secs: Some(window_secs),
        rate_limit_max_requests: Some(max_requests),
        sweeper_interval_secs: defaults::SWEEPER_INTERVAL_SECS,
        stale_queued_threshold_secs: defaults::STALE_QUEUED_THRESHOLD_SECS,
        stale_submitted_threshold_secs: defaults::STALE_SUBMITTED_THRESHOLD_SECS,
        batch_policy: BatchPolicyConfig::default(),
    };
    let handle = spawn_gateway_for_tests(cfg).await.expect("spawn gateway");
    let client = reqwest::Client::new();
    wait_http_ready(&client, handle.listen_addr.port()).await;

    TestGateway {
        client,
        base_url: format!("http://{}", handle.listen_addr),
        registry_addr,
        rpc_url,
        chain_id,
        redis_url,
        billing_addr: None,
        _handle: handle,
        _anvil: anvil,
        _redis: redis,
    }
}
